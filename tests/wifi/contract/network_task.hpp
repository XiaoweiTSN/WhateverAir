#pragma once
#include "system_task.hpp"
#include "network.hpp"
#include <memory>

namespace {
// Use the same BSD output, air and BSD input paths. Verify received frames directly.
// Driver counters only cross-check results. Never derive addresses or replies from them.
template<class Backend>
struct NetworkTask : SystemTask<Backend> {
    using Base=SystemTask<Backend>;
    using Base::Base;
    using Base::access;
    using Base::io;
    using Base::net;
    using Base::bsd;
    using Base::localMac;
    using Base::tick;
    uint64_t groupPn=0;
    void submitPacket(const Bytes &packet) {
        Frame m{};
        assert(packet.size()>=14 && packet.size()<=sizeof m.buf);
        m.len=packet.size();
        memcpy(m.buf,packet.data(),m.len);
        bsd.submit(m);
    }
    void queuePacket(const Bytes &packet) { submitPacket(packet); bsd.service(); }
    void transmit(const Bytes &packet) {
        auto count=access.outbound;
        queuePacket(packet);
        tick(2);
        const auto &v=access.last;
        assert(access.outbound==count+1 && v.size()==packet.size()+18 && v[1]==(access.secured ? 0x41 : 1));
        assert(!memcmp(v.data()+4,access.address,6) && !memcmp(v.data()+10,packet.data()+6,6));
        assert(!memcmp(v.data()+16,packet.data(),6) && !memcmp(v.data()+30,packet.data()+12,packet.size()-12));
    }
    void receive(const Bytes &packet,bool duplicate=false) {
        assert(packet.size()>=14 && (!duplicate || access.secured));
        auto count=bsd.delivered;
        const bool multi=packet[0]&1;
        auto &pn=multi ? groupPn : access.counter;
        if (access.secured && !duplicate) ++pn;
        auto wire=data(access.address,packet.data(),false,access.secured);
        wire.resize(30);
        wire.insert(wire.end(),packet.begin()+12,packet.end());
        this->injectFrame(wire,multi ? access.slot : 0,pn);
        tick();
        assert(bsd.delivered==count+unsigned(!duplicate));
        if (!duplicate) assert(bsd.last==packet);
    }
    void exercise() {
        assert(linkUp && net.active && io.active==io.announced);
        const auto ip=this->ipRound;
        const auto done=this->e.linkDone.read().calls;
        transmit(requestDhcp(net,1));
        receive(gatewayReply(access));
        assert(bsd.last[284]==2 && !memcmp(bsd.last.data()+70,localMac,6));
        transmit(requestDhcp(net,3));
        receive(gatewayReply(access));
        assert(bsd.last[284]==5 && !memcmp(bsd.last.data()+58,lease,4));
        assert(this->waitingForIp && this->e.linkDone.read().calls==done);
        // Deliver the address event separately after IP client ACK validation. Stale or replayed status cannot complete twice.
        assert(this->reportIp(ip,IpResult::Dhcp));
        assert(!this->reportIp(ip,IpResult::Dhcp) && this->e.linkDone.read().calls==done+1);
        if (access.secured) receive(gatewayReply(access),true);
        transmit(arp(localMac,false));
        receive(gatewayReply(access));
        assert(bsd.last==arp(localMac,true));
        transmit(echo(localMac,false));
        receive(gatewayReply(access));
        assert(bsd.last==echo(localMac,true));
        if (access.secured) receive(gatewayReply(access),true);
        auto &t=io.engine.traffic;
        assert(t.session==io.active && t.dhcpAck==1 && t.dhcpTx==2 && t.dhcpRx==2);
        assert(t.tx4==1 && t.rx4==1 && t.arpTx==1 && t.arpRx==1);
    }
};

// The device holds a frame pool and DMA pages. Allocate only the current fixture even when scenarios inline.
template<class Backend>
auto networkHost(bool skipFirst=false,bool events=SystemTask<Backend>::defaultEvents) {
    struct Model final : NetworkTask<Backend> {
        using NetworkTask<Backend>::NetworkTask;
    };
    return std::make_unique<Model>(skipFirst,events);
}

inline Bytes numberedEcho(const uint8_t *local,uint16_t id) {
    auto packet=echo(local,false);
    put16(packet.data()+18,id);
    put16(packet.data()+24,0);
    put16(packet.data()+24,checkSum(packet.data()+14,20));
    return packet;
}

inline void checkPackets(const std::vector<Bytes> &sent,const std::vector<Bytes> &received) {
    assert(received.size()==sent.size());
    for (size_t i=0;i<sent.size();++i) {
        const auto &v=received[i];
        assert(v.size()==sent[i].size()+18 && std::equal(sent[i].begin()+12,sent[i].end(),v.begin()+30));
        assert(!memcmp(v.data()+10,sent[i].data()+6,6) && !memcmp(v.data()+16,sent[i].data(),6));
    }
}

// Submit one burst with no later packet to wake output. Check all submitted data at the AP.
template<class Backend> void burstRecovery(NetworkTask<Backend> &s) {
    // Apply 513-packet load on a stable link to span a scan return. firstHome covers initial queuing.
    timer+=250000000;
    const auto refreshes=s.net.refreshes;
    const auto scans=s.e.menu.trace.completed;
    std::vector<Bytes> sent,received;
    s.access.capture=&received;
    auto &bsd=s.bsd;
    const auto pulled=bsd.pulled;
    for (unsigned i=1;i<=513;++i) {
        sent.push_back(numberedEcho(s.localMac,uint16_t(i)));
        s.submitPacket(sent.back());
    }
    // The first slot frees before the system sets its wait bit. Later releases require explicit wakes.
    bool first=true;
    bsd.beforePark=[&] {
        if (!first) return;
        first=false;
        s.tick();
    };
    bsd.service();
    bsd.beforePark={};
    assert(!first && bsd.early==1 && bsd.stalls>=2 && !bsd.pending.empty());
    assert(bsd.pulled-pulled+bsd.pending.size()==sent.size() && bsd.pulled==bsd.freed);
    // Start a background scan with uplink held. Require progress on scan and subsequent uplink.
    const auto before=s.scanStatus.size();
    const auto searches=s.access.searches;
    bool between=false;
    s.requestScan();
    // Data may finish first in sliced scans. Wait independently for system results and complete AP receipt.
    for (unsigned i=0;i<2*sent.size() && (received.size()<sent.size() || s.scanStatus.size()==before);++i) {
        const auto count=received.size();
        s.tick();
        if (s.scanStatus.size()==before && s.access.searches>searches && received.size()>count)
            between=true;
    }
    assert(s.scanStatus.size()==before+1 && !s.scanStatus.back());
#ifdef WA_SCAN_SLICES
    assert(between);
#else
    assert(!between);
#endif
    s.tick(2);
    s.access.capture=nullptr;
    assert(bsd.pending.empty() && bsd.pulled-pulled==sent.size() && bsd.pulled==bsd.freed);
    assert(bsd.signals==bsd.stalls && !s.io.stats.busy && !s.io.stats.refused && !s.io.stats.pushes);
    assert(s.io.stats.signals==bsd.signals && s.io.stats.resumes==bsd.stalls);
    assert(s.e.menu.trace.completed==scans+1);
    checkPackets(sent,received);
    s.transmit(echo(s.localMac,false));
    s.receive(gatewayReply(s.access));
    assert(s.bsd.last==echo(s.localMac,true) && linkUp && s.net.refreshes==refreshes);
}
}
