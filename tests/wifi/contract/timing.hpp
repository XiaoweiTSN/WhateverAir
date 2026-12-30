#pragma once
#include "skywalk_data.hpp"

namespace discovery_tests {
// Read only the records published to ioreg. Inputs come from the air, independent manager state and 41/43 callbacks.
template<class T> T readProbe(const std::vector<uint8_t> &bytes,uint32_t generation) {
    assert(bytes.size()==sizeof(T));
    T result;
    memcpy(&result,bytes.data(),bytes.size());
    assert(result.version==T::format && result.generation==generation);
    return result;
}

// 25G332 switches from two hops to one. The new parent's announcement precedes the election result by about 565 ms.
// Check that diagnostics show the actual phase alongside both references without prescribing which clock to follow.
template<class Backend> void timingHandoff() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Observer a;
    for (unsigned i=0;i<16;++i) a.slot(i,6);
    a.install(s);
    a.activate(s);
    s.tick(4);
    const MacAddress root{{2,0,5,6,7,8}};
    auto relay=a.neighbour(32);
    memcpy(relay.data()+64,root.bytes,6);
    s.injectAt(relay,6);
    s.tick(2);
    a.elect(s,2);
    s.tick(5);
    assert(a.windows.back().root==root && a.windows.back().parent==a.other);
    a.other=root;
    auto fresh=a.neighbour(36);
    fresh[44]=55;
    s.injectAt(fresh,6);
    s.tick();
    assert(a.heard.size()==2);
    const auto heard=timer;
    timer+=565000000;
    a.elect(s,1);
    s.tick(6);
    s.e.observe();
    auto log=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    assert(log.changes>=3 && log.samples==2 && log.slots);
    const auto &first=log.change[(log.changes-2)%16],&next=log.change[(log.changes-1)%16];
    assert(first.parent!=first.root && first.root==next.root && next.parent==next.root);
    assert(next.parent!=next.previous && next.previous==first.parent);
    assert(next.requestNumber==36 && next.requestDown==55 && next.requestPeriod==16 &&
           next.requestInterval==110 && next.requestAt==uint32_t(heard/1000+565000));
    assert(next.airNumber==36 && next.airDown==55 && next.ageUs>=565000 && next.ageUs<580000);
    assert(next.projected==68 && next.local!=next.projected && next.chosen==a.windows.back().number);
    assert((next.flags&ClockTrace::Locked)==(a.windows.back().state==3 ? ClockTrace::Locked : 0u));
    assert(log.sample[1].peer==next.parent && log.sample[1].counter==36);
    // Add another announcement from the same source. The new sample cannot count as adopted at the earlier master change.
    s.injectAt(a.neighbour(72),6);
    s.tick(4);
    s.e.observe();
    log=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    assert(log.samples==3 && log.sample[2].aligned && log.sample[2].counter==72);
    assert(log.change[(log.changes-1)%16].airNumber==36 && a.windows.back().state==3);
    // After a restart, samples from the previous session cannot count as newly received.
    a.activate(s,false);
    s.tick(4);
    a.activate(s);
    s.tick(4);
    a.elect(s,1);
    s.tick(4);
    s.e.observe();
    const auto after=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    const auto &last=after.change[(after.changes-1)%16];
    assert(last.session!=next.session && last.ageUs==UINT32_MAX && last.projected==UINT32_MAX);
    a.activate(s,false);
    s.tick(4);
    s.sleep();
}

struct ReadingManager : Skywalk {
    using Skywalk::Skywalk;
    bool unavailable=false;
    IO80211Controller *host=nullptr;
    static bool monitor(void *obj,uint64_t (&values)[5],uint64_t (&bytes)[5],uint64_t (&rates)[3]) {
        auto &a=*static_cast<ReadingManager *>(obj);
        assert(a.watch->inGate());
        auto *primary=static_cast<IO80211InfraProtocol *>(a.host->getPrimarySkywalkInterface());
        if (a.unavailable || !primary || !primary->meter.available) return false;
        memcpy(values,primary->meter.packets,sizeof values);
        memcpy(bytes,primary->meter.bytes,sizeof bytes);
        // Read the same object under the native gate. Zero is valid. Record an absent object separately.
        rates[0]=0x10000000bULL;
        rates[1]=0;
        rates[2]=390000000;
        return true;
    }
    static void lookup(void *obj,MacAddress mac,PeerReading &out) {
        auto &a=*static_cast<ReadingManager *>(obj);
        assert(a.watch->inGate());
        if (!a.current.matches(mac.bytes) || !a.cached || a.unavailable) return;
        // Apple updates its sequence from the received TLV 18 without resending 143.
        uint32_t table[16][3]{};
        for (unsigned i=0;i<16;++i) {
            const auto ch=a.current.slots[6+2*i];
            table[i][0]=1; table[i][1]=ch; table[i][2]=ch<=14 ? 8 : 16;
        }
        out.copy(table,16);
    }
};

// A physical visit may log its request and tuning before the first 41 reaches the next record. A continuation requires
// an earlier accepted 41 for the same operation. An unopened request has no matching 43.
inline unsigned countVisits(const ClockTrace &log,unsigned &continued) {
    using T=ClockTrace;
    assert(log.slots<=64);
    unsigned visits=0;
    continued=0;
    for (unsigned i=0;i<log.slots;++i) {
        const auto &r=log.slot[i];
        if (!r.operation) continue;
        if (r.flags&T::Granted) {
            assert((r.flags&T::Submitted) && (r.flags&T::Restored));
            assert(uint32_t(r.granted-r.submitted)<=uint32_t(r.restored-r.submitted));
            ++visits;
        }
        if (!(r.flags&T::Posted)) continue;
        const T::Slot *grant=nullptr,*prev=nullptr;
        for (unsigned j=0;j<=i;++j) {
            const auto &p=log.slot[j];
            if (p.operation!=r.operation) continue;
            if (p.flags&T::Granted) { assert(!grant); grant=&p; }
            if (j<i && (p.flags&T::Posted)) prev=&p;
        }
        assert(grant && int32_t(r.call41-grant->granted)>=0);
        assert(int32_t(grant->restored-r.call41)>=0);
        if (grant!=&r) assert(!(r.flags&(T::Submitted|T::Granted|T::Restored)));
        if (!prev) continue;
        assert((prev->flags&T::Ended) && prev->channel==r.channel &&
               prev->center==r.center && prev->widthMHz==r.widthMHz);
        assert(uint16_t(prev->number+4)==r.number && int32_t(r.call41-prev->call43)>=0);
        ++continued;
    }
    return visits;
}

// Replay the Data sequence from 76949855194c while associated. Verify residence via actual tuning and 41/43 delivery to Apple.
template<class Backend> void linkedTimeline() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true,false);
    const uint8_t plan[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    appleSlots(s,h,plan);
    s.request([&]{ h.automatic(s.e,UINT32_MAX,30200); });
    auto &ap=s.access;
    auto beacon=timer;
    const auto start=timer;
    const auto until=[&](unsigned end) {
        while (h.windows.empty() || h.windows.back().number<end) {
            assert(timer-start<6500000000ULL);
            if (!ap.asleep && timer-beacon>102400000) { s.announce(); beacon=timer; }
            s.tick();
        }
    };
    until(60);
    // The peer advertises these slots only in its announcements. The test never reads driver channel or visit state.
    h.expectedChannel=161;
    h.advertise(s,true,plan);
    Skywalk::Packet flow{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(flow)); });
    until(124);
    s.e.observe();
    const auto log=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    assert(log.slots>=32 && log.slots<=64 && h.cached);
    unsigned posted=0,continued=0;
    for (unsigned i=0;i<log.slots;++i) {
        const auto &r=log.slot[i];
        if (r.number>=64) assert(r.channel==plan[r.index] && r.index==r.number%64/4);
        if (!(r.flags&ClockTrace::Posted)) continue;
        assert(posted<h.windows.size());
        const auto &v=h.windows[posted];
        assert((r.flags&ClockTrace::Open) && r.opened==v.start && r.number==v.number && r.channel==v.channel);
        // The simulated clock stands still during synchronous callbacks. Match the low word at message receipt, allowing 32-bit wrap.
        assert((r.calls&1) && r.call41==uint32_t(h.received41.at(posted)) && r.done41==r.call41);
        assert(r.posted==r.call41);
        if (posted<h.ends.size()) {
            assert((r.flags&ClockTrace::Ended) && r.ended==h.ends[posted]);
            assert((r.calls&2) && r.call43==uint32_t(h.received43.at(posted)) && r.done43==r.call43);
            assert(int32_t(r.call43-r.ended)>=0);
        }
        if (v.channel!=161) assert(r.operation);
        ++posted;
    }
    const auto visits=countVisits(log,continued);
    assert(visits && visits==s.departures() && posted==h.windows.size() && linkUp);
    assert(continued==s.owner.discovery.at(2+wa::tahoe::DiscoveryProbe::ContinuedWindows));
    until(316);
    s.e.observe();
    const auto wrapped=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    assert(wrapped.slots>64 && wrapped.slot[(wrapped.slots-1)%64].number==h.windows.back().number);
    s.sleep();
}

// Have WCL request home residence, then exercise BSD output and AP input. Derive expected counts only from Ethernet frames
// submitted by the system, accepted by the AP and delivered to BSD. Calls may succeed without a monitor. Never replay old batches to a new one.
template<class Backend> void infraAccounting() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    ReadingManager h(s.e);
    h.host=&s.controller;
    h.setup(s,true,false);
    s.e.direct.sink.monitor=ReadingManager::monitor;
    uint8_t home[16];
    memset(home,161,sizeof home);
    appleSlots(s,h,home);
    auto observe=[&] {
        timer+=120000000;
        s.announce();
        s.tick(6);
        s.e.observe();
        return readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    };
    const auto base=observe();
    assert(base.available && base.schedule.accepted>=2 && base.schedule.changes>=2);
    assert(base.schedule.count==16 && base.schedule.step==4 && !memcmp(home,base.schedule.channels,16));
    const auto up=echo(s.net.cached.bytes,false),down=arp(s.net.cached.bytes,true);
    s.transmit(up);
    s.receive(down);
    auto wrong=up;
    wrong[6]^=2;
    s.queuePacket(wrong);
    s.tick(3);
    appleSlots(s,h,home); // Repeat the request. A subsequent invalid request must leave the previous plan intact.
    h.slot(15,212);
    s.request([&]{ assert(s.e.directRequest(true,129,h.sequence)==kIOReturnBadArgument); });
    const auto after=observe();
    assert(after.available && after.schedule.accepted==base.schedule.accepted+1 &&
           after.schedule.changes==base.schedule.changes && after.schedule.refused==base.schedule.refused+1 &&
           !memcmp(home,after.schedule.channels,16));
    assert(!after.infra.errors && !after.infra.missing);
    for (unsigned i=0;i<5;++i) {
        const unsigned n=i==0 || i==4;
        const auto length=i==0 ? up.size() : i==4 ? down.size() : 0;
        assert(after.packets[i]==base.packets[i]+n && after.bytes[i]==base.bytes[i]+length);
        assert(after.infra.eligible.packets[i]==base.infra.eligible.packets[i]+n &&
               after.infra.eligible.bytes[i]==base.infra.eligible.bytes[i]+length);
        assert(after.infra.submitted.packets[i]==base.infra.submitted.packets[i]+n &&
               after.infra.submitted.bytes[i]==base.infra.submitted.bytes[i]+length);
    }
    s.infra.meter.available=false;
    s.transmit(up);
    const auto absent=observe();
    assert(!absent.available && !absent.packets[0] && !absent.bytes[0]);
    assert(absent.infra.submitted.packets[0]==after.infra.submitted.packets[0]+1);
    s.infra.meter.available=true;
    s.transmit(up);
    const auto again=observe();
    assert(again.available && again.packets[0]==after.packets[0]+1 && again.bytes[0]==after.bytes[0]+up.size());
    assert(again.infra.submitted.packets[0]==after.infra.submitted.packets[0]+2);
    s.sleep();
}

template<class Backend> void managerObservations() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    ReadingManager h(s.e);
    h.host=&s.controller;
    h.setup(s);
    auto &sink=s.e.direct.sink;
    sink.monitor=ReadingManager::monitor;
    sink.lookup=ReadingManager::lookup;
    Skywalk::Packet flow{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(flow)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<64); s.tick(); }
    const auto observe=[&]() {
        timer+=270000000;
        s.tick(6);
        s.e.observe();
        return readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    };
    const auto before=observe();
    assert(before.available && !before.packets[0] && before.compared && !before.different);
    uint8_t seq[16];
    memset(seq,6,16);
    seq[0]=149;
    seq[15]=0;
    h.advertise(s,true,seq);
    const auto after=observe();
    assert(after.available && after.different);
    for (unsigned i=0;i<5;++i)
        assert(!after.packets[i] && !after.bytes[i] && !after.infra.eligible.packets[i]);
    assert(after.rates[0]==0x10000000bULL && !after.rates[1] && after.rates[2]==390000000);
    auto &sample=after.rate[(after.samples-1)%16];
    assert(sample.valid && sample.values[2]==after.rates[2] && uint32_t(sample.at)==after.stampLo);
    const auto &m=after.peer[0];
    assert(h.asking==1 && m.status==PeerReading::Valid && m.diff==0x8001);
    assert(m.system[0]==149 && !m.system[15] && m.cached[0]==6 && m.cached[15]==6);
    assert(after.lastDiff.key==m.key && after.lastDiff.diff==m.diff);
    h.unavailable=true;
    const auto missing=observe();
    assert(!missing.available && !missing.packets[0] && missing.peer[0].status!=PeerReading::Valid);
    assert(!missing.rates[0] && !missing.rates[2] && !missing.rate[(missing.samples-1)%16].valid);
    assert(!missing.peer[0].diff && missing.lastDiff.diff==0x8001 && h.cached && h.asking==1);
    PeerReading invalid{};
    uint32_t one[3]={1,6,8};
    invalid.copy(one,33);
    assert(invalid.status==PeerReading::Malformed);
    h.activate(s,false);
    s.tick(6);
    s.sleep();
}
}
