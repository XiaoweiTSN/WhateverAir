#pragma once
#include "direct_visits.hpp"
#ifdef WA_EVENT_PROBE
#include "timing.hpp"
#endif

namespace discovery_tests {
// Archive 04/15 models only the experimental intersection of permissions. Never infer country rules from it.
template<class Backend> void replayRestrictedChannels() {
    struct Restricted : Backend {
        static const Region &defaults() {
            static const Region map=[] {
                auto r=Backend::defaults();
                for (unsigned i=0;i<r.count;++i)
                    if (r.rules[i].primary==149) r.rules[i].active=false;
                if (!r.find(44)) r.rules[r.count++]={44,0,true,true,false};
                if (!r.find(52)) r.rules[r.count++]={52,0,false,true,true};
                return r;
            }();
            return map;
        }
        Restricted() : Backend(defaults()) {}
    };
    auto host=networkHost<Restricted>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,false);
    const uint8_t stale[16]={6,149,149,149,149,149,44,44,6,149,149,149,149,149,44,44};
    h.advertise(s,true,stale);
    for (auto channel:{149u,52u}) {
        Manager invalid;
        for (unsigned i=0;i<16;++i) invalid.slot(i,i==1 ? channel : 6);
        s.request([&]{ assert(s.e.directRequest(true,129,invalid.sequence)!=kIOReturnSuccess); });
    }
    for (unsigned i=0;h.windows.size()<2;++i) { assert(i<150); s.tick(); }
    assert(h.windows.back().channel==6 && !h.current.shares(h.windows.back()));
    appleSlots(s,h,{6,6,44,44,44,44,44,44,6,6,44,44,44,44,44,44});
    for (unsigned i=0;!h.open || h.windows.back().channel!=44;++i) { assert(i<400); s.tick(); }
    h.expectedChannel=44;
    h.advertise(s,true);
    Skywalk::Packet data{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(data)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<120); s.tick(); }
    s.request([&]{ assert(h.pullCurrent(&data)); });
    for (unsigned i=0;!data.disposed;++i) { assert(i<120); s.tick(); }
    assert(h.reports==std::vector<unsigned>{1} && s.access.directFrames.size()==1);
    assert(s.access.directFrames.front().channel==44);
    for (const auto &w:h.windows) assert(w.channel==6 || w.channel==44);
    for (const auto &f:s.access.broadcasts) assert(f.channel==6 || f.channel==44);
    s.sleep();
}

// A6 control. Inject high-priority AWDL and NAN only from external 434 samples.
// The driver exposes four infrastructure counters. Use a real 434 to verify BE and hardware ACKs stay out of W.
template<class Backend> void replayCounters() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true);
    const auto query=[&] {
        TrafficModel::Report r{};
        s.request([&] {
            uint32_t low=~0u;
            assert(!s.e.lowLatency(&low) && low==0);
            assert(!s.e.trafficCounters(&r,56));
        });
        assert(r.ns==mach_continuous_time() && !r.direct && !r.nan);
        return r;
    };
    const auto initial=query();
    Skywalk::Packet tx{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(tx)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<140); s.tick(); }
    s.request([&]{ assert(h.pullCurrent(&tx)); });
    for (unsigned i=0;!tx.disposed;++i) { assert(i<140); s.tick(); }
    s.injectAt(h.airData(h.ethernet(false)),161);
    s.tick(4);
    assert(h.delivered.size()==1 && h.reports==std::vector<unsigned>{1});
    TrafficModel current(initial);
    assert(!current.read(query()) && !current.realtime);

    TrafficModel wcl({});
    std::vector<uint8_t> sent;
    auto apply=[&](TrafficModel::Report report,bool ok=true) {
        if (!wcl.read(report,ok)) return;
        sent.push_back(wcl.realtime);
        s.request([&]{ assert(!s.e.configureLink(436,&sent.back(),1)); });
        s.tick(2);
    };
    apply({0,0,0,0,8,0,4000000000ULL});
    assert(wcl.idle && !wcl.realtime && sent.empty());
    // Both sampling errors show up at the strict 4 s boundary. At 0.9 s either can set the real-time flag.
    TrafficModel twice({}),wrongClock({});
    assert(twice.read({0,0,0,0,16,0,4000000000ULL}) && twice.idle);
    assert(wrongClock.read({0,0,0,0,8,0,4000000}) && !wrongClock.idle);
    apply({0,0,0,0,17,0,8000000000ULL});
    assert(wcl.idle && wcl.realtime);
    apply({0,0,0,0,18,0,12000000000ULL});
    assert(wcl.idle && wcl.realtime);
    apply({0,0,0,0,18,0,16000000000ULL});
    assert(wcl.idle && !wcl.realtime && (sent==std::vector<uint8_t>{1,0}));
    apply({1,0,1,0,18,0,16900000000ULL});
    apply({},false);
    assert(!wcl.idle && wcl.realtime && wcl.last.tx==1 && (sent==std::vector<uint8_t>{1,0,1}));
    apply({1,0,1,0,18,1,20900000000ULL});
    assert(wcl.idle && wcl.realtime && sent.size()==3);
    s.sleep();
}

// On 25G332, monitorAWEvents only checks shouldRunElection. Later system events establish actual master changes.
// Use system receipt of 41. Neither 129 nor chip-reported readiness can reset the timer.
struct EventWatch {
    uint64_t enabled,quietExit;
    bool check(const Observer &m,uint64_t now,unsigned state) const {
        if ((state&0xe)!=2 || m.received41.empty()) return false;
        const auto old=[&](uint64_t then) { return now>=then && (now-then)/1000>=1025; };
        return old(enabled) && old(quietExit) && old(m.received41.back());
    }
};

// Pair a real manager scan with a schedule gap unrelated to scanning. Separate scan time,
// gap-triggered election checks, parent updates and cache revocation. Never elect merely on scan start.
template<class Backend> void replayWindowLoss() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    const auto enabled=timer/1000;
    h.setup(s);
    Skywalk::Packet tx{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(tx)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<120); s.tick(); }
    const auto terminals=s.scanStatus.size(),before=h.windows.size();
    const auto scans=s.access.searches;
    const auto last=h.received41.back();
    EventWatch watch{enabled,enabled};
    s.holdScan();
    s.requestScan({161});
    for (unsigned i=0;s.access.searches==scans;++i) { assert(i<320); s.tick(); }
    assert(!h.open && h.cached && h.windows.size()==before);
    appleSlots(s,h,{});
    s.finishScan();
    for (unsigned i=0;s.scanStatus.size()==terminals;++i) { assert(i<1400); s.tick(); }
    assert(!s.scanStatus.back() && !h.open && h.cached);
    // The 822608 us gap from historical logs tests the effect of that duration independently.
    assert(!watch.check(h,last+822608,2) && !watch.check(h,last+1024999,2));
    assert(watch.check(h,last+1025000,2) && !watch.check(h,last+1025000,0));
    watch.quietExit=last+600000;
    assert(!watch.check(h,last+1424000,2));
    for (unsigned i=0;timer/1000<last+1625000;++i) { assert(i<2000); s.tick(); }
    assert(h.received41.size()==before && watch.check(h,timer/1000,2));
    assert(h.cached && !h.sampleActivity(s) && !tx.submitted);
    // After rescheduling, receipt of 41 ends the gap. Only a new election identifies a new parent.
    appleSlots(s,h,{6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6});
    for (unsigned i=0;!h.open;++i) { assert(i<180); s.tick(); }
    assert(!watch.check(h,timer/1000,2) && !(h.windows.back().parent==h.other));
    h.advertise(s,true);
    h.elect(s,1,h.current.fw);
    for (unsigned i=0;!h.open || !(h.windows.back().parent==h.other);++i) { assert(i<250); s.tick(); }
    assert(h.cached && h.asking==1 && h.notifications==std::vector<unsigned>{1});
    s.sleep();
}

// Start with the most common observed pair. SET 143 uses the first capability announcement, then vary only TLV 18.
// Standalone mode exposes all shared slots without imposing a particular home protection policy on other radios.
template<class Backend> void replaySequences() {
    auto host=networkHost<Backend>();
    auto &s=*host;
#ifdef WA_EVENT_PROBE
    ReadingManager h(s.e);
    h.host=&s.controller;
#else
    Skywalk h(s.e);
#endif
    h.setup(s,false,false);
#ifdef WA_EVENT_PROBE
    s.e.direct.sink.lookup=ReadingManager::lookup;
#endif
    const uint8_t snapshot[16]={149,149,149,149,0,0,0,0,6,149,149,149,0,0,0,0};
    const uint8_t live[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    h.advertise(s,true,snapshot);
    Skywalk::Packet packet{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(packet)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<120); s.tick(); }
    assert(!memcmp(h.current.requested,snapshot,16));
    h.advertise(s,true,live);
    s.request([&]{ assert(h.createFlow(packet)); });
    assert(h.asking==1 && h.cached && !memcmp(h.current.requested,snapshot,16));
    appleSlots(s,h,live);
    const auto start=timer;
    unsigned seen=0,shared=0,old=0;
    // Intersect received STARTs. Wrong bands and stale snapshots cannot stand in for a live peer.
    while (seen!=0xffff) {
        assert(timer-start<2500000000ULL);
        s.tick();
        if (!h.open) continue;
        auto w=h.windows.back();
        const auto i=w.number/4%16;
        if (w.channel!=live[i] || (seen&(1u<<i))) continue;
        seen|=1u<<i;
        assert(h.current.shares(w));
        if (w.channel==149) {
            shared|=1u<<i;
            if (h.current.requested[i]==149) old|=1u<<i;
        }
        w.flags^=0x2018;
        assert(!h.current.shares(w));
    }
    assert(shared==0x3e3f && old==0x0e0f && (shared^old)==0x3030);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    auto trace=readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    const auto &p=trace.peer[0];
    assert(p.status==PeerReading::Valid && p.diff==0xf0f0);
    for (unsigned i=0;i<16;++i) assert(p.system[i]==live[i] && p.cached[i]==snapshot[i]);
#endif
    // The reverse change also invalidates old permissions. Inject only when actually listening on channel 6.
    while (!h.open || h.windows.back().channel!=6) { assert(timer-start<3500000000ULL); s.tick(); }
    uint8_t gone[16]{};
    gone[1]=149;
    h.advertise(s,true,gone);
    assert(h.open && !h.current.shares(h.windows.back()) && h.current.requested[8]==6);
    s.request([&]{ assert(!h.pullCurrent(&packet)); });
    assert(!packet.submitted && s.access.directFrames.empty());
    assert(h.asking==1 && h.cached);
    s.sleep();
}

// Minimal common constraints from cases 13, 19, 23 and 24c. The active peer uses 6 while an observer updates
// its 149 sequence. Both share the last local 41 but keep schedules, activity, setup requests and data independent.
template<class Backend> void replayBystander() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    struct Two : Skywalk {
        Skywalk bystander;
        explicit Two(Endpoint &e) : Skywalk(e),bystander(e) { bystander.other.bytes[5]=0x33; }
    } a(s.e);
    auto &b=a.bystander;
    a.setup(s);
    s.e.direct.sink.action=[](void *obj,const uint8_t *p,size_t n,const ActionMetadata &meta) {
        auto &first=*static_cast<Two *>(static_cast<Skywalk *>(obj));
        auto &second=first.bystander;
        assert(first.watch->inGate() && n>=16);
        auto &peer=!memcmp(p+10,second.other.bytes,6) ? second : static_cast<Skywalk &>(first);
        return peer.ingest(p,n,meta,first);
    };
    Skywalk::Packet tx{a.ethernet(true)};
    s.request([&]{ assert(a.createFlow(tx)); });
    for (unsigned i=0;!a.cached;++i) { assert(i<120); s.tick(); }
    const uint8_t social[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    const auto last=a.current.fw;
    s.holdDirect();
    b.advertise(s,true,social);
    assert(a.current.shares(a.windows.back()) && !b.current.shares(a.windows.back()));
    s.request([&]{ assert(a.pullCurrent(&tx)); });
    for (unsigned i=0;!s.heldDirectCount();++i) { assert(i<60); s.tick(); }
    b.advertise(s,true);
    b.advertise(s,true,social);
    assert(a.current.fw==last && a.heard.size()==1 && b.heard.size()==3);
    assert(a.asking==1 && a.cached && !b.asking && !b.cached && !b.lastQueue && !tx.disposed);
    assert(s.access.directFrames.size()==1 && s.access.directFrames.front().channel==6);
#ifdef WA_HT20
    a.check(s.access.directFrames.front().bytes,false,true);
#else
    a.check(s.access.directFrames.front().bytes);
#endif
    s.releaseDirect(true);
    for (unsigned i=0;!tx.disposed;++i) { assert(i<60); s.tick(); }
    assert(a.returned==1 && a.reports==std::vector<unsigned>{1} && !b.lastCompletion);
    s.sleep();
}

// Compute boundaries from manager receipt of 41 and announcements. Use modern regular unicast for this peer.
template<class Backend> void replaySync() {
    using Sync=Observer::SyncReport;
    assert(!Sync::synced(-6554) && Sync::synced(-6553));
    Observer::Window low{0,2,0xfffffff0,6,8};
    Sync wrap{uint32_t(low.start+7150),0,0,60,16,0,4};
    assert(wrap.difference(low)==6554 && !Sync::synced(wrap.difference(low)));
    --wrap.us;
    assert(wrap.difference(low)==6553 && Sync::synced(wrap.difference(low)));
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet tx{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(tx)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<120); s.tick(); }
    const auto w=h.windows.back();
    const auto start=h.localTree.slotStart(timer/1000);
    auto frame=h.neighbour(h.localTree.counter(start));
    frame[22]=32;
    // 64 TU extended window, 60 TU countdown, RX 18.5 ms late. Difference is 18500-4096+3500.
    assert(h.open && timer/1000<start+18500);
    timer=(start+18500)*1000;
    const auto elapsed=uint32_t(timer/1000)-w.start;
    s.injectTimed(frame,6);
    s.tick(2);
    assert(h.heard.size()==2 && h.current.measured && h.current.difference==int32_t(elapsed-596));
    assert(!Sync::synced(h.current.difference) && !h.sampleActivity(s));
    s.request([&]{ assert(h.pullCurrent(&tx)); });
    for (unsigned i=0;!tx.disposed;++i) { assert(i<60); s.tick(); }
    assert(h.reports==std::vector<unsigned>{1} && h.cached && s.access.directFrames.size()==1);
    s.sleep();
}

// Separate two regular-peer timelines for unicast reception and unacknowledged TX completion.
// Submit one delete per activity sample. Wait for 51/3 before marking the cache removed.
template<class Backend> void replayInactivity(bool rx) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet packet{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(packet)); });
    const auto wait=[&](uint64_t t) {
        for (unsigned i=0;timer<t;++i) { assert(i<4000); s.tick(); }
    };
    wait(h.lastAttempt+2800000000ULL);
    assert(h.cached && !h.lastQueue && !h.lastUnicast && !h.lastCompletion);
    if (rx) {
        h.defer=true;
        auto frame=h.airData(h.ethernet(false));
        s.injectAt(frame,6);
        s.tick(5);
        assert(h.lastUnicast && h.held.size()==1 && h.delivered.empty());
        const auto last=h.lastUnicast;
        frame[1]|=8;
        s.injectAt(frame,6);
        s.tick(4);
        assert(h.lastUnicast==last);
        uint8_t confirm[12]{1};
        memcpy(confirm+4,h.heard.back().data()+10,6);
        s.request([&]{ assert(!h.presenceDone(confirm)); });
        assert(h.delivered.size()==1 && h.lastUnicast==last);
    } else {
        s.holdNext();
        auto *tx=&packet;
        s.request([&]{ assert(h.offer(&tx,1)==1); });
        for (unsigned i=0;s.access.directFrames.empty();++i) { assert(i<140); s.tick(); }
        wait(h.lastAttempt+3100000000ULL);
        assert(!h.sampleActivity(s) && !packet.completed);
        s.receipt(false);
        s.tick(5);
        assert(packet.completed && h.lastCompletion>h.lastQueue && h.reports==std::vector<unsigned>{0});
    }
    const auto last=rx ? h.lastUnicast : h.lastCompletion;
    wait((rx ? h.lastAttempt : h.lastQueue)+3001000000ULL);
    assert(!h.sampleActivity(s) && h.cached);
    wait(last+3001000000ULL);
    h.advertise(s,true);
    assert(h.current.measured && h.cached && h.notifications.size()==1);
    assert(h.sampleActivity(s) && h.removing && h.cached && !h.sampleActivity(s));
    for (unsigned i=0;h.cached;++i) { assert(i<120); s.tick(); }
    assert(!h.removing && h.current.present && !h.sampleActivity(s));
    assert((h.notifications==std::vector<unsigned>{1,3}));
    s.sleep();
}

// Inject only the end-to-recovery delay from slot 1392. It cannot establish actual TX_FREE latency.
// With late completion and scanning together, verify home protection, scan completion and system dequeue separately.
template<class Backend> void replayDelayedReturn() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    Skywalk::Packet tx{h.ethernet(true)};
    auto *first=&tx;
    s.holdDirect();
    s.request([&]{ assert(h.offer(&first,1)==1); });
    for (unsigned i=0;!s.heldDirectCount();++i) { assert(i<500); s.tick(); }
    assert(h.open && ap.asleep && ap.directFrames.size()==1);
    for (unsigned i=0;h.open;++i) { assert(i<120); s.tick(); }
    const auto end=h.received43.back();
    const auto before=ap.searches;
    const auto scans=s.scanStatus.size();
    const auto starts=h.windows.size();
    s.requestScan({161});
    for (unsigned i=0;timer/1000<end+222258;++i) {
        assert(i<400 && !h.open && ap.asleep && !tx.disposed);
        assert(h.windows.size()==starts && ap.searches==before && ap.directFrames.size()==1);
        assert(s.scanStatus.size()==scans);
        s.tick();
    }
    s.releaseDirect(false);
    // Scan return may send another PM0. Isolate this visit's wake before scanning starts.
    for (unsigned i=0;!ap.wakeFrames;++i) {
        assert(i<160 && ap.searches==before);
        s.tick();
    }
    assert(ap.dozeFrames==1 && ap.wakeFrames==1 && !ap.asleep);
    for (unsigned i=0;s.scanStatus.size()==scans;++i) { assert(i<1600); s.tick(); }
    assert(tx.disposed && h.reports==std::vector<unsigned>{0} && h.returned==1);
    assert(!s.scanStatus.back() && ap.searches==before+1 && !ap.asleep && linkUp);
    assert(ap.directFrames.size()==1 && h.received43.back()==end);
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}
}
