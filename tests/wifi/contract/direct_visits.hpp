#pragma once
#include "skywalk_data.hpp"

namespace discovery_tests {
// Measured 25G332 sequence 129. Use the peer's own on-air schedule to compute overlap independently.
template<class S> void appleSlots(S &s,Skywalk &h,const uint8_t (&channels)[16]) {
    for (unsigned i=0;i<16;++i) h.slot(i,channels[i]);
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
}

// Cache before contact. Receive first, return to a disjoint home slot, then let Apple request genuine home service.
template<class Backend> void independentBinding() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    DataManager a;
    a.start(s,true);
    const auto plan=[&](uint8_t channel) {
        for (unsigned i=0;i<16;++i) a.slot(i,channel);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    };
    plan(0);
    s.tick(5);
    assert(!a.open && a.requestPeer(s,0,6));
    for (unsigned i=0;!a.cached;++i) { assert(i<40); s.tick(); }
    assert(!a.open && a.notifications==std::vector<unsigned>{1});
    const auto initial=s.peerChanges();
    plan(6);
    for (unsigned i=0;!a.open;++i) { assert(i<1500); s.tick(); }
    assert(a.windows.back().channel==6 && s.peerChanges()==initial);
    // Schedule RX preparation at 41 even without TX, without waiting another millisecond or enqueue.
    assert(task.deadline && task.deadline<=timer);
    s.tick(3);
    assert(s.servesPeer(6) && s.access.directFrames.empty());
    const auto rx=a.ethernet(false);
    s.injectAt(a.airData(rx),6);
    s.tick(2);
    assert(a.delivered==std::vector<Bytes>{rx});
    const auto afterRx=s.peerChanges();
    plan(161);
    for (unsigned i=0;!a.open || a.windows.back().channel!=161;++i) { assert(i<180); s.tick(); }
    assert(a.offer(s,93));
    s.tick(6);
    assert(a.cached && a.done.empty() && s.access.directFrames.empty());
    assert(s.peerChanges()==afterRx && s.servesPeer(6));
    assert(a.requestPeer(s,6,161));
    for (unsigned i=0;a.done.empty();++i) { assert(i<180); s.tick(); }
    assert(a.done==std::vector<uint64_t>{93} && s.servesPeer(161));
    assert(s.access.directFrames.size()==1 && s.access.directFrames.back().channel==161);
    assert(a.requestPeer(s,2));
    for (unsigned i=0;a.cached;++i) { assert(i<40); s.tick(); }
    assert(!s.servesPeer(161) && a.notifications.back()==3 && !a.wrongState && linkUp);
    s.sleep();
}

// 25G332 still pairs 41/43 per window for consecutive same-channel slots in one 129.
// Device RX runs after the boundary. Deliver frames arriving before the next START too.
template<class Backend> void continuousResidence() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    assert(h.open && h.windows.size()==1 && s.soloTunes()==1);
    appleSlots(s,h,{6,6,6,6,0,6,149,149,149,149,149,149,149,149,149,149});
    auto rx=h.ethernet(false);
    auto in=h.airData(rx);
    const auto baseline=timer;
    for (unsigned i=1;i<=3;++i) {
        timer=baseline+uint64_t(i)*65536000;
        in[22]=uint8_t(i<<4);
        s.injectAt(in,6);
        s.tick(3);
        assert(h.delivered.size()==i && h.delivered.back()==rx);
        assert(h.open && h.ends.size()==i && h.windows.size()==i+1);
        assert(h.windows.back().number==i*4 && h.windows.back().channel==6);
        assert(s.soloTunes()==1);
    }
    // Stop TX on empty slots. Reentry on 6 can reuse confirmed tuning. Changing bands requires a retune.
    for (unsigned i=0;h.open;++i) { assert(i<120); s.tick(); }
    const auto sent=s.access.broadcasts.size();
    for (unsigned i=0;h.windows.size()<5;++i) {
        assert(i<120 && !h.open && h.ends.size()==4 && s.access.broadcasts.size()==sent);
        s.tick();
    }
    assert(uint32_t(h.windows.back().start-h.ends[3])>=65536);
    assert(h.windows.back().number==20 && h.windows.back().channel==6 && s.soloTunes()==1);
    for (unsigned i=0;h.windows.size()<8;++i) { assert(i<310); s.tick(); }
    assert(h.windows.back().number==32 && h.windows.back().channel==149 && s.soloTunes()==2);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &d=s.owner.discovery;
    assert(d.at(159)==3 && d[160]==1 && d[161]==5);
#endif
    s.injectAt(in,6);
    s.tick(2);
    assert(h.delivered.size()==3);
    // After background scanning reconfirm location even on the same channel.
    s.requestScan({161});
    for (unsigned i=0;s.scanStatus.empty() || !h.open || s.soloTunes()<3;++i) { assert(i<400); s.tick(); }
    assert(!s.scanStatus.back() && h.windows.back().channel==149 && s.soloTunes()==3);
    h.activate(s,false);
    s.tick(8);
    assert(!h.open && h.ends.size()==h.windows.size());
    s.sleep();
}

// All 16 slots share a channel. Expiry runs before hardware RX, so preserve the first batch each cycle.
template<class Backend> void fullResidenceCycle() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    const auto start=timer;
    auto rx=h.ethernet(false);
    auto frame=h.airData(rx);
    for (unsigned i=1;i<=32;++i) {
        timer=start+uint64_t(i)*65536000;
        frame[22]=uint8_t(i<<4);
        frame[23]=uint8_t(i>>4);
        s.injectAt(frame,149);
        s.injectAt(frame,6);
        s.tick(5);
        assert(h.delivered.size()==i && h.delivered.back()==rx);
        assert(h.open && h.windows.size()==i+1 && h.ends.size()==i);
        assert(h.windows.back().number==4*i && h.windows.back().channel==6 && s.soloTunes()==1);
    }
    h.activate(s,false);
    s.tick(6);
    s.injectAt(frame,6);
    s.tick(3);
    assert(h.delivered.size()==32 && !h.open && h.windows.size()==h.ends.size());
    s.sleep();
}

// Apple caches peers even when unassociated. Observe inter-slice traffic via 201 and air, with exactly one 237.
// Cover intra-band and cross-band resumes plus cancellation between slices without fabricating AP or PM traffic.
template<class Backend> void standaloneScanGaps() {
    WirelessAp low;
    low.channel=1;
    low.address=router;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    ap.neighbour=&low;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet flow{h.ethernet(true)};
    s.request([&]{ assert(h.createFlow(flow)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<64); s.tick(); }
    const auto rx=h.ethernet(false);
    for (unsigned pass=0;pass<3;++pass) {
        WirelessAp::ObservedScan observed{};
        ap.observed=&observed;
        const auto seen=[&](const WirelessAp &point) {
            unsigned count=0;
            for (const auto &b:s.beacons)
                if (b[0x27]==point.channel && !memcmp(b.data()+0x29,point.address,6)) ++count;
            return count;
        };
        s.beacons.clear();
        const auto first=ap.searches;
        const auto terminals=s.scanStatus.size();
        const auto starts=h.windows.size();
        s.requestScan({1,6,161});
        // Delay the last worker run until 19.7 s after accepting 441. Completion remains within hardware limits.
        if (pass==2) timer+=19700000000ull;
        for (unsigned i=0;s.beacons.empty() || !h.open || h.windows.size()==starts;++i) {
            assert(i<350 && s.scanStatus.size()==terminals);
            s.tick();
        }
        assert(ap.searches==first+1 && h.cached && h.windows.back().channel==6);
        assert(seen(low)==1 && !seen(ap) && observed.mode[1] && !observed.mode[6] && !observed.mode[161]);
        auto frame=h.airData(rx);
        frame[22]=uint8_t((1+pass)<<4);
        s.injectAt(frame,6);
        s.tick(3);
        assert(s.scanStatus.size()==terminals && h.delivered.size()==1+pass && h.delivered.back()==rx);
        assert(!linkUp && !ap.dozeFrames && !ap.wakeFrames);
        if (!pass) s.request([&]{ assert(!s.e.cancel()); });
        Skywalk::Packet outstanding{h.ethernet(true)};
        if (pass==2) {
            // Hold one completion between slices. Respect system expiry without reusing hardware early.
            auto *packet=&outstanding;
            s.holdNext();
            s.request([&]{ assert(h.offer(&packet,1)==1); });
            for (unsigned i=0;ap.directFrames.empty();++i) { assert(i<36); s.tick(); }
            assert(!outstanding.disposed && ap.searches==first+1);
            timer+=300000000;
            s.tick(3);
            assert(s.scanStatus.size()==terminals+1 && s.scanStatus.back()==0xe00002d6u);
            assert(!outstanding.disposed && ap.searches==first+1);
            s.receipt(true);
        }
        for (unsigned i=0;s.scanStatus.size()==terminals;++i) { assert(i<600); s.tick(); }
        s.tick(20);
        const bool complete=pass==1;
        const uint32_t code=complete ? 0 : pass ? 0xe00002d6u : 0xe00002ebu;
        assert(s.scanStatus.size()==terminals+1 && s.scanStatus.back()==code);
        assert(seen(low)==1 && seen(ap)==unsigned(complete));
        assert(bool(observed.mode[6])==complete && bool(observed.mode[161])==complete);
        if (!complete) assert(ap.searches==first+1);
        if (pass==2) assert(outstanding.disposed);
        assert(h.cached && !h.wrongState && !flow.submitted && !ap.dozeFrames && !ap.wakeFrames);
        ap.observed=nullptr;
    }
    // 25G332 requests both bands during standalone RX. Observe probes on air and windows after each return.
    const std::initializer_list<uint8_t> bands[]={
        {1,2,3,4,5,6,7,8,9,10,11,12,13},
        {36,40,44,48,52,56,60,64,149,153,157,161,165}
    };
    for (const auto &band:bands) {
        WirelessAp::ObservedScan observed{},expected{};
        for (const auto ch:band) {
            const auto *rule=Backend::defaults().find(ch);
            if (rule) expected.visit(ch,rule->active && !rule->dfs && (!rule->indoor || Backend::defaults().indoors));
        }
        ap.observed=&observed;
        const auto before=timer;
        const auto terminals=s.scanStatus.size();
        auto scans=ap.searches;
        unsigned gaps=0;
        s.holdScan();
        s.requestScan(band);
        while (s.scanStatus.size()==terminals) {
            for (unsigned i=0;ap.searches==scans;++i) { assert(i<300); s.tick(); }
            ++scans;
            assert(ap.searches==scans && !h.open && !linkUp);
            const auto windows=h.windows.size();
            timer+=66000000; // Allow firmware dwell. Hardware reports completion separately.
            s.finishScan();
            for (unsigned i=0;h.windows.size()==windows && s.scanStatus.size()==terminals;++i) {
                assert(i<250 && ap.searches==scans);
                s.tick();
            }
            if (s.scanStatus.size()!=terminals) break;
            assert(h.open && h.windows.back().channel==6 && h.cached);
            const auto count=h.delivered.size();
            s.injectAt(h.airData(rx),6);
            s.tick(2);
            assert(ap.searches==scans && h.delivered.size()==count+1 && h.delivered.back()==rx);
            ++gaps;
            s.holdScan();
        }
        ap.observed=nullptr;
        assert(gaps && s.scanStatus.size()==terminals+1 && !s.scanStatus.back() && timer-before<20000000000ull);
        assert(!memcmp(expected.mode,observed.mode,sizeof expected.mode) && !ap.dozeFrames && !ap.wakeFrames);
    }
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.discovery.at(162)==ap.searches && s.owner.discovery.at(163)>=h.delivered.size());
#endif
    s.sleep();
}

// Standalone direct RX works between visits while still physically listening.
// Inject three groups in empty slots to check stale channel, retry deduplication and post-scan invalidation.
template<class Backend> void receiveBetweenWindows() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    appleSlots(s,h,{6,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0});
    const auto rx=h.ethernet(false);
    auto frame=h.airData(rx);
    for (const auto ch:{6u,149u}) {
        for (unsigned i=0;!h.open || h.windows.back().channel!=ch;++i) { assert(i<200); s.tick(); }
        for (unsigned i=0;h.open;++i) { assert(i<100); s.tick(); }
        const auto n=h.delivered.size(),air=s.access.broadcasts.size();
        const auto ended=timer;
        s.tick(); // Managed firmware completes release on its next callback.
        s.injectAt(frame,ch==6 ? 149 : 6);
        s.tick();
        assert(h.delivered.size()==n);
        s.injectAt(frame,ch);
        s.tick();
        assert(h.delivered.size()==n+1 && h.delivered.back()==rx);
        frame[1]=8;
        s.injectAt(frame,ch);
        s.tick();
        assert(timer-ended<65000000);
        frame[1]=0;
        frame[22]+=16;
        assert(h.delivered.size()==n+1 && !h.open && s.access.broadcasts.size()==air);
        assert(h.windows.size()==h.ends.size() && s.access.directFrames.empty());
    }
    appleSlots(s,h,{});
    const auto scans=s.scanStatus.size();
    s.requestScan({6});
    for (unsigned i=0;s.scanStatus.size()==scans;++i) { assert(i<2000); s.tick(); }
    assert(!s.scanStatus.back());
    s.tick(8);
    s.injectAt(frame,149);
    s.tick(4);
    assert(!h.open && h.delivered.size()==2);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &probe=s.owner.discovery;
    assert(probe.at(144)==2 && probe[145]==2 && probe[147]==1);
#endif
    s.sleep();
}

template<class S> void prepareLinked(S &s,Skywalk &h,uint8_t channel) {
    s.connect();
    h.setup(s,true);
    const uint8_t other[16]={161,channel,channel,0,0,0,0,0,channel,channel,channel,0,0,0,0,0};
    h.advertise(s,true,other);
    s.request([&]{ h.automatic(s.e,0); }); // Only the schedule is set. Periodic announcements have not yet been requested.
    appleSlots(s,h,{149,149,149,0,0,0,0,0,6,149,149,0,0,0,0,0});
    for (unsigned i=0;h.open;++i) { assert(i<100); s.tick(); }
    const auto start=timer;
    for (unsigned i=0;timer-start<1100000000;++i) { assert(i<1200); s.tick(); }
    auto &ap=s.access;
    assert(h.windows.size()==1 && h.ends.size()==1 && !ap.dozeFrames && !ap.asleep);
}

// Idle 25G332 keeps all 225 slots selected with two departures from 161 per cycle.
// AP records PM independently. System observes visits only via 41/43. Compare alternating and constant channels.
enum class Background { Observed, Alternating, Single };
template<class Backend> void automaticVisits(Background pattern) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true,false);
    s.request([&]{ h.automatic(s.e,UINT32_MAX,30200); });
    if (pattern==Background::Observed)
        appleSlots(s,h,{149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161});
    else if (pattern==Background::Alternating)
        appleSlots(s,h,{6,149,6,149,6,149,6,149,6,149,6,149,6,149,6,149});
    else appleSlots(s,h,{149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149});
    auto &ap=s.access;
    auto beacon=timer,refresh=timer;
    const auto start=timer;
    unsigned changes=0;
    // Count actual 41 notifications over ten cycles. One PM1 can span several logical windows.
    constexpr auto last=uint32_t((10*16-1)*4);
    while (h.windows.back().number<last && timer-start<10485760000ULL) {
        assert(timer-start<11534336000ULL);
        if (!ap.asleep && timer-beacon>102400000) { s.announce(); beacon=timer; }
        if (timer-refresh>=420000000) {
            s.request([&]{ h.automatic(s.e,UINT32_MAX,++changes&1 ? 39100 : 30200); });
            refresh=timer;
        }
        s.tick();
    }
    unsigned six=0,high=0;
    uint32_t previous=0;
    for (const auto &w:h.windows) {
        if (previous) assert(uint32_t(w.start-previous)<=1024000);
        previous=w.start;
        six+=w.channel==6;
        high+=w.channel==149;
    }
    assert(!h.logged && !h.asking && !h.cached && linkUp && high>=9);
    if (pattern!=Background::Single) assert(six>=9);
    for (unsigned i=1;i<h.windows.size();++i)
        assert(h.windows[i].number>h.windows[i-1].number);
    phone::check(h.windows.size()==160 && h.windows.back().number==last,
                 "P0-2/automatic","All selected 225 slots must be discoverable in each valid 129 window for ten cycles");
    assert(ap.dozeFrames && ap.wakeFrames+unsigned(ap.asleep)==ap.dozeFrames);
    s.request([&]{ h.automatic(s.e,0); });
    for (unsigned i=0;ap.asleep;++i) { assert(i<150); s.tick(); }
    assert(ap.dozeFrames==ap.wakeFrames);
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}

// Separate two 149 slots with an empty slot to create demand after return without assuming an announcement cooldown.
enum class Urgent { Once, Selected, Cache, Group };
template<class Backend> void explicitVisit(Urgent why) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    auto &ap=s.access;
    Skywalk h(s.e);
    h.setup(s,true,false);
    s.request([&]{ h.automatic(s.e,UINT32_MAX,30200); });
    const uint8_t high[16]={0,149,0,149};
    appleSlots(s,h,high);
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<1400); s.tick(); }
    if (why==Urgent::Cache) { h.expectedChannel=149; h.advertise(s,true,high); }
    for (unsigned i=0;ap.asleep;++i) { assert(i<100); s.tick(); }
    const auto first=ap.broadcasts.size();
    const auto observedMi=[&](size_t from,uint8_t marker) {
        for (auto i=from;i<ap.broadcasts.size();++i) {
            const auto &f=ap.broadcasts[i];
            if (f.channel==149 && f.bytes.at(30)==3 && f.bytes.at(191)==marker) return true;
        }
        return false;
    };
    assert(!h.open && ap.wakeFrames==1 && observedMi(0,7));
    const auto selected=(h.windows.back().number/4+2)%16;
    const auto home=timer;
    const auto starts=h.received41.size();
    Skywalk::Packet tx{h.ethernet(true,why==Urgent::Group)};
    auto *packet=&tx;
    if (why==Urgent::Once) h.once(s);
    else s.request([&]{
        if (why==Urgent::Cache) assert(h.createFlow(tx));
        if (why==Urgent::Group) assert(h.offer(&packet,1)==1);
        if (why==Urgent::Selected) h.automatic(s.e,1u<<selected);
    });
    // The 250 ms constraint applies to responses. One residence can serve several logical windows with peers throughout.
    while (!ap.asleep) { assert(timer-home<250000000); s.tick(); }
    const auto departure=timer;
    assert(departure-home<250000000);
    assert(ap.dozeFrames==ap.wakeFrames+1);
    while (ap.wakeFrames==1) {
        assert(timer-departure<16*65536000ULL);
        if (why!=Urgent::Cache) assert(timer-home<250000000);
        s.tick();
    }
    assert(h.received41.at(starts)*1000-home<250000000);
    assert(h.windows.back().channel==149 && ap.dozeFrames==2 && !ap.asleep);
    if (why==Urgent::Group) assert(tx.disposed && ap.directFrames.size()==1);
    else if (why==Urgent::Cache) assert(h.cached && !h.logged && ap.directFrames.empty());
    else if (why==Urgent::Once) assert(observedMi(first,9));
    else assert(h.windows.back().number/4%16==selected && observedMi(first,7));
    s.sleep();
}

// The system may request a social-channel announcement or have a flow from an earlier announcement.
// In both cases BSD supplies no packets. The peer sends first.
template<class Backend> void inboundAway(bool cached,bool competing=false) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    s.connect();
    Skywalk h(s.e);
    const uint8_t ch=cached ? 149 : 6;
    h.setup(s,true,cached);
    if (cached) {
        const uint8_t other[16]={161,0,149,0,0,0,0,0,0,0,0,0,0,0,0,0};
        h.advertise(s,true,other);
        Skywalk::Packet future{h.ethernet(true)};
        s.request([&]{ h.automatic(s.e,competing ? UINT32_MAX : 0); assert(h.createFlow(future)); });
        for (unsigned i=0;!h.cached;++i) { assert(i<50); s.tick(); }
        assert(!future.submitted && h.asking==1);
    } else {
        assert(h.heard.empty() && !h.cached);
        s.request([&]{ h.automatic(s.e,UINT32_MAX); });
    }
    // Skip the first off-channel slot if empty or disjoint. Tune for the actual receive window.
    if (cached) appleSlots(s,h,{161,6,149});
    else appleSlots(s,h,{161,0,6});
    for (unsigned i=0;!h.open || h.windows.back().channel==161;++i) { assert(i<1400); s.tick(); }
    assert(linkUp && ap.asleep && s.departures()==1 && h.windows.back().channel==ch);
    // Allow a full 16-slot cycle to satisfy initial residence after joining.
    assert(h.windows.back().number%64==8 && ap.directFrames.empty() && !h.logged && !h.returned);
    if (competing) s.request([&]{ h.automatic(s.e,0); });
    if (!cached) {
        h.expectedChannel=ch;
        h.advertise(s,true);
        assert(!h.cached && !h.asking && h.heard.size()==1);
    }
    const auto rx=h.ethernet(false);
    h.defer=true;
    s.injectAt(h.airData(rx),161);
    s.injectAt(h.airData(rx),ch);
    s.tick(3);
    assert(h.delivered.empty() && h.held.size()==1);
    uint8_t confirm[12]{1};
    memcpy(confirm+4,h.heard.back().data()+10,6);
    s.request([&]{ assert(!h.presenceDone(confirm)); });
    assert(h.delivered==std::vector<Bytes>{rx});
    for (unsigned i=0;ap.asleep || h.open;++i) { assert(i<130); s.tick(); }
    assert(linkUp && ap.wakeFrames==1 && ap.dozeFrames==1 && h.windows.size()==h.ends.size());
    assert(!h.logged && !h.returned && ap.directFrames.empty());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &c=s.owner.discovery;
    assert(c.at(156)==0 && c[157]==unsigned(cached) && c[158]==unsigned(!cached) && c[164]==0);
#endif
    if (!cached) {
        bool seen=false;
        for (const auto &frame:ap.broadcasts) seen|=frame.channel==ch && frame.bytes.at(30)==3;
        assert(seen);
        s.request([&]{ h.automatic(s.e,0); });
    } else {
        assert(h.requestPeer(s,2));
        for (unsigned i=0;h.cached;++i) { assert(i<50); s.tick(); }
    }
    const auto start=timer;
    for (unsigned i=0;timer-start<1100000000;++i) { assert(i<1400); s.tick(); }
    assert(!ap.asleep && ap.dozeFrames==1 && s.departures()==1 && !h.open);
    s.sleep();
}

// AP on 161. Hardware once had grants only for 149 and 6 for about 16 s.
// Learn the peer via announcements. Stay home when idle, then deliver only in overlapping slots.
template<class Backend> void transferAway(uint8_t channel) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    // The reference backend uses firmware control on 149 and host PM1/PM0 across bands on 6.
    if (channel==6) s.hostVisitPower();
    Skywalk h(s.e);
    prepareLinked(s,h,channel);
    auto &ap=s.access;
    auto &air=ap.directFrames;
    const auto infra=s.infra.meter;
    Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    assert(h.waiting && h.asking==1 && !data.disposed);
    for (unsigned i=0;!data.disposed && air.empty();++i) { assert(i<2200); s.tick(); }
    assert(air.size()==1 && air.front().channel==channel);
#ifdef WA_HT20
    h.check(air.front().bytes,false,true);
#else
    h.check(air.front().bytes);
#endif
    assert(linkUp && h.cached && !h.wrongState && h.open && h.windows.back().channel==channel);
    assert(ap.asleep && ap.dozeFrames==1 && !ap.wakeFrames && s.departures()==1);
    const auto rx=h.ethernet(false);
    s.injectAt(h.airData(rx),channel);
    s.tick(4);
    assert(h.delivered==std::vector<Bytes>{rx} && data.disposed && h.returned==1);
    assert(h.reports==std::vector<unsigned>{1});
    for (unsigned i=0;h.open || ap.asleep;++i) { assert(i<200); s.tick(); }
    s.tick(5);
    assert(linkUp && !ap.asleep && ap.dozeFrames==ap.wakeFrames && h.windows.size()==h.ends.size());
    assert(h.windows.size()==2 && h.windows.back().channel==channel);
    // Exclude both AWDL directions and off-channel protection from infrastructure accounting.
    for (unsigned i=0;i<5;++i)
        assert(s.infra.meter.packets[i]==infra.packets[i] && s.infra.meter.bytes[i]==infra.bytes[i]);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &probe=s.owner.discovery;
    assert(probe.at(148)==1 && probe[149]==1 && probe[150]==1 && probe[151]==1);
    assert(!probe[152] && !probe[153] && probe[154] && probe[155]==channel);
    assert(probe.at(156)==1 && !probe[157] && !probe[158] && probe.at(164)==1);
#endif
    s.sleep();
}

// After AP receipt of host PM1, missing ACK, cancellation or ACK too late to tune all require PM0.
enum class Departure { NoAck, Revoke, Late, RevokeOnAck };
template<class Backend> void departureInterrupted(Departure reason) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.hostVisitPower();
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    const auto searches=ap.searches;
    s.holdNext();
    Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    for (unsigned i=0;!ap.asleep;++i) { assert(i<300); s.tick(); }
    if (reason==Departure::Revoke || reason==Departure::RevokeOnAck) appleSlots(s,h,{});
    // Schedule withdrawal and PM1 ACK arrive together. Check cancellation before tuning.
    if (reason==Departure::RevokeOnAck) s.receipt(true);
    s.tick(3);
    assert(!h.open && !data.disposed && ap.directFrames.empty());
    if (reason!=Departure::RevokeOnAck) assert(!ap.wakeFrames);
    if (reason==Departure::Late) {
        // Using only first 41 and simulated time, deliver the ACK with about 17 ms left in the 64 TU EAW.
        const auto elapsed=(uint32_t(timer/1000)-h.windows.front().start)%65536;
        assert(elapsed<48500);
        timer+=uint64_t(48500-elapsed)*1000;
    }
    if (reason!=Departure::RevokeOnAck) s.receipt(reason!=Departure::NoAck);
    for (unsigned i=0;!ap.wakeFrames;++i) { assert(i<80); s.tick(); }
    s.tick(3);
    assert(!ap.asleep && ap.dozeFrames==1 && ap.wakeFrames==1 && linkUp);
    assert(h.windows.size()==1 && ap.searches==searches && ap.directFrames.empty() && !s.departures());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &probe=s.owner.discovery;
    // PM1 implies device acceptance. Require actual return in all four cases and independently count retunes.
    assert(probe.at(148)==1 && !probe[149] && probe[151]==1 &&
           probe[152]==1 && probe[153]==unsigned(reason==Departure::NoAck));
#endif
    appleSlots(s,h,{});
    for (unsigned i=0;!data.disposed;++i) { assert(i<1500); s.tick(); }
    assert(h.returned==1 && h.reports.empty() && !ap.asleep && linkUp && ap.directFrames.empty());
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}

// The backend owns submitted traffic. Wait for its return before choosing PM1 or cancellation.
template<class Backend> void pendingStationFrame(bool cancel) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.hostVisitPower();
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    const auto boots=s.attempts;
    s.holdNext();
    s.transmit(arp(s.localMac,false));
    const Flow station{s.io.active};
    auto pull=[&] {
        assert(linkUp && s.hardwareActive && s.attempts==boots && s.io.runtime);
        return s.io.runtime->pull(station,false);
    };
    assert(pull()!=Pull::Stop);
    Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    for (unsigned i=0;pull()!=Pull::Stop;++i) { assert(i<300); s.tick(); }
    if (cancel) appleSlots(s,h,{});
    s.tick(3);
    assert(linkUp && !ap.dozeFrames && !ap.wakeFrames && !s.departures() && !h.open);
    s.receipt(true);
    if (cancel) {
        s.tick(8);
        assert(!ap.dozeFrames && !ap.wakeFrames && !s.departures() && h.windows.size()==1);
        assert(ap.directFrames.empty() && pull()==Pull::All);
    } else {
        for (unsigned i=0;!ap.wakeFrames;++i) { assert(i<120); s.tick(); }
        s.tick(3);
        assert(ap.dozeFrames==1 && ap.wakeFrames==1 && s.departures()==1);
        assert(data.disposed && ap.directFrames.size()==1 && h.returned==1);
    }
    assert(linkUp && s.attempts==boots && !ap.asleep);
    s.transmit(arp(s.localMac,false));
    s.sleep();
}

// Hold PM0 on the actual return path for both failed PM1 compensation and normal return.
// AP wake alone cannot replace TX completion. Wait for ACK before data or another scan.
template<class Backend> void wakeConfirmation(bool granted,bool success) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.hostVisitPower();
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    const auto searches=ap.searches,sent=ap.outbound;
    const auto boots=s.attempts;
    unsigned failures=0;
    s.onStop=[&](Cause why){ if (why==Cause::Hardware) ++failures; };
    s.holdNext();
    Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s.request([&]{assert(h.offer(&packet,1)==1);});
    for (unsigned i=0;!ap.asleep;++i) { assert(i<300); s.tick(); }
    assert(ap.last.size()==24 && ap.last[0]==0x48 && ap.last[1]==17);
    const auto sequence=unsigned(ap.last[22]) | unsigned(ap.last[23])<<8;
    s.receipt(granted);
    if (granted) {
        for (unsigned i=0;!data.disposed;++i) { assert(i<100); s.tick(); }
        assert(h.open && ap.directFrames.size()==1);
    }
    s.holdNext();
    appleSlots(s,h,{});
    for (unsigned i=0;!ap.wakeFrames;++i) { assert(i<100); s.tick(); }
    assert(ap.last.size()==24 && ap.last[0]==0x48 && ap.last[1]==1 && !ap.asleep);
    assert((unsigned(ap.last[22]) | unsigned(ap.last[23])<<8)==((sequence+16)&0xffff));
    assert(s.departures()==unsigned(granted) && !h.open);
    s.queuePacket(arp(s.localMac,false));
    s.requestScan({1});
    s.tick(6);
    assert(!failures && linkUp && ap.outbound==sent && ap.searches==searches && ap.wakeFrames==1);
    s.receipt(success);
    if (success) {
        for (unsigned i=0;ap.searches==searches || ap.outbound==sent;++i) { assert(i<120); s.tick(); }
        assert(!failures && s.attempts==boots && linkUp && ap.outbound==sent+1);
    } else {
        for (unsigned i=0;i<40 && !failures;++i) s.tick();
        assert(failures==1 && !s.hardwareActive && ap.outbound==sent && ap.searches==searches);
        for (unsigned i=0;!s.hardwareActive;++i) { assert(i<30); s.tick(); }
        assert(s.attempts==boots+1 && !linkUp);
    }
    s.onStop={};
    s.sleep();
}

// Repeat the schedule across the observed 16 s home gap. Measure home residence from AP wake.
// Advance beacons and data by AP observations. The 16 s duration comes only from this trace.
template<class Backend> void repeatedAway() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    // Use two isolated sparse 129 slots to leave real home gaps for AP responses.
    appleSlots(s,h,{0,0,149,0,0,0,0,0,0,0,149,0,0,0,0,0});
    const auto started=timer;
    auto beacon=timer;
    unsigned turns=0;
    while (timer-started<16000000000ULL) {
        assert(++turns<180);
        const auto before=h.windows.size();
        Skywalk::Packet data{h.ethernet(true)};
        auto *packet=&data;
        s.request([&]{ assert(h.offer(&packet,1)==1); });
        for (unsigned i=0;!data.disposed;++i) {
            assert(i<1200);
            if (!ap.asleep && timer-beacon>102400000) { s.announce(); beacon=timer; }
            s.tick();
            if (ap.asleep) assert(ap.dozeFrames==ap.wakeFrames+1);
        }
        assert(ap.directFrames.size()==turns && h.returned==turns && h.reports.size()==turns && h.reports.back());
        assert(ap.directFrames.back().channel==149 && h.open);
        for (unsigned i=0;ap.asleep;++i) { assert(i<120); s.tick(); }
        assert(h.windows.size()>before && h.ends.size()==h.windows.size());
        for (auto i=before+1;i<h.windows.size();++i) {
            assert(h.windows[i].number==uint16_t(h.windows[i-1].number+4));
            assert(h.windows[i].channel==149 && h.received43[i-1]<=h.received41[i]);
        }
        assert(linkUp && !h.open && ap.dozeFrames==turns && ap.wakeFrames==turns);
        s.tick(2);
        s.transmit(arp(s.localMac,false));
        s.receive(gatewayReply(ap));
        assert(s.bsd.last==arp(s.localMac,true));
    }
    assert(turns>=16 && h.ends.size()==h.windows.size());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto continued=s.owner.discovery.at(2+wa::tahoe::DiscoveryProbe::ContinuedWindows);
    assert(h.windows.size()==turns+1+continued);
#endif
    s.sleep();
}

// Hold the second packet in the air completion queue. Stop TX on Apple's scan request and await drain
// and home recovery before scanning. Queue completion alone does not imply RF return.
template<class Backend> void scanDuringTransfer() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    auto &ap=s.access;
    Skywalk::Packet a{h.ethernet(true)},b{h.ethernet(true)};
    auto submit=[&](Skywalk::Packet *packet) { s.request([&]{ assert(h.offer(&packet,1)==1); }); };
    submit(&a);
    for (unsigned i=0;!a.disposed;++i) { assert(i<500); s.tick(); }
    assert(h.open && ap.asleep && ap.directFrames.size()==1);
    s.holdNext();
    submit(&b);
    for (unsigned i=0;ap.directFrames.size()<2;++i) { assert(i<20); s.tick(); }
    const auto scans=s.scanStatus.size();
    const auto searches=ap.searches;
    const auto ends=h.received43.size();
    // If regional filtering empties 441, complete with 237 without cancelling this window.
    s.requestScan({14});
    for (unsigned i=0;s.scanStatus.size()==scans;++i) { assert(i<8); s.tick(); }
    assert(h.open && !s.scanStatus.back() && ap.searches==searches && h.received43.size()==ends);
    s.requestScan({161});
    s.tick();
    assert(h.open && h.received43.size()==ends && ap.searches==searches && !b.disposed);
    for (unsigned i=0;h.open;++i) {
        assert(ap.asleep && ap.searches==searches && !b.disposed);
        assert(i<200);
        s.tick();
    }
    assert(h.received43.size()==ends+1 && ap.searches==searches && ap.asleep && !b.disposed);
    s.receipt(true);
    for (unsigned i=0;s.scanStatus.size()==scans+1;++i) { assert(i<1400); s.tick(); }
    s.tick(6);
    assert(s.scanStatus.size()==scans+2 && !s.scanStatus.back() && ap.searches==searches+1 && !ap.asleep && linkUp);
    assert(b.disposed && h.returned==2 && ap.directFrames.size()==2 && !h.wrongState);
    s.sleep();
}

// Short associated visit with the home AP awaiting PM0.
// 1. Reject target-channel frames before arrival (Preparing or waiting for PM1).
// 2. Bound pending frames and refill on completion. Backend tests check credits and descriptors.
// 3. While still draining on target after plan.end or cancellation, deliver passive data and announcements,
//    deduplicate retries, reject other channels and prohibit new TX.
// 4. Resume home after failures drain and radio returns. Reject late frames from the old channel.
template<class Backend> void linkedAwayTailRxAndTxCap(uint8_t channel) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    if (channel==6) s.hostVisitPower();
    Skywalk h(s.e);
    prepareLinked(s,h,channel);
    auto &ap=s.access;
    auto &air=ap.directFrames;
    const auto rx=h.ethernet(false);
    auto makeRx=[&](unsigned seq,bool retry=false) {
        auto frame=h.airData(rx);
        frame[1]=retry ? 8 : 0;
        frame[22]=uint8_t(seq<<4);
        frame[23]=uint8_t(seq>>4);
        return frame;
    };
    const auto heardBefore=h.heard.size();

    // 1. With host PM on 6, both ends use PM1. Reject passive target RX while PM1 is in flight on 161.
    Skywalk::Packet burst[6]={
        {h.ethernet(true)},{h.ethernet(true)},{h.ethernet(true)},
        {h.ethernet(true)},{h.ethernet(true)},{h.ethernet(true)}
    };
    Skywalk::Packet *list[6]={burst,burst+1,burst+2,burst+3,burst+4,burst+5};
    if (channel==6) {
        s.holdNext();
        s.request([&]{ assert(h.offer(list,6)==6); });
        for (unsigned i=0;!ap.asleep;++i) { assert(i<500); s.tick(); }
        assert(!s.departures() && !h.open && air.empty());
        s.injectAt(makeRx(1),channel);
        s.injectAt(h.neighbour(),channel);
        s.tick(2);
        assert(h.delivered.empty() && h.heard.size()==heardBefore);
        s.holdDirect();
        s.receipt(true);
    } else {
        s.holdDirect();
        s.request([&]{ assert(h.offer(list,6)==6); });
    }

    // 2. Measure pending traffic on air. Exceed actual capacity to test backpressure.
    for (unsigned i=0;air.empty();++i) { assert(i<500); s.tick(); }
    s.tick(6);
    assert(h.open && h.windows.back().channel==channel && s.departures()==1);
    const auto held=s.heldDirectCount();
    assert(held && held<6 && air.size()==held);
    s.checkVisitPressure(held);
    s.completeDirect(true);
    const auto sent=held+1;
    for (unsigned i=0;air.size()<sent;++i) { assert(i<40); s.tick(); }
    s.tick(4);
    assert(air.size()==sent && s.heldDirectCount()==held && burst[0].disposed);

    // 3. Past plan.end the window closes and TX stops while the chip drains on target.
    const auto start=h.received41.back();
    while (h.open) {
        assert(mach_absolute_time()/1000-start<65536);
        s.tick();
    }
    assert(h.received43.back()>=start && ap.asleep && air.size()==sent && s.heldDirectCount()==held);
    h.expectedChannel=channel;
    s.injectAt(makeRx(2),161); // Reject off-channel frames.
    s.injectAt(makeRx(2),channel);
    s.injectAt(makeRx(2,true),channel); // Deduplicate retries.
    s.injectAt(h.neighbour(),channel);  // Keep announcements during drain.
    s.tick(3);
    assert(h.delivered.size()==1 && h.delivered.back()==rx);
    assert(h.heard.size()==heardBefore+1 && air.size()==sent);

    // 4. After visit.cancel=true continue passive on-channel RX until drain completes.
    appleSlots(s,h,{});
    s.tick(3);
    assert(!h.open && ap.asleep && air.size()==sent && s.heldDirectCount()==held);
    s.injectAt(makeRx(3),161);
    s.injectAt(makeRx(3),channel);
    s.tick(2);
    assert(h.delivered.size()==2 && h.delivered.back()==rx && air.size()==sent);

    // 5. Simulate peer departure and all TX failures. Return home after the last completion.
    s.injectAt(makeRx(4),channel);
    s.releaseDirect(false);
    for (unsigned i=0;ap.asleep;++i) { assert(i<120); s.tick(); }
    s.tick(4);
    assert(linkUp && !ap.asleep && !h.open && ap.dozeFrames==1 && ap.wakeFrames==1);
    assert(h.delivered.size()==3 && h.delivered.back()==rx && air.size()==sent);

    // 6. After confirmed return to 161 reject late target frames as wrong-channel.
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto wrongBefore=s.owner.discovery.at(145);
    const auto retainedBefore=s.owner.discovery.at(144);
    assert(retainedBefore>=3);
#endif
    s.injectAt(makeRx(5),channel);
    s.tick(3);
    assert(h.delivered.size()==3);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.discovery.at(145)==wrongBefore+1);
#endif
    // Home traffic on 161 resumes immediately.
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}
}
