#pragma once
#include "network_task.hpp"

namespace {
// Select only 1 and 161. Use the 25G332 scan ABI. Only on-air frames change AP power state.
template<class Backend> void associatedBudget(Desktop<Backend> &d,bool host=false) {
    d.machine->background={90000,30000};
    if constexpr (Backend::canProtectScan) d.radio.hostScans=host;
    else assert(!host);
    d.associate(commandFor(d.access.address));
    d.run(12);
    d.announce();
    assert(d.link && !d.access.asleep && !d.access.dozeFrames && !d.access.wakeFrames);
    memcpy(d.request.data()+0x14,d.access.address,6);
    d.request[0x54]=2;
    for (unsigned i=0;i<2;++i) {
        auto *entry=d.request.data()+0x58+i*12;
        entry[0]=1;
        entry[4]=i ? 161 : 1;
        entry[8]=i ? 0x92 : 0x8a;
    }
}


// 25G332 places 201 directly in selection cache. Observe system input, air and completion without backend lookup.
template<class Backend> void partialScan() {
    WirelessAp low,repeat;
    low.address=repeat.address=router;
    low.channel=repeat.channel=1;
    low.neighbour=&repeat;
    auto test=networkHost<Backend>();
    auto &s=*test;
    s.connect();
    s.access.neighbour=&low;
    s.io.runtime->background.sliceUs=400000;
    s.io.runtime->background.minHomeUs=30000;
    const auto until=[&](auto ok) {
        // Equal simulated time yields different wake counts for 1 ms polling and MSI.
        const auto deadline=timer+2000000000ull;
        while (timer<deadline && !ok()) s.tick();
        assert(ok() && linkUp);
    };
    auto seen=[&](unsigned channel,const uint8_t *target) {
        unsigned n=0;
        for (const auto &b:s.beacons)
            if (b[0x27]==channel && !memcmp(b.data()+0x29,target,6)) ++n;
        return n;
    };
    for (unsigned pass=0;pass<3;++pass) {
        s.beacons.clear();
        const auto before=s.access.searches;
        const auto end=s.scanStatus.size();
        refuseResult=pass==1;
        s.requestScan({1,161});
        until([&] { return !s.beacons.empty() || s.scanStatus.size()!=end || !linkUp; });
        if (pass==1) {
            assert(!refuseResult && s.beacons.empty() && s.scanStatus.size()==end+1 &&
                   s.scanStatus.back()==0xe00002bcu);
            s.tick(20);
            continue;
        }
        // Cancel before slice two reaches the device. Preserve received candidates.
        assert(s.scanStatus.size()==end && s.access.searches==before+1);
        assert(seen(1,router)==1 && !seen(161,s.access.address));
        if (!pass) s.request([&] { assert(!s.e.cancel()); });
        until([&] { return s.scanStatus.size()>end; });
        s.tick(20);
        assert(s.scanStatus.size()==end+1 && s.scanStatus.back()==(pass ? 0u : 0xe00002ebu));
        assert(seen(1,router)==1 && !!seen(161,s.access.address)==bool(pass));
    }
    s.sleep();
    puts("First slice updated candidates before completion, cancellation preserved results and rescan worked after refusal");
}

// Use system inbox for next request timing. Verify gap service via AP reception and BSD input only.
template<class Backend> void nativeSlices() {
#ifdef WA_SCAN_SLICES
    auto test=networkHost<Backend>();
    auto &s=*test;
    auto &ap=s.access;
    const auto request=[&] { s.requestScan({1,161}); };
    auto until=[&](auto done) {
        for (unsigned i=0;i<100 && !done();++i) s.tick();
        assert(done() && linkUp);
    };
    for (unsigned boot=0;boot<2;++boot) {
        if (boot) s.wake();
        s.connect();
        s.exercise();
        s.tick(2);
        auto searches=ap.searches, wakes=ap.wakeFrames, sent=ap.outbound;
        s.e.observe();
#ifdef WA_EVENT_PROBE
        const auto &v=s.owner.slices;
        assert(v.size()==34 && v[0]==2 && v.back()==s.owner.latency.back());
        const auto start=v;
#else
        assert(s.owner.slices.empty());
#endif
        const auto previous=s.scanStatus.size();
        const auto found=s.scanResults;
        s.holdScan();
        request();
        uint64_t earliest=0;
        for (unsigned part=0;part<4;++part) {
            until([&]{return ap.searches==searches+1;});
            // Measure actual backend receipt of the next scan independently of reported service time.
            assert(timer>=earliest);
            ++searches;
            assert(!ap.asleep && !ap.dozeFrames);
            s.queuePacket(echo(s.localMac,false));
            // Existing traffic waits on firmware scan for longer than the host-only 90 ms edge case.
            timer+=125000000;
            s.tick();
            assert(ap.outbound==sent && s.scanStatus.size()==previous+part/2);
            s.holdNext();
            s.finishScan();
            until([&]{return ap.wakeFrames==wakes+1;});
            ++wakes;
            assert(ap.outbound==sent && ap.searches==searches);
            if (part%2) {
                until([&]{return s.scanStatus.size()==previous+(part+1)/2;});
                assert(!s.scanStatus.back() && s.scanResults>found+part/2);
                if (part==1) request();
            } else assert(s.scanStatus.size()==previous+part/2);
            if (part<3) s.holdScan();
            s.tick();
            assert(ap.outbound==sent);
#ifdef WA_EVENT_PROBE
            s.e.observe();
            assert(v[6]-start[6]==part+1 && v[7]-start[7]==part+1 && v[8]-start[8]==part);
#endif
            timer+=9000000;
            s.receipt(true);
            // PM0 completion already queued. Model the worker waiting on the system control queue before reading it.
            // Home traffic is still blocked during these 8 ms. Exclude this delay from promised client service.
            const auto entered=timer;
            s.controller.queue.nextWaitNs=8000000;
            s.request([&]{s.e.update();});
            until([&]{return ap.outbound==sent+1;});
            assert(!s.controller.queue.nextWaitNs && timer>=entered+8000000);
            earliest=entered+8000000+45000000; // This 441 explicitly requests 45 ms rest.
            ++sent;
            s.receive(gatewayReply(ap));
            assert(s.bsd.last==echo(s.localMac,true) && ap.searches==searches);
        }
        s.tick(20);
        assert(s.scanStatus.size()==previous+2 && ap.searches==searches && ap.wakeFrames==wakes);
#ifdef WA_EVENT_PROBE
        s.e.observe();
        // Check binary system properties. Each request has two slices. Count only actual gaps within that request.
        assert(v[1]-start[1]==4 && v[2]-start[2]==4 && v[3]==start[3] && v[4]==start[4] && !v[5]);
        assert(v[8]-start[8]==4 && !v[9] && v[10]-start[10]==2 && v[11]-start[11]==2);
        assert(v[12]-start[12]==2 && v[13]-start[13]==2 && v[14]>=45000);
        assert(v[15]-start[15]==4 && v[16]>=125000 && v[23]-start[23]==4 && v[24]>=9000);
        assert(v.back()==s.owner.latency.back());
#endif
        s.transmit(echo(s.localMac,false));
        s.receive(gatewayReply(ap));
        // Cancel one and exceed budget on another. Await hardware after 237. Exclude late results from system delivery.
        const auto results=s.scanResults;
        s.holdScan();
        request();
        until([&]{return ap.searches==searches+1;});
        if (boot) timer+=401000000;
        else s.request([&]{assert(!s.e.cancel());});
        until([&]{return s.scanStatus.size()==previous+3;});
        assert(s.scanStatus.back()==(boot ? 0xe00002d6u : 0xe00002ebu));
        assert(ap.wakeFrames==wakes && s.scanResults==results);
        s.finishScan();
        until([&]{return ap.wakeFrames==wakes+1;});
        s.tick(22);
        assert(s.scanResults==results && s.scanStatus.size()==previous+3 && ap.searches==searches+1);
#ifdef WA_EVENT_PROBE
        s.e.observe();
        assert(v[3]-start[3]==!boot && v[4]-start[4]==boot && v[6]-start[6]==5 && v[8]-start[8]==5);
#endif
        s.transmit(echo(s.localMac,false));
        s.receive(gatewayReply(ap));
        s.sleep();
    }
    puts("Verified data and return notifications for two system scans over four slices, then repeated after simulated wake");
#endif
}

// Replay three 25G332 first slices relative to visible link-up rather than earlier hardware binding.
// Simulated radio controls completion independently of delayed submission and driver timers.
template<class Backend> void firstHome() {
#ifdef WA_SCAN_SLICES
    struct Sample { uint8_t home; unsigned requestUs,eventUs; };
    for (auto v:{Sample{161,45770,539886},Sample{1,134987,542502},Sample{161,158136,544592}}) {
        auto test=networkHost<Backend>();
        auto &s=*test;
        auto &ap=s.access;
        ap.channel=v.home;
        s.connect();
        const auto linked=timer;
        const auto replies=s.scanStatus.size();
        const auto before=ap.searches, wakes=ap.wakeFrames;
        auto at=[&](unsigned us) {
            assert(timer<=linked+us*1000u);
            timer=linked+us*1000u;
        };
        s.holdScan();
        at(v.requestUs);
        s.requestScan({1});
        s.tick();
        assert(linkUp && ap.searches==before && ap.wakeFrames==wakes && !ap.asleep);
        s.transmit(requestDhcp(s.net,1));
        s.receive(gatewayReply(ap));
        assert(s.bsd.last[284]==2 && !memcmp(s.bsd.last.data()+70,s.localMac,6));
        at(195000);
        s.tick();
        assert(ap.searches==before && s.scanStatus.size()==replies);
        for (unsigned i=0;i<12 && ap.searches==before;++i) s.tick();
        assert(ap.searches==before+1 && timer>=linked+200000000 && timer<linked+225000000);
        at(v.eventUs);
        s.tick();
        assert(s.scanStatus.size()==replies && ap.wakeFrames==wakes);
        s.finishScan();
        for (unsigned i=0;i<35 && (s.scanStatus.size()==replies || ap.wakeFrames==wakes);++i) s.tick();
        assert(linkUp && s.scanStatus.size()==replies+1 && !s.scanStatus.back());
        assert(ap.wakeFrames==wakes+1 && ap.searches==before+1);
        s.tick(3);
        s.transmit(arp(s.localMac,false));
        s.receive(gatewayReply(ap));
        assert(s.bsd.last==arp(s.localMac,true));
        s.sleep();
    }
    puts("Replayed three independent dual-band first-slice completion times. Early DHCP and ARP after scan return passed");
#endif
}

template<class Backend> void queuedFirstHome() {
#ifdef WA_SCAN_SLICES
    auto test=networkHost<Backend>();
    auto &s=*test;
    auto &ap=s.access;
    s.connect();
    const auto linked=timer;
    const auto before=ap.searches, sent=ap.outbound;
    // Allow DHCP and regular traffic while an earlier TX completion holds the request at the frontend.
    s.holdNext();
    s.transmit(echo(s.localMac,false));
    s.holdScan();
    s.requestScan({1});
    s.tick();
    s.transmit(requestDhcp(s.net,1));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==dhcp(s.net.cached.bytes,2));
    s.transmit(echo(s.localMac,false));
    assert(timer<linked+200000000 && ap.outbound==sent+3 && ap.searches==before);
    timer=linked+201000000;
    s.queuePacket(echo(s.localMac,false));
    s.tick(3);
    assert(ap.outbound==sent+3 && ap.searches==before);
    s.receipt(true);
    s.tick(3);
    assert(ap.outbound==sent+3 && ap.searches==before+1);
    s.finishScan();
    s.tick(30);
    assert(ap.outbound==sent+4 && s.scanStatus.size()==1 && !s.scanStatus.back() && linkUp);
    s.sleep();
#endif
}

// Cancel initial wait without firmware notification. Resubmission preserves elapsed time. Rejoin restarts it.
template<class Backend> void cancelFirstHome() {
#ifdef WA_SCAN_SLICES
    auto test=networkHost<Backend>();
    auto &s=*test;
    auto &ap=s.access;
    for (unsigned boot=0;boot<3;++boot) {
        if (boot) s.wake();
        s.connect();
        const auto linked=timer;
        const auto before=ap.searches,wakes=ap.wakeFrames;
        const auto replies=s.scanStatus.size();
        if (boot==2) s.io.runtime->background={400000,30000};
        s.requestScan({1});
        s.tick();
        if (boot==2) {
            // Managed firmware without startup protection can depart immediately.
            assert(ap.searches==before+1);
        } else {
            assert(ap.searches==before);
            s.request([&]{assert(!s.e.cancel());});
            s.tick(2);
            assert(s.scanStatus.size()==replies+1 && s.scanStatus.back()==0xe00002ebu);
            assert(ap.searches==before && ap.wakeFrames==wakes);
            if (!boot) {
                timer+=300000000;
                s.tick(3);
                assert(ap.searches==before && ap.wakeFrames==wakes && s.scanStatus.size()==replies+1);
                s.sleep();
                continue;
            }
            assert(timer<linked+130000000);
            timer=linked+130000000;
            s.requestScan({1});
            s.tick();
            assert(ap.searches==before);
            timer=linked+201000000;
            s.tick();
            assert(ap.searches==before+1 && timer<linked+225000000);
        }
        s.tick(30);
        assert(linkUp && ap.wakeFrames==wakes+1 && ap.searches==before+1);
        assert(s.scanStatus.size()==replies+(boot==2 ? 1 : 2) && !s.scanStatus.back());
        s.sleep();
    }
#endif
}

// Firmware retains RF after first scan timeout on a fresh link. Verify cancellation, return and next request independently.
// Both delays are injected. Total measured elapsed time cannot establish firmware runtime.
template<class Backend> void lateFirstSlice() {
#ifdef WA_SCAN_SLICES
    for (const auto ch:{1u,161u}) {
        auto test=networkHost<Backend>();
        auto &s=*test;
        auto &ap=s.access;
        ap.channel=uint8_t(ch);
        s.connect();
        const auto before=ap.searches;
        const auto wakes=ap.wakeFrames;
        const auto sent=ap.outbound;
        const auto replies=s.scanStatus.size();
        auto until=[&](auto done) {
            for (unsigned i=0;i<100 && !done();++i) s.tick();
            assert(done() && linkUp);
        };
        s.holdScan();
        s.requestScan({1,161});
        until([&]{return ap.searches==before+1;});
        timer+=401000000;
        until([&]{return s.scanStatus.size()==replies+1;});
        assert(s.scanStatus.back()==0xe00002d6u);
        s.queuePacket(echo(s.localMac,false));
        timer+=(ch==1 ? 59000000 : 31000000);
        s.tick();
        assert(ap.searches==before+1 && ap.wakeFrames==wakes && ap.outbound==sent);
        s.finishScan();
        until([&]{return ap.outbound==sent+1;});
        assert(ap.wakeFrames==wakes+1 && s.scanStatus.size()==replies+1);
        s.receive(gatewayReply(ap));
        s.requestScan({1,161});
        until([&]{return s.scanStatus.size()==replies+2;});
        assert(!s.scanStatus.back());
        s.tick(22);
        s.transmit(echo(s.localMac,false));
        s.receive(gatewayReply(ap));
        assert(s.scanStatus.size()==replies+2);
        s.sleep();
    }
    puts("First associated scan timeout replied once. Data and subsequent scans resumed after hardware returned");
#endif
}

// Both 25G332 requests require separate completions. Infer coverage at the AP and allow per-band firmware scans.
template<class Backend> void quietSubsets() {
#ifdef WA_HT20
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    s.connect();
    auto until=[&](auto done) {
        for (unsigned i=0;i<500 && !done();++i) s.tick();
        assert(done() && linkUp);
    };
    auto quiet=[&](std::initializer_list<uint8_t> channels) {
        WirelessAp::ObservedScan seen{},expected{};
        ap.observed=&seen;
        unsigned active=0, passive=0;
        for (auto ch:channels) if (Backend::defaults().find(ch)) {
            expected.visit(ch,Backend::defaults().permits(ch));
            if (Backend::defaults().permits(ch)) ++active;
            else ++passive;
        }
        const auto requests=ap.searches, wakes=ap.wakeFrames;
        const auto responses=s.scanStatus.size();
        s.requestScan(channels);
        until([&]{return s.scanStatus.size()>responses;});
        assert(s.scanStatus.size()==responses+1 && !s.scanStatus.back());
        const auto parts=ap.searches-requests;
        until([&]{return ap.wakeFrames==wakes+parts;});
        assert(parts && !memcmp(seen.mode,expected.mode,sizeof seen.mode));
        s.checkQuietSlices(parts,active,passive);
        ap.observed=nullptr;
        return parts;
    };
    const auto low=quiet({1,2,3,4,5,6,7,8,9,10,11,12,13});
    const auto high=quiet({36,40,44,48,52,56,60,64,149,153,157,161,165});
    s.tick(12);
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    // Time out one resume. Prevent early TX or duplicate completion and allow the next scan.
    const auto searches=ap.searches,wakes=ap.wakeFrames,sent=ap.outbound;
    s.holdScan();
    s.requestScan({1,6,11,161});
    until([&]{return ap.searches==searches+1;});
    s.finishScan();
    until([&]{return ap.wakeFrames==wakes+1;});
    s.holdScan();
    until([&]{return ap.searches==searches+2;});
    timer+=401000000;
    until([&]{return s.scanStatus.size()==3;});
    assert(s.scanStatus.back()==0xe00002d6u);
    s.queuePacket(echo(s.localMac,false));
    s.tick(2);
    assert(ap.outbound==sent);
    s.finishScan();
    until([&]{return ap.outbound==sent+1;});
    assert(ap.wakeFrames==wakes+2 && ap.searches==searches+2);
    s.requestScan({1,6,11,161});
    until([&]{return s.scanStatus.size()==4;});
    assert(!s.scanStatus.back());
    s.tick(20);
    assert(s.scanStatus.size()==4);
    s.sleep();
    printf("Full idle dual-band coverage, %u and %u returns. TX stopped and recovered on resume timeout\n",low,high);
#endif
}

// 25G332 can submit two successive 13-channel subsets. Use synthetic channels with simulated dwell.
// Wait only for slices actually started on air. Per-band and per-channel backends may return different counts.
template<class Backend> void repeatedSubsets() {
#ifdef WA_SCAN_SLICES
    const std::initializer_list<uint8_t> groups[]={
        {1,2,3,4,5,6,7,8,9,10,11,12,13},
        {36,40,44,48,52,56,60,64,149,153,157,161,165}
    };
    for (const auto ch:{1u,161u}) {
        auto test=networkHost<Backend>();
        auto &s=*test;
        auto &ap=s.access;
        ap.channel=uint8_t(ch);
        s.connect();
        s.exercise();
        s.tick(2);
        const auto before=ap.searches;
        unsigned sent=ap.outbound;
        for (unsigned i=0;i<12;++i) {
            s.holdScan();
            const auto begin=timer;
            WirelessAp::ObservedScan seen{},expected{};
            ap.observed=&seen;
            const auto &region=Backend::defaults();
            const auto &group=groups[i%2];
            for (const auto channel:group) {
                const auto *rule=region.find(channel);
                if (rule) expected.visit(channel,rule->active && !rule->dfs && (!rule->indoor || region.indoors));
            }
            auto searches=ap.searches;
            s.requestScan(group);
            unsigned parts=0;
            while (s.scanStatus.size()==i) {
                for (unsigned j=0;j<100 && ap.searches==searches && s.scanStatus.size()==i;++j) s.tick();
                if (s.scanStatus.size()>i) break;
                assert(linkUp && ap.searches==searches+1 && parts<group.size());
                ++searches;
                s.queuePacket(echo(s.localMac,false));
                timer+=(100+8*parts)*1000000ull;
                s.tick();
                assert(ap.outbound==sent && s.scanStatus.size()==i);
                s.finishScan();
                for (unsigned j=0;j<100 && ap.outbound==sent;++j) s.tick();
                assert(ap.outbound==sent+1 && ap.searches==searches);
                ++sent;
                ++parts;
                s.announce();
                s.receive(gatewayReply(ap));
                assert(s.bsd.last==echo(s.localMac,true) && ap.searches==searches);
                if (s.scanStatus.size()==i) s.holdScan();
            }
            assert(parts && s.scanStatus.size()==i+1 && !s.scanStatus.back() && timer-begin<20000000000ull);
            ap.observed=nullptr;
            assert(!memcmp(seen.mode,expected.mode,sizeof seen.mode));
        }
        printf("Simulated 12-entry scan on channel %u over %u slices, checking BSD traffic in both directions per slice\n",ch,ap.searches-before);
        s.sleep();
    }
#endif
}

struct ExclusivePeer : SimPeer {
    unsigned asked=0;
    ScanRelease waiting{};
    BeforeScan beforeScan(const ScanRelease &token) override {
        ++asked;
        assert(token.link && token.peer.valid() && token.home==161 && token.request &&
               token.reason==ReleaseReason::Scan);
        waiting=token;
        return BeforeScan::Releasing;
    }
};

// Reproduce conflict between BSS 1 and firmware scans. The system can cancel anytime during asynchronous release.
template<class Backend> void waitForPeer() {
    for (unsigned outcome=0;outcome<5;++outcome) {
        ExclusivePeer peer;
        Desktop<Backend> d;
        associatedBudget(d);
        auto &r=*d.machine;
        const auto initial=d.access.searches;
        const Flow flow{9,{Interface::Direct,1,0}};
        const Flow replacement{10,flow.path};
        assert(r.attach(flow,161,peer));
        assert(d.scan()==Admission::Yes);
        d.run(3);
        const auto original=peer.waiting;
        assert(peer.asked==1 && d.access.searches==initial && !d.access.asleep);
        assert(!r.attach(replacement,161,peer) && r.pull(flow,false)==Pull::Stop);
        assert(!r.detach(flow)); // Keep this record until hardware removal is certain.
        const auto pkt=echo(d.localMac,false);
        assert(d.packets.put(d.link,pkt.data(),unsigned(pkt.size())));
        d.run(2);
        assert(d.access.outbound==1 && d.access.searches==initial && !d.access.asleep);
        auto stale=original;
        ++stale.request;
        assert(!r.released(stale,true));
        stale=original;
        ++stale.link;
        assert(!r.released(stale,true));
        stale=original;
        stale.home=1;
        assert(!r.released(stale,true));
        stale=original;
        stale.reason=ReleaseReason::Join;
        assert(!r.released(stale,true));
        if (outcome==1) {
            assert(d.ui.cancel());
            d.step();
            assert(d.ui.trace.cancelled==1 && !r.available());
        }
        if (outcome==4) {
            // Timeout requires device recovery. Do not assume context deletion.
            assert(!r.update(d.now+=5000000) && !r.available());
            d.stop(Cause::Hardware);
            assert(!d.access.dozeFrames && d.ui.trace.scanAcks==1);
            continue;
        }
        if (outcome==3) {
            d.stop();
            assert(!d.access.dozeFrames && d.ui.trace.scanAcks==1);
            continue;
        }
        assert(r.released(original,outcome!=2) && !r.released(original,true));
        d.run(20);
        const auto &t=d.ui.trace;
        assert(peer.asked==1 && d.link && t.scanAcks==1);
        if (!outcome) {
            assert(t.completed==1 && d.access.searches==initial+2 && !d.access.asleep);
        } else {
            assert(!d.access.dozeFrames && d.access.searches==initial && !t.completed);
            if (outcome==2) assert(t.scanFailures==1 && r.detach(flow));
        }
        assert(r.attach(replacement,161,peer));
        assert(!r.released(original,true) && r.pull(replacement,false)==Pull::All);
        assert(r.detach(replacement));
        network(d);
    }
}

// Check compatibility or release standalone direct peers such as AWDL in order before firmware scanning.
template<class Backend> void standaloneWaitForPeer() {
    struct FlexPeer : PeerPort {
        uint64_t expectedLink=0;
        ChannelSpec expectedHome{};
        BeforeScan mode=BeforeScan::Releasing;
        bool adaptive=false;
        unsigned asked=0;
        ScanRelease waiting{};
        BeforeScan beforeScan(const ScanRelease &token) override {
            ++asked;
            assert(token.link==expectedLink && token.home==expectedHome &&
                   token.peer.valid() && token.request);
            waiting=token;
            if (adaptive) return token.reason==ReleaseReason::Scan ? BeforeScan::Compatible : BeforeScan::Releasing;
            return mode;
        }
        Offer submit(Ticket,uint64_t,ChannelSpec,const uint8_t *,unsigned) override { return Offer::Drop; }
        void completed(Ticket,TxResult) override {}
    };
    // 1. Two incompatible peers without association. Exercise sequential release, cancellation, failure, shutdown and timeout.
    for (unsigned outcome=0;outcome<5;++outcome) {
        FlexPeer first,second;
        Desktop<Backend> d;
        auto &r=*d.machine;
        const Flow p1{9,{Interface::Direct,1,0}}, p2{10,{Interface::Direct,2,0}};
        assert(r.idle() && r.attach(p1,{},first) && r.attach(p2,{},second));
        const auto searches=d.access.searches;
        assert(d.scan()==Admission::Yes);
        d.run(3);
        const auto t1=first.waiting;
        assert(first.asked==1 && !second.asked && d.access.searches==searches);
        assert(!r.detach(p1));
        if (outcome==1) {
            assert(d.ui.cancel());
            d.step();
            assert(d.ui.trace.cancelled==1 && !r.available());
        } else if (outcome==3) {
            d.stop();
            assert(!d.access.searches && d.ui.trace.scanAcks==1);
            continue;
        } else if (outcome==4) {
            assert(!r.update(d.now+=5000000) && !r.available());
            d.stop(Cause::Hardware);
            assert(!d.access.searches && d.ui.trace.scanAcks==1);
            continue;
        }
        assert(r.released(t1,outcome!=2) && !r.released(t1,true));
        d.run(3);
        if (!outcome) {
            const auto t2=second.waiting;
            assert(second.asked==1 && d.access.searches==searches);
            assert(r.released(t2,true));
            d.run(16);
            assert(d.ui.trace.completed==1 && d.ui.trace.scanAcks==1 && d.access.searches>searches && r.idle());
        } else {
            assert(!second.asked && d.access.searches==searches && d.ui.trace.scanAcks==1);
            if (outcome==2) assert(d.ui.trace.scanFailures==1 && r.detach(p1));
            assert(r.detach(p2) && r.idle());
        }
    }
    // 2. Immediate refusal or compatibility for standalone peers.
    for (bool compat:{false,true}) {
        FlexPeer peer;
        peer.mode=compat ? BeforeScan::Compatible : BeforeScan::Refused;
        Desktop<Backend> d;
        auto &r=*d.machine;
        const Flow p{11,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},peer));
        assert(d.scan()==Admission::Yes);
        d.run(16);
        assert(peer.asked==1 && d.ui.trace.scanAcks==1);
        assert(compat ? (d.ui.trace.completed==1 && d.access.searches>0)
                      : (d.ui.trace.scanFailures==1 && !d.access.searches));
        assert(r.detach(p) && r.idle());
    }
    // 3. Associated with two incompatible peers. Release in order before sliced scanning.
    {
        FlexPeer first,second;
        Desktop<Backend> d;
        associatedBudget(d);
        auto &r=*d.machine;
        first.expectedLink=second.expectedLink=d.link;
        first.expectedHome=second.expectedHome=161;
        const Flow p1{12,{Interface::Direct,1,0}}, p2{13,{Interface::Direct,2,0}};
        assert(r.attach(p1,161,first) && r.attach(p2,161,second));
        const auto searches=d.access.searches;
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(first.asked==1 && !second.asked && d.access.searches==searches && !d.access.asleep);
        assert(r.released(first.waiting,true));
        d.run(3);
        assert(second.asked==1 && d.access.searches==searches && !d.access.asleep);
        assert(r.released(second.waiting,true));
        d.run(20);
        assert(d.ui.trace.completed==1 && d.access.searches==searches+2 && !d.access.asleep);
        network(d);
    }
    // 4. Cancel while awaiting second standalone release. Disconnect while awaiting second associated release.
    {
        FlexPeer first,second;
        Desktop<Backend> d;
        auto &r=*d.machine;
        const Flow p1{14,{Interface::Direct,1,0}}, p2{15,{Interface::Direct,2,0}};
        assert(r.idle() && r.attach(p1,{},first) && r.attach(p2,{},second));
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(r.released(first.waiting,true));
        d.run(3);
        assert(second.asked==1 && !d.access.searches);
        assert(d.ui.cancel());
        d.step();
        assert(d.ui.trace.cancelled==1 && !r.available());
        assert(r.released(second.waiting,true));
        d.run(4);
        assert(!d.access.searches && r.idle());
    }
    {
        FlexPeer first,second;
        Desktop<Backend> d;
        associatedBudget(d);
        auto &r=*d.machine;
        first.expectedLink=second.expectedLink=d.link;
        first.expectedHome=second.expectedHome=161;
        const Flow p1{16,{Interface::Direct,1,0}}, p2{17,{Interface::Direct,2,0}};
        assert(r.attach(p1,161,first) && r.attach(p2,161,second));
        const auto searches=d.access.searches;
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(r.released(first.waiting,true));
        d.run(3);
        assert(second.asked==1 && d.access.searches==searches);
        d.ui.leave(false);
        d.step();
        assert(d.ui.trace.cancelled==1 && d.access.searches==searches);
        assert(r.released(second.waiting,true));
        d.run(8);
        assert(!d.link && d.access.searches==searches && r.idle());
    }
    // 5. Address changes and joins with or without a cache hit must confirm standalone peer release.
    for (bool ok:{false,true}) {
        // 5a. Release both peers in order before address change. On failure preserve ifnet without faulting the device.
        auto host=networkHost<Backend>();
        auto &s=*host;
        FlexPeer first,second;
        auto &r=static_cast<Coordinator &>(*s.io.runtime);
        const Flow p1{18,{Interface::Direct,1,0}}, p2{19,{Interface::Direct,2,0}};
        assert(r.idle() && r.attach(p1,{},first) && r.attach(p2,{},second));
        const uint8_t nextMac[6]={2,9,8,7,6,5};
        const auto updatesBefore=s.net.updates;
        const auto bootsBefore=s.attempts;
        assert(!s.e.changeAddress(nextMac,6));
        s.tick(2);
        assert(first.asked==1 && first.waiting.reason==ReleaseReason::Address &&
               !second.asked && s.net.updates==updatesBefore);
        auto wrongReason=first.waiting;
        wrongReason.reason=ReleaseReason::Scan;
        assert(!r.released(wrongReason,true));
        assert(r.released(first.waiting,ok));
        s.tick(2);
        if (!ok) {
            assert(!second.asked && s.net.updates==updatesBefore && s.attempts==bootsBefore && s.io.runtime);
            assert(memcmp(s.net.address,nextMac,6)!=0 && r.detach(p1) && r.detach(p2) && r.idle());
        } else {
            assert(second.asked==1 && s.net.updates==updatesBefore);
            assert(r.released(second.waiting,true));
            s.tick(3);
            assert(s.net.updates==updatesBefore+1 && !memcmp(s.net.address,nextMac,6) && r.idle());
        }
        s.sleep();
    }
    for (bool cached:{false,true}) for (bool ok:{false,true}) {
        // 5b. On unassociated cached join or internal directed scan, release failure completes only the join.
        FlexPeer peer;
        Desktop<Backend> d;
        auto &r=*d.machine;
        if (cached) {
            assert(d.scan()==Admission::Yes);
            d.run(12);
            assert(d.ui.trace.completed==1);
        }
        const auto acksBefore=d.ui.trace.scanAcks;
        const auto searchesBefore=d.access.searches;
        const auto authBefore=d.access.authRequests;
        const Flow p{20,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},peer));
        d.associate(commandFor(d.access.address));
        d.run(3);
        assert(peer.asked==1 && peer.waiting.reason==ReleaseReason::Join &&
               d.access.searches==searchesBefore && d.access.authRequests==authBefore);
        assert(r.released(peer.waiting,ok));
        d.run(16);
        assert(d.ui.trace.scanAcks==acksBefore); // Internal scans and release failures must never emit external scan completion.
        if (!ok) {
            assert(!d.link && !d.ui.pending() && d.ui.trace.failures==1 &&
                   d.access.searches==searchesBefore && d.access.authRequests==authBefore);
            assert(r.detach(p) && r.idle());
        } else {
            assert(d.ui.pending() && d.ui.aid==32 &&
                   d.access.searches==searchesBefore+unsigned(!cached) &&
                   d.access.authRequests==authBefore+1);
            d.announce();
            assert(d.link);
            network(d);
        }
    }
    // 5c. Join with standalone peers A and B on cache hit or miss. Cancel while awaiting A.
    //     Preserve B's binding. After A completes late, later address changes or scans still request B's release.
    for (bool cached:{false,true}) {
        FlexPeer first,second;
        Desktop<Backend> d;
        auto &r=*d.machine;
        if (cached) {
            assert(d.scan()==Admission::Yes);
            d.run(12);
            assert(d.ui.trace.completed==1);
        }
        const Flow p1{21,{Interface::Direct,1,0}}, p2{22,{Interface::Direct,2,0}};
        assert(r.idle() && r.attach(p1,{},first) && r.attach(p2,{},second));
        d.associate(commandFor(d.access.address));
        d.run(3);
        assert(first.asked==1 && !second.asked);
        d.ui.leave(false);
        d.step();
        assert(!r.idle() && !second.asked);
        assert(r.released(first.waiting,true));
        d.step();
        assert(r.idle() && !second.asked);
        // B remains in hardware. Reject direct address change. prepareAddress and scan must consult B first.
        const MacAddress nextMac{{2,7,6,5,4,3}};
        assert(!r.localAddress(nextMac));
        assert(r.prepareAddress(nextMac)==BeforeScan::Releasing && second.asked==1);
        assert(!r.localAddress(nextMac));
        assert(r.released(second.waiting,true));
        d.step();
        assert(r.prepareAddress(nextMac)==BeforeScan::Compatible && r.localAddress(nextMac));
    }
    // 5d. A standalone peer advertising only BeforeScan::Compatible may remain across external scans.
    //     Reject address changes and joins (cold or warm cache) without discarding this binding.
    for (bool cached:{false,true}) {
        FlexPeer compat;
        compat.mode=BeforeScan::Compatible;
        Desktop<Backend> d;
        auto &r=*d.machine;
        const Flow p{23,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},compat));
        if (cached) {
            // Warm cache. External scan retains the Compatible peer while populating candidates.
            const auto compBefore=d.ui.trace.completed;
            assert(d.scan()==Admission::Yes);
            d.run(12);
            assert(d.ui.trace.completed==compBefore+1 && compat.asked>=1 &&
                   compat.waiting.reason==ReleaseReason::Scan);
        }
        // Address change requires ReleaseReason::Address. Refuse and retain the binding.
        const MacAddress nextMac{{2,4,5,6,7,8}};
        assert(r.prepareAddress(nextMac)==BeforeScan::Refused &&
               compat.waiting.reason==ReleaseReason::Address && !r.localAddress(nextMac));
        // Cold cache uses startDirectedJoin -> serviceScan. Warm cache uses serviceJoinPeers.
        // Both require ReleaseReason::Join. Refuse, retain binding and skip internal scan, auth and false scan completion.
        const auto acksBefore=d.ui.trace.scanAcks;
        const auto searchesBefore=d.access.searches;
        const auto authBefore=d.access.authRequests;
        const auto failBefore=d.ui.trace.failures;
        d.associate(commandFor(d.access.address));
        d.run(6);
        assert(compat.waiting.reason==ReleaseReason::Join && !d.link && !d.ui.pending() &&
               d.ui.trace.failures==failBefore+1 && d.access.searches==searchesBefore &&
               d.ui.trace.scanAcks==acksBefore && d.access.authRequests==authBefore);
        assert(r.detach(p) && r.idle());
    }
    // 5e. A warm cache expires (>30 s) during async peer release before release timeout (<5 s wait).
    //     Recheck freshness after release and start an internal directed scan.
    {
        FlexPeer peer;
        Desktop<Backend> d;
        auto &r=*d.machine;
        assert(d.scan()==Admission::Yes);
        d.run(12);
        assert(d.ui.trace.completed==1);
        // Age cache to 29 s before joining, still inside the 30 s lifetime.
        d.now+=29000000;
        d.step();
        const auto acksBefore=d.ui.trace.scanAcks;
        const auto searchesBefore=d.access.searches;
        const Flow p{24,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},peer));
        d.associate(commandFor(d.access.address));
        d.run(3);
        assert(peer.asked==1 && peer.waiting.reason==ReleaseReason::Join &&
               d.access.searches==searchesBefore);
        // Advance 1.5 s across the 30 s cache expiry. Stay below the 5 s release timeout to keep peers.current() healthy.
        for (unsigned i=0;i<3;++i) d.step(500000);
        assert(!d.ui.trace.failures && d.access.searches==searchesBefore);
        assert(r.released(peer.waiting,true));
        d.run(16);
        assert(d.ui.trace.scanAcks==acksBefore && d.access.searches==searchesBefore+1 &&
               d.ui.pending() && d.ui.aid==32);
        d.announce();
        assert(d.link);
        network(d);
    }
    // 5f. Exercise full SystemTask via an AWDL peer using distinct ReleaseReason policies.
    //     Retain on Compatible scan, remove asynchronously on Address/Join. Publish and connect via real system entry points.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        FlexPeer awdl;
        awdl.adaptive=true;
        auto &r=static_cast<Coordinator &>(*s.io.runtime);
        const Flow p1{25,{Interface::Direct,1,0}}, p2{26,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p1,{},awdl));
        const auto scanBefore=s.scanStatus.size();
        s.requestScan({161});
        for (unsigned i=0;i<24 && s.scanStatus.size()==scanBefore;++i) s.tick();
        assert(s.scanStatus.size()==scanBefore+1 && !s.scanStatus.back() &&
               awdl.waiting.reason==ReleaseReason::Scan);
        const uint8_t nextMac[6]={2,3,4,5,6,9};
        const auto updatesBefore=s.net.updates;
        assert(!s.e.changeAddress(nextMac,6));
        s.tick(2);
        assert(awdl.waiting.reason==ReleaseReason::Address && s.net.updates==updatesBefore);
        assert(r.released(awdl.waiting,true));
        s.tick(3);
        uint8_t visible[6]{};
        assert(s.net.updates==updatesBefore+1 && !memcmp(s.net.address,nextMac,6) &&
               !memcmp(s.infra.mac,nextMac,6) && !memcmp(s.bsd.mac,nextMac,6) &&
               s.e.currentAddress(visible) && !memcmp(visible,nextMac,6) && r.idle());
        assert(r.attach(p2,{},awdl));
        const auto authBefore=s.access.authRequests;
        s.request([&] { assert(!s.requestJoin(commandFor(s.access.address))); });
        s.tick(2);
        assert(awdl.waiting.reason==ReleaseReason::Join && s.access.authRequests==authBefore);
        assert(r.released(awdl.waiting,true));
        for (unsigned i=0;i<20 && s.e.menu.aid!=32;++i) s.tick();
        assert(s.e.menu.pending() && s.e.menu.aid==32 && !linkUp);
        s.announce();
        s.tick();
        assert(s.e.menu.connected() && linkUp && !memcmp(s.access.station.bytes,nextMac,6));
        s.transmit(arp(nextMac,false));
        s.receive(arp(nextMac,true));
        s.sleep();
    }
    // 5g. Restore A while change A->B awaits peer release. Old release fails asynchronously.
    //     A later change to B must succeed regardless of whether the peer remains.
    for (bool detachFirst:{true,false}) {
        auto host=networkHost<Backend>();
        auto &s=*host;
        FlexPeer peer;
        auto &r=static_cast<Coordinator &>(*s.io.runtime);
        const Flow p{27,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},peer));
        uint8_t macA[6]{};
        memcpy(macA,s.net.address,6);
        const uint8_t macB[6]={2,0x44,0x55,0x66,0x77,0x88};
        const auto updatesBefore=s.net.updates;
        assert(!s.e.changeAddress(macB,6));
        s.tick(2);
        assert(peer.asked==1 && peer.waiting.reason==ReleaseReason::Address &&
               s.net.updates==updatesBefore);
        const auto staleReq=peer.waiting;
        // Request restoration of A mid-release. Original request later fails.
        assert(!s.e.changeAddress(macA,6));
        s.tick();
        assert(r.released(staleReq,false));
        s.tick();
        assert(!memcmp(s.net.address,macA,6) && s.net.updates==updatesBefore);
        if (detachFirst) {
            assert(r.detach(p) && r.idle());
            assert(!s.e.changeAddress(macB,6));
            s.tick(3);
            assert(s.net.updates==updatesBefore+1 && !memcmp(s.net.address,macB,6) &&
                   !memcmp(s.infra.mac,macB,6) && !memcmp(s.bsd.mac,macB,6) && peer.asked==1);
        } else {
            assert(!s.e.changeAddress(macB,6));
            s.tick(2);
            assert(peer.asked==2 && peer.waiting.reason==ReleaseReason::Address &&
                   peer.waiting.request!=staleReq.request);
            assert(r.released(peer.waiting,true));
            s.tick(3);
            assert(s.net.updates==updatesBefore+1 && !memcmp(s.net.address,macB,6) &&
                   !memcmp(s.infra.mac,macB,6) && !memcmp(s.bsd.mac,macB,6));
        }
        s.sleep();
    }
    // Direct Runtime::prepareAddress (generation=0) also clears stale failure on reverting to current address mid-wait.
    {
        FlexPeer peer;
        Desktop<Backend> d;
        auto &r=*d.machine;
        const Flow p{28,{Interface::Direct,1,0}};
        assert(r.idle() && r.attach(p,{},peer));
        MacAddress macA{};
        memcpy(macA.bytes,d.radio.address,6);
        const MacAddress macB{{2,0x61,0x62,0x63,0x64,0x65}};
        assert(r.prepareAddress(macB)==BeforeScan::Releasing && peer.asked==1);
        const auto req1=peer.waiting;
        assert(r.prepareAddress(macA)==BeforeScan::Refused); // Release still pending but B's change record has been withdrawn.
        assert(r.released(req1,false));
        assert(r.prepareAddress(macB)==BeforeScan::Releasing && peer.asked==2);
        assert(r.released(peer.waiting,true));
        assert(r.prepareAddress(macB)==BeforeScan::Compatible && r.localAddress(macB));
    }
}

// One 25G332 scan can issue two requests. Honor first return service while the second waits.
template<class Backend> void queuedAfterReturn() {
    Desktop<Backend> d;
    associatedBudget(d);
    d.request[0x54]=1;
    const auto scans=d.access.searches;
    const auto &t=d.ui.trace;
    assert(d.scan()==Admission::Yes);
    for (unsigned i=0;i<10 && !t.completed;++i) d.step();
    assert(t.completed==1 && t.scanAcks==1 && d.access.searches==scans+1);
    assert(d.scan()==Admission::Yes);
    const auto packet=echo(d.localMac,false);
    assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
    d.step();
    assert(d.access.outbound==1 && !d.packets.size() && d.access.searches==scans+1);
    d.step(29999);
    assert(d.access.searches==scans+1);
    d.run(10);
    assert(d.access.searches==scans+2 && t.completed==2 && t.scanAcks==2);
    network(d);
}

// Device initiates scanning, host notifies AP on return. Observe notification, TX result and next slice independently.
template<class Backend> void deviceDeparture() {
    for (unsigned action=0;action<4;++action) {
        Desktop<Backend> d;
        associatedBudget(d);
        const auto &t=d.ui.trace;
        auto &ap=d.access;
        const auto scans=ap.searches;
        d.radio.holdScan();
        assert(d.scan()==Admission::Yes);
        d.run(2);
        assert(!ap.asleep && !ap.dozeFrames && ap.searches==scans+1);
        // Parameter changes affect only future requests. Honor promised return confirmation and remaining slices.
        d.machine->background={};
        const auto packet=arp(d.localMac,false);
        assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
        if (action==1) assert(d.ui.cancel());
        d.step(action==2 ? 100000 : 1000);
        assert(t.scanAcks==unsigned(action==1 || action==2) && !ap.wakeFrames && !ap.outbound);
        d.radio.holdNext();
        d.radio.finishScan();
        d.run(3);
        assert(!ap.outbound && ap.wakeFrames==1 && d.packets.size()==1);
        d.radio.receipt(action!=3);
        if (action==3) {
            assert(!d.machine->update(d.now+=1000));
            assert(d.machine->pull({d.link},false)==Pull::Stop);
            d.stop(Cause::Hardware);
            assert(!ap.outbound && !t.completed && t.scanAcks==1);
            continue;
        }
        d.step();
        assert(ap.outbound==1 && !d.packets.size());
        d.step(29999);
        assert(ap.searches==scans+1);
        d.run(12);
        assert(t.scanAcks==1 && t.completed==unsigned(!action) && t.cancelled==unsigned(action==1));
        assert(ap.searches==scans+(action ? 1 : 2) && !ap.dozeFrames && ap.wakeFrames==(action ? 1u : 2u));
        network(d);
    }
}

template<class Backend> void hostProtectedSlices() {
    {
        Desktop<Backend> d;
        associatedBudget(d,true);
        auto &ap=d.access;
        const auto &t=d.ui.trace;
        const auto scans=ap.searches;
        d.radio.holdNext();
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(ap.asleep && ap.dozeFrames==1 && ap.searches==scans && !t.scanAcks);
        const auto packet=echo(d.localMac,false);
        assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
        d.radio.holdScan();
        d.radio.receipt(true);
        d.run(2);
        assert(ap.searches==scans+1 && !ap.outbound && !t.scanAcks);
        d.radio.holdNext();
        d.radio.finishScan();
        d.run(3);
        assert(!ap.asleep && ap.wakeFrames==1 && !ap.outbound && !t.scanAcks);
        // PM0 went on air. Wait for its matching completion before proceeding.
        d.radio.receipt(true);
        d.radio.holdNext();
        d.step();
        assert(ap.outbound==1 && d.packets.size()==0);
        d.step(29999);
        assert(ap.dozeFrames==1 && ap.searches==scans+1);
        d.step(1);
        d.step();
        assert(ap.dozeFrames==1 && !t.scanAcks);
        d.radio.receipt(true);
        d.run(10);
        assert(ap.searches==scans+2 && ap.dozeFrames==2 && ap.wakeFrames==2 && !ap.asleep);
        assert(t.completed==1 && t.visible==1 && t.scanAcks==1 && d.link);
        network(d);
    }
    for (unsigned action=0;action<4;++action) {
        Desktop<Backend> d;
        associatedBudget(d,true);
        auto &ap=d.access;
        const auto &t=d.ui.trace;
        const auto scans=ap.searches;
        d.radio.holdNext();
        assert(d.scan()==Admission::Yes);
        d.run(2);
        assert(ap.asleep && ap.searches==scans);
        if (!action) {
            assert(d.ui.cancel());
            d.step();
            assert(t.cancelled==1 && t.scanAcks==1 && ap.asleep);
        }
        if (action>=2) d.radio.holdScan();
        d.radio.receipt(action!=1);
        d.run(2);
        if (action>=2) {
            assert(ap.searches==scans+1 && ap.asleep);
            if (action==2) assert(d.ui.cancel());
            d.step(100000);
            assert(t.scanAcks==1 && ap.asleep && !ap.wakeFrames);
            // Neither cancellation nor expiry implies return. Exclude late broadcasts from system cache.
            const auto packet=arp(d.localMac,false);
            assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
            d.run(3);
            assert(!ap.outbound && ap.asleep);
            d.radio.finishScan();
        }
        d.run(10);
        assert(t.scanAcks==1 && !t.completed && !t.visible && d.link);
        assert(!ap.asleep && ap.dozeFrames==1 && ap.wakeFrames==1);
        assert(ap.searches==scans+(action>=2) && ap.outbound==unsigned(action>=2));
        network(d);
    }
}

// Request scan with data pending. Cancellation or timeout after acceptance but before startup entails no retune.
template<class Backend> void cancelBeforeScan(bool timeout) {
    Desktop<Backend> d;
    associatedBudget(d);
    auto &ap=d.access;
    const auto searches=ap.searches;
    const auto packet=echo(d.localMac,false);
    d.radio.holdNext();
    assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
    d.step();
    assert(ap.outbound==1 && d.scan()==Admission::Yes);
    d.run(2);
    assert(!d.machine->available() && d.machine->pull({d.link},false)==Pull::Stop);
    d.announce();
    assert(!d.ui.trace.visible && !d.ui.trace.scanAcks && ap.searches==searches);
    if (timeout) d.step(90000);
    else { assert(d.ui.cancel()); d.step(); }
    d.run(5);
    assert(d.ui.trace.scanAcks==1 && !d.ui.trace.completed &&
           d.ui.trace.cancelled==unsigned(!timeout) && d.ui.trace.scanFailures==unsigned(timeout));
    assert(!ap.asleep && !ap.dozeFrames && !ap.wakeFrames && ap.searches==searches);
    d.radio.receipt(true);
    d.run(3);
    assert(ap.searches==searches && d.machine->available() && d.scan()==Admission::Yes);
    d.run(16);
    assert(d.ui.trace.scanAcks==2 && d.ui.trace.completed==1 && ap.searches==searches+2 &&
           ap.wakeFrames==2 && !ap.asleep);
    network(d);
}

template<class Backend> void connectedSlices() {
    cancelBeforeScan<Backend>(false);
    cancelBeforeScan<Backend>(true);
    if constexpr (Backend::canProtectScan) hostProtectedSlices<Backend>();
    {
        // Cancel after first slice and data recovery. Do not retune at the former second-slice time.
        Desktop<Backend> d;
        associatedBudget(d);
        const auto before=d.access.searches;
        assert(d.scan()==Admission::Yes);
        for (unsigned i=0;i<10 && !d.access.wakeFrames;++i) d.step();
        assert(d.access.wakeFrames==1);
        d.step(1);
        assert(d.ui.cancel());
        d.run(8);
        assert(d.ui.trace.cancelled==1 && d.ui.trace.scanAcks==1 && d.access.searches==before+1);
        network(d);
    }
    {
        // Failed PM0 forbids queued TX and further use of this link's TX grant.
        Desktop<Backend> d;
        associatedBudget(d);
        d.radio.holdScan();
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(!d.access.asleep && !d.access.dozeFrames);
        d.radio.holdNext();
        d.radio.finishScan();
        d.run(4);
        assert(d.access.wakeFrames==1);
        auto &r=*d.machine;
        d.radio.receipt(false);
        assert(!r.update(d.now+=1000));
        assert(r.pull({d.link},false)==Pull::Stop);
        d.stop(Cause::Hardware);
        assert(d.ui.trace.scanAcks==1 && !d.ui.trace.completed);
    }
    puts("Associated sliced scan passed PM ACKs, traffic between slices, in-flight drain, cancellation and timeout return");
}
}
