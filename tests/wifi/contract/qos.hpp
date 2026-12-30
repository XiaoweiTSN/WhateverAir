#pragma once
#include "network_task.hpp"
#include "reorder.hpp"

namespace {
// A linear queue finds the earliest admissible packet. Check shared slot allocation, reclaim and reuse independently.
inline void outputOrder() {
    auto bank=std::make_unique<OutputQueues>();
    struct Item { uint64_t id,order; unsigned lane; };
    std::deque<Item> expected;
    uint32_t seed=0x913100;
    auto sample=[&]() {
        seed=seed*1664525u+1013904223u;
        return seed>>8;
    };
    uint64_t order=0;
    unsigned resets=0,full=0,reused=0;
    for (unsigned i=1;i<=64000;++i) {
        const auto op=sample()%1000;
        if (op<2) {
            bank->invalidate();
            expected.clear();
            order=0;
            ++resets;
        } else if (op<536) {
            const auto ac=sample()%4;
            uint8_t frame[14]{uint8_t(i),uint8_t(i>>8)};
            const bool accepted=bank->put(i,frame,sizeof frame,Ac(ac));
            assert(accepted==(expected.size()<128));
            if (accepted) {
                expected.push_back({i,++order,ac});
                reused+=order>128;
            } else ++full;
        } else {
            const auto mask=sample()%16;
            const auto stop=expected.empty() || sample()%3 ? 0 : expected[sample()%expected.size()].order;
            auto first=expected.begin();
            while (first!=expected.end() && !(mask&(1u<<first->lane))) ++first;
            Packet p{};
            const bool got=bank->take(p,mask,stop);
            assert(got==(first!=expected.end() && (!stop || first->order<stop)));
            if (got) {
                assert(p.id==first->id && p.order==first->order && unsigned(p.ac)==first->lane);
                assert(p.size==14 && p.bytes[0]==uint8_t(p.id) && p.bytes[1]==uint8_t(p.id>>8));
                expected.erase(first);
            }
        }
        assert(bank->size()==expected.size() && bank->available()+expected.size()==128);
    }
    assert(resets && full && reused);
}

// 25G332 supplies only periods via 437. Verify renewals and late old MACs on air using system data-path addresses.
template<class Backend> void systemKeepalive() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
    auto &os=s.infra;
    auto send=[&](unsigned kind,bool enabled,uint32_t ms,IOReturn expected=0) {
        uint32_t payload[]={kind ? 0u : 0x02580002u,0xaaaa0000u,kind,ms,0xaaaaaa00u};
        if (!kind) payload[1]|=enabled ? 0x101 : 1;
        payload[4]|=enabled;
        s.request([&] { assert(s.e.configureArp(payload,sizeof payload)==expected); });
    };
    send(1,true,20000,kIOReturnNotReady);
    s.connect();
    assert(s.reportIp(s.ipRound,IpResult::Manual));
    s.tick(2);
    std::vector<Bytes> seen;
    s.access.capture=&seen;
    auto p=arp(s.net.cached.bytes,false);
    memcpy(p.data(),router,6);
    memcpy(os.keepalive[0],p.data(),42);
    memset(p.data(),255,6);
    memset(p.data()+32,255,6);
    memcpy(p.data()+38,p.data()+28,4);
    memcpy(os.keepalive[1],p.data(),42);
    auto check=[&](bool garp) {
        assert(!seen.empty());
        const auto &v=seen.back();
        const auto *w=os.keepalive[garp];
        const auto n=v[0]==0x88 ? 32u : 30u;
        assert(v.size()==n+30 && !memcmp(v.data()+16,w,6) && !memcmp(v.data()+10,w+6,6));
        assert(!memcmp(v.data()+n,w+12,30));
    };
    auto elapse=[&](unsigned seconds) {
        for (unsigned i=0;i<2*seconds;++i) {
            timer+=500000000;
            s.announce();
            s.tick(2);
        }
    };
    send(2,true,20000,kIOReturnBadArgument);
    send(1,true,0,kIOReturnBadArgument);
    // Send GARP immediately and regular ARP after one period. Reject the accompanying WNM request separately.
    os.ipAvailable=true;
    const auto initial=os.meter;
    send(1,true,20000);
    s.tick(3);
    assert(seen.size()==1 && os.arpReads[1]==1);
    assert(os.meter.packets[0]==initial.packets[0]+1 && os.meter.bytes[0]==initial.bytes[0]+42);
    check(true);
    ++os.keepalive[1][31];
    ++os.keepalive[1][41];
    elapse(17);
    assert(seen.size()==1);
    elapse(4);
    assert(seen.size()==2);
    check(true);
    send(1,false,0);
    send(0,true,90000,kIOReturnUnsupported);
    s.tick(3);
    assert(!os.arpReads[0]);
    elapse(92);
    assert(seen.size()==3 && os.arpReads[0]==1);
    check(false);
    send(0,false,0);
    for (unsigned bad=0;bad<5;++bad) {
        auto *v=os.keepalive[1];
        if (bad==0) os.ipAvailable=false;
        if (bad==1) os.arpSize=41;
        if (bad==2) v[11]^=1;
        if (bad==3) v[27]^=1;
        if (bad==4) v[41]^=1;
        send(1,true,20000);
        s.tick(3);
        assert(seen.size()==3);
        os.ipAvailable=true;
        os.arpSize=42;
        memcpy(v,p.data(),42);
        send(1,false,0);
    }
    send(1,true,20000);
    send(1,false,0);
    s.tick(2);
    assert(seen.size()==3);
    send(1,true,20000);
    s.tick(2);
    assert(seen.size()==4);
    const auto reads=os.arpReads[1];
    s.sleep();
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v.size()==97 && v.front()==4 && v[28]==1 && v[30]==1 && v[32]==1);
    assert(!v[71] && !v[72] && !v[73] && !v[74]);
    assert(v[33]==os.arpReads[0]+os.arpReads[1] && v[34]==5 && v[35]==1 && v[36]==3);
#else
    assert(s.owner.policies.empty());
#endif
    s.wake();
    s.connect();
    elapse(22);
    assert(seen.size()==4 && os.arpReads[1]==reads);
    s.sleep();
}

// Both builds request dynamic power saving. Only expected firmware outcomes differ.
constexpr bool expectDynamicPower=true;
constexpr unsigned expectedPm=expectDynamicPower ? 2u : 0u;

// Observe system replies, radio configuration and submitted frames without reading current driver policy.
template<class Backend> void stationPolicy() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
#ifdef WA_EVENT_PROBE
    // 25G332 Broadcom accepts versions 1-3, offset +3 in 0-4 and +4 in 0-9. Leave other fields uninterpreted.
    uint8_t profile[56]={3,0,77,4,9};
    s.e.observeRadioRequest(255,profile);
    profile[0]=4;
    s.e.observeRadioRequest(255,profile);
    s.e.observeRadioRequest(255,nullptr);
    uint8_t chain[8]={};
    s.e.observeRadioRequest(260,chain);
    chain[4]=1;
    s.e.observeRadioRequest(260,chain);
    for (unsigned index:{124,125,140,63,143,147,148,149,150,64}) s.e.unsupported(index);
    s.e.unsupported(125);
#endif
    s.protectIp=s.allowSaving=true;
    uint32_t pref[]={1,1};
    uint8_t live=1;
    s.request([&] {
        uint32_t bad[]={1,2};
        assert(s.e.configureLink(5,bad,8)==kIOReturnBadArgument);
        assert(!s.e.configureLink(5,pref,8));
        assert(!s.e.configureLink(392,pref,8));
        assert(s.e.configureLink(436,&live,1)==kIOReturnNotReady);
        assert(s.e.configureLink(443,pref,8)==kIOReturnBadArgument);
        assert(s.e.configureLink(436,nullptr,1)==kIOReturnBadArgument);
    });
    s.connect();
    s.tick(3);
    assert(s.waitingForIp && s.radioRts()==32 && !s.radioPm());
#ifdef WA_EVENT_PROBE
    const auto &observed=s.owner.policies;
    assert(observed.size()==97 && observed[37]==8 && observed[38]==16 && observed[39]==512 &&
           observed[40]==2 && observed[41]==1 && observed[42]==1);
    for (unsigned i=60;i<=69;++i) assert(observed[i]==(i==61 ? 2 : 1));
    auto sample=[&] {
        timer+=1001000000;
        s.tick(2);
        assert(linkUp && observed[71] && observed[72]==bool(s.radioPm()) && observed[73]==s.radioRts());
    };
    sample();
    assert(observed[58]==32 && observed[59]==12 && observed[74]);
    assert(observed[81]==1 && observed[83]==1 && !observed[82] && !observed[84]);
#endif
    s.transmit(arp(s.localMac,false));
    assert(s.txTries()==12);
    const auto changes=s.changesSent();
    s.request([&] {
        // Ignore invalid unselected values. Reject the whole request if any selected RTS or power option cannot apply.
        uint32_t v[]={8,0xffffffffu,33,33,99,0x01000000u};
        assert(!s.e.configureLink(443,v,sizeof v));
        v[0]=5;
        v[5]=0x05000000u;
        assert(s.e.configureLink(443,v,sizeof v)==kIOReturnUnsupported);
        v[5]=0x03000000u;
        assert(s.e.configureLink(443,v,sizeof v)==kIOReturnBadArgument);
        uint32_t current[]={1,99};
        assert(!s.e.powerPreference(current,8) && current[1]==1);
    });
    s.transmit(echo(s.localMac,false));
    assert(s.txTries()==8 && s.radioRts()==32 && s.changesSent()==changes);
    s.request([&] { assert(!s.e.configureLink(436,&live,1)); });
    assert(s.reportIp(s.ipRound,IpResult::Manual));
    s.tick(3);
    assert(s.radioRts()==2347 && !s.radioPm());
#ifdef WA_EVENT_PROBE
    sample();
    assert(observed[56] && observed[57] && observed[59]==12 && !observed[72]);
    assert(observed[93]==2347 && observed[95]==6); // 443 requests six attempts. Combining with 436 yields twelve.
    assert(observed[79]==1 && !observed[80] && observed[82]==1 && observed[84]==1);
#endif
    live=0;
    s.request([&] { assert(!s.e.configureLink(436,&live,1)); });
    s.tick(3);
    assert(s.radioPm()==expectedPm);
#ifdef WA_EVENT_PROBE
    sample();
    assert(!observed[56] && observed[57] && observed[72]==expectDynamicPower);
    assert(observed[80]==1 && observed[85]==unsigned(expectDynamicPower) && !observed[86]);
#endif
    const auto count=s.scanStatus.size();
    const auto before=s.changesSent();
    s.requestScan({1});
    for (unsigned i=0;i<500 && s.scanStatus.size()==count;++i) s.tick();
    assert(s.scanStatus.size()==count+1 && !s.scanStatus.back());
    // 237 may precede return. Allow time for return and 45 ms home service.
    const auto deadline=timer+300000000;
    while (timer<deadline && (!expectDynamicPower || s.radioPm()!=2)) s.tick();
    assert(s.radioPm()==expectedPm && s.changesSent()==before+(expectDynamicPower ? 2u : 0u));
#ifdef WA_EVENT_PROBE
    sample();
    assert(observed[85]==(expectDynamicPower ? 2u : 0u) && observed[86]==unsigned(expectDynamicPower));
    assert(observed[83]==1 && observed[84]==1);
#endif
    s.request([&] {
        uint32_t overrideOff[2]={0,0};
        assert(!s.e.configureLink(392,overrideOff,8));
        assert(!s.e.powerPreference(overrideOff,8) && overrideOff[1]==1);
    });
    s.tick(2);
    assert(!s.radioPm());
    s.request([&] { s.protection(true); });
    s.tick(2);
    assert(s.radioRts()==32);
    const auto old=s.ipRound;
    s.sleep();
    s.protectIp=false;
    s.wake();
    s.connect();
    s.tick(3);
    assert(!s.reportIp(old,IpResult::V6) && !s.radioPm() && s.radioRts()==2347);
#ifdef WA_EVENT_PROBE
    sample();
    assert(!observed[83] && !observed[84] && !observed[85] && !observed[86]);
#endif
    s.transmit(echo(s.localMac,false));
    assert(s.txTries()==15);
    s.request([&] { s.protection(true); });
    s.tick(2);
    assert(s.radioRts()==32);
    s.request([&] { assert(!s.e.leave(false)); });
    s.tick(10);
    assert(!linkUp && s.radioRts()==2347 && !s.radioPm());
    // After RTS refusal, preserve long-frame attempts from the same 443 and allow subsequent IP protection this generation.
    s.connect();
#ifdef WA_EVENT_PROBE
    sample();
    const auto requested=observed[81], applied=observed[83];
    assert(applied==1 && !observed[85]);
#endif
    const auto attempts=s.attempts;
    s.refuseLinkSetting();
    s.request([&] { s.protection(true); });
    s.tick(3);
    assert(s.attempts==attempts && linkUp && s.radioRts()==2347);
#ifdef WA_EVENT_PROBE
    sample();
    assert(observed[14] && !observed[72] && observed[73]==2347);
    // A previous link set RTS this boot. Rejection increments requests but leaves confirmations unchanged.
    assert(observed[81]==requested+1 && observed[83]==applied && !observed[85]);
#endif
    s.transmit(echo(s.localMac,false));
    assert(s.txTries()==12);
    s.request([&] {
        uint32_t q[]={12,32,0,0,0,0x13000000u};
        assert(!s.e.configureLink(443,q,24));
    });
    s.sleep();
    s.wake();
    s.connect();
    const auto beforeRts=s.commandsFor(false);
    s.refuseLinkSetting(true);
    s.request([&] {
        uint32_t q[]={12,32,0,0,1,0x13000000u};
        assert(!s.e.configureLink(443,q,24));
    });
    s.tick(3);
    assert(linkUp && !s.radioPm() && s.radioRts()==32);
    // The same final value can mask erroneous withdrawal and restoration one tick later.
    assert(s.commandsFor(false)==beforeRts+1);
    s.transmit(arp(s.localMac,false));
    assert(s.txTries()==12);
    s.sleep();
}


// Judge by device operations, actual frames and system results. Use probes only for final cross-checking.
template<class Backend> void independentSettings() {
    constexpr uint32_t rtsError=0x81020400u,powerError=0xffffffffu;
    for (bool denyPower:{false,true}) {
        // Forced off suppresses enable commands, leaving the injected refusal unused.
        const bool powerRefused=denyPower && expectDynamicPower;
        const unsigned rejectedCalls=unsigned(!denyPower || powerRefused);
        const unsigned activePm=denyPower ? 0u : expectedPm;
        auto host=networkHost<Backend>(false,true);
        auto &s=*host;
        s.protectIp=s.allowSaving=true;
        if (!denyPower) s.refuseLinkSetting(false,rtsError);
        s.connect();
        s.tick(3);
        const auto boot=s.attempts;
        assert(s.waitingForIp && !s.radioPm() && s.radioRts()==(denyPower ? 32u : 2347u));
        s.transmit(arp(s.localMac,false));
        assert(s.txTries()==12);
        if (denyPower) s.refuseLinkSetting(true,powerError);
        assert(s.reportIp(s.ipRound,IpResult::Dhcp));
        s.tick(3);
        assert(s.radioRts()==2347 && s.radioPm()==activePm);
        assert(s.commandsFor(denyPower)==rejectedCalls);
        // Protect IP again this boot. Disable newly enabled power saving even with RTS already suppressed.
        s.request([&] { s.protection(true); });
        s.tick(3);
        assert(!s.radioPm() && s.radioRts()==(denyPower ? 32u : 2347u));
        s.transmit(echo(s.localMac,false));
        assert(s.txTries()==12);
        s.request([&] {
            uint32_t pm[2]={1,1},rts[6]={0,32,0,0,0,0x02000000u};
            assert(s.e.configureLink(392,pm,8)==(powerRefused ? kIOReturnUnsupported : kIOReturnSuccess));
            assert(s.e.configureLink(443,rts,24)==(denyPower ? kIOReturnSuccess : kIOReturnUnsupported));
            s.protection(false);
        });
        s.tick(3);
        assert(s.radioRts()==2347 && s.radioPm()==activePm);
        auto scan=[&] {
            const auto n=s.scanStatus.size();
            s.requestScan({1,6,11,149,161});
            for (unsigned i=0;i<1000 && s.scanStatus.size()==n;++i) s.tick();
            assert(s.scanStatus.size()==n+1 && !s.scanStatus.back());
            s.tick(40);
            assert(linkUp && !s.access.asleep);
        };
        const auto powerBefore=s.commandsFor(true);
        const auto before=s.scanWorkCount();
        scan();
        assert(s.commandsFor(true)==powerBefore+(activePm ? 2u : 0u));
        assert(s.radioPm()==activePm);
        const auto quiet=s.scanWorkCount();
        uint8_t realtime=1;
        s.request([&] { assert(!s.e.configureLink(436,&realtime,1)); });
        s.tick(3);
        assert(!s.radioPm());
        scan();
        assert(!s.radioPm());
        s.checkScanWork(quiet-before,s.scanWorkCount()-quiet);
        realtime=0;
        s.request([&] { assert(!s.e.configureLink(436,&realtime,1)); });
        s.tick(3);
        assert(s.radioPm()==activePm);
        assert(s.commandsFor(denyPower)==rejectedCalls && s.attempts==boot && linkUp);
#ifdef WA_EVENT_PROBE
        auto sample=[&] { timer+=1001000000; s.tick(2); };
        sample();
        const auto &v=s.owner.policies;
        assert(v.size()==97 && v[0]==4 && v[14]==bool(rejectedCalls) && v[71] && v[57] && v[58]==2347);
        assert(v[72]==bool(activePm) && v[73]==2347 && v[87]==!denyPower && v[88]==powerRefused);
        assert(v[89]==s.commandsFor(false) && v[90]==s.commandsFor(true));
        assert(v[91]==(denyPower ? 0 : rtsError) && v[92]==(powerRefused ? powerError : 0));
        assert(v[93]==(denyPower ? 2347u : 32u) && v[94]==unsigned(expectDynamicPower) && v[95]==6);
#endif
        s.request([&] { assert(!s.e.leave(false)); });
        s.tick(10);
        s.connect();
        s.tick(3);
        assert(s.reportIp(s.ipRound,IpResult::Dhcp));
        s.tick(3);
        assert(linkUp && s.commandsFor(denyPower)==rejectedCalls && s.radioPm()==activePm);
        s.sleep();
        s.wake();
        s.connect();
        s.tick(3);
        assert(s.radioRts()==32 && !s.radioPm());
        assert(s.reportIp(s.ipRound,IpResult::Dhcp));
        s.tick(3);
        assert(linkUp && s.radioPm()==expectedPm && s.radioRts()==2347);
#ifdef WA_EVENT_PROBE
        sample();
        assert(!v[14] && !v[87] && !v[88] && v[89]==2 && v[90]==unsigned(expectDynamicPower) && !v[91] && !v[92]);
#endif
        s.sleep();
    }
    // Confirm a nondefault threshold before rejecting new RTS in 443. Enable or retain power saving as requested.
    // Restoring defaults generates a separate success. Keep the rejection code and exclude it from system request counts.
    for (bool alreadySaving:{false,true}) {
        auto host=networkHost<Backend>(false,true);
        auto &s=*host;
        s.connect();
        auto apply=[&](uint32_t rts,uint32_t pm) {
            s.request([&] {
                uint32_t q[]={12,rts,0,0,pm,0x13000000u};
                assert(!s.e.configureLink(443,q,sizeof q));
            });
            s.tick(3);
        };
        apply(32,alreadySaving);
        assert(s.radioRts()==32 && bool(s.radioPm())==(alreadySaving && expectDynamicPower));
        assert(s.commandsFor(false)==1 && s.commandsFor(true)==unsigned(alreadySaving && expectDynamicPower));
        const auto boot=s.attempts;
        s.refuseLinkSetting(false,rtsError);
        apply(64,1);
        assert(linkUp && s.radioRts()==2347 && s.radioPm()==expectedPm);
        assert(s.commandsFor(false)==3 && s.commandsFor(true)==unsigned(expectDynamicPower));
        // After initial power-off refusal confirm withdrawal, suppress both settings and keep 12 attempts.
        s.refuseLinkSetting(true,powerError);
        apply(32,0);
        assert(linkUp && s.radioRts()==2347 && !s.radioPm());
        assert(s.commandsFor(false)==3 && s.commandsFor(true)==(expectDynamicPower ? 3u : 0u));
        apply(32,1);
        s.transmit(arp(s.localMac,false));
        assert(linkUp && s.attempts==boot && s.txTries()==12);
        assert(s.commandsFor(false)==3 && s.commandsFor(true)==(expectDynamicPower ? 3u : 0u));
#ifdef WA_EVENT_PROBE
        timer+=1001000000;
        s.tick(2);
        const auto &v=s.owner.policies;
        assert(v.size()==97 && v[57] && v[58]==32 && v[59]==12);
        assert(v[71] && !v[72] && v[73]==2347 && v[87] && v[88]==expectDynamicPower);
        assert(v[89]==2 && v[90]==(expectDynamicPower ? 2u : 0u));
        assert(v[91]==rtsError && v[92]==(expectDynamicPower ? powerError : 0));
        // Current request is 32 and on. RTS refusal belongs to 64. Only enabled power saving can receive an off refusal.
        assert(v[93]==64 && v[94]==0 && v[95]==12);
#endif
        s.sleep();
    }
    puts(expectDynamicPower ? "Independent link option rejections passed long retry, live scan limits, off-channel power saving and recovery after rebuild"
                            : "Dynamic power saving disabled at build time. System requests, RTS, long retry, off-channel protection and recovery after rebuild passed independently");
}

// System tags mbuf traffic class. Judge classification and queue progress only by AP-received frames.
template<class Backend> void systemClasses() {
    {
        TrafficModel wcl({});
        wcl.read({2,0,10002,0,0,0,1900000000});
        assert(!wcl.realtime && !wcl.idle);
        wcl.read({3,2,10003,2,0,0,3800000000});
        assert(wcl.realtime);
        wcl.read({3,2,10003,2,1,0,7800000000});
        assert(wcl.realtime && wcl.idle);
        wcl.read({3,2,10004,2,1,0,8800000000});
        assert(!wcl.realtime && !wcl.idle);
    }
    for (unsigned mode=0;mode<4;++mode) {
        auto host=networkHost<Backend>(false,true);
        auto &s=*host;
        auto &ap=s.access;
        ap.advertisedQos=wmmParams();
        if (mode!=1) ap.acceptedQos=wmmParams();
        if (mode==3) ap.acceptedQos[10]|=16; // Downgrade VO to VI.
        s.io.runtime->mode=mode ? StationMode::Wmm : StationMode::Legacy;
        s.connect();
        const auto sample=[&] {
            TrafficModel::Report report{};
            s.request([&] {
                uint8_t row[58]{};
                row[0]=row[57]=0xd1;
                assert(s.e.trafficCounters(nullptr,56)==kIOReturnBadArgument);
                assert(s.e.trafficCounters(row+1,55)==kIOReturnBadArgument);
                assert(!s.e.trafficCounters(row+1,56));
                assert(row[0]==0xd1 && row[57]==0xd1);
                memcpy(&report,row+1,56);
                assert(!report.direct && !report.nan);
            });
            return report;
        };
        const auto base=sample();
        assert(base.ns==mach_continuous_time());
        TrafficModel wcl(base);
        unsigned classified=0;
        std::vector<Bytes> frames;
        ap.capture=&frames;
        auto post=[&](int c,unsigned id) {
            auto bytes=numberedEcho(s.net.cached.bytes,uint16_t(id));
            Frame m{};
            m.len=bytes.size();
            memcpy(m.buf,bytes.data(),bytes.size());
            m.trafficClass=c;
            m.readClass=&classified;
            s.bsd.submit(m);
        };
        auto number=[](const Bytes &v) {
            const auto off=v[0]==0x88 ? 38 : 36;
            return unsigned(v.at(off)*256+v.at(off+1));
        };
        // Use fixed classes independent of driver AC definitions. Both unknown classes should fall back to regular traffic.
        const auto &meter=s.infra.meter;
        auto expected=meter;
        const auto checkMeter=[&] {
            for (unsigned i=0;i<5;++i) {
                assert(meter.packets[i]==expected.packets[i]);
                assert(meter.bytes[i]==expected.bytes[i]);
            }
        };
        const int classes[]={0,1,2,3,4,-1};
        const unsigned tids[]={0,1,5,6,0,0};
        for (unsigned i=0;i<6;++i) {
            post(classes[i],i+1);
            s.tick(2);
            assert(frames.size()==i+1 && number(frames.back())==i+1);
            if (mode<2) assert(frames.back()[0]==8 && !classified);
            else {
                const auto tid=mode==3 && i==3 ? 5 : tids[i];
                assert(classified==i+1 && frames.back()[0]==0x88 && frames.back()[24]==tid);
            }
            // Recover Ethernet length from AP-received frames by removing MAC, QoS and LLC/SNAP overhead.
            const auto &air=frames.back();
            const auto lane=air[0]!=0x88 ? 0 : air[24]==1 ? 1 : air[24]==5 ? 2 : air[24]==6 ? 3 : 0;
            ++expected.packets[lane];
            expected.bytes[lane]+=air.size()-(air[0]==0x88 ? 20 : 18);
            checkMeter();
            const auto report=sample();
            assert(report.allTx==base.allTx+i+1);
            assert(report.tx==base.tx+unsigned(mode>=2)*(unsigned(i>=2)+unsigned(i>=3)));
        }
        if (mode>=2) {
            const auto packet=echo(s.net.cached.bytes,true);
            auto delivered=s.bsd.delivered;
            for (unsigned tid=0;tid<8;++tid) {
                s.injectFrame(numbered(ap.address,packet,tid,32+tid,false));
                s.tick(2);
                assert(s.bsd.delivered==++delivered);
                ++expected.packets[4];
                expected.bytes[4]+=s.bsd.last.size();
                checkMeter();
                const auto report=sample();
                assert(report.allRx==base.allRx+tid+1 && report.rx==base.rx+(tid>=4 ? tid-3 : 0));
            }
            noMemory=true;
            s.injectFrame(numbered(ap.address,packet,7,55,false));
            s.tick(2);
            noMemory=false;
            checkMeter();
            s.bsd.refuseInput=true;
            s.injectFrame(numbered(ap.address,packet,7,56,false));
            s.tick(2);
            s.bsd.refuseInput=false;
            checkMeter();
            wcl.read(sample());
            assert(s.bsd.delivered==delivered && wcl.last.rx==base.rx+4 && wcl.realtime);
#ifdef WA_EVENT_PROBE
            timer+=1001000000;
            s.tick(2);
            const auto &v=s.owner.policies;
            assert(v[75]==(mode==3 ? 2u : 1u) && v[76]==unsigned(mode!=3));
            assert(v[77]==2 && v[78]==2);
#endif
        }
        frames.clear();
        if (mode==2) {
            s.holdData();
            for (unsigned i=1;i<=48;++i) post(0,i);
            s.tick(3);
            const auto full=frames.size();
            assert(full>0 && full<48);
            assert(meter.packets[0]==expected.packets[0]+full);
            post(3,51);
            post(1,52);
            post(2,53);
            s.tick(4);
            assert(frames.size()==full+3);
            assert(sample().allTx==base.allTx+6+full+3 && sample().tx==base.tx+4);
            bool seen[8]{};
            for (unsigned i=full;i<frames.size();++i) {
                const auto &v=frames[i];
                const auto tid=v[24];
                assert(tid<8 && !seen[tid]);
                assert((tid==6 && number(v)==51) || (tid==1 && number(v)==52) ||
                       (tid==5 && number(v)==53));
                seen[tid]=true;
            }
            s.resumeData();
            s.tick(24);
            unsigned next=1;
            for (const auto &v:frames) if (!v[24]) assert(number(v)==next++);
            assert(next==49 && frames.size()==51);
            for (const auto &v:frames) {
                const auto lane=v[24]==1 ? 1 : v[24]==5 ? 2 : v[24]==6 ? 3 : 0;
                ++expected.packets[lane];
                expected.bytes[lane]+=v.size()-20;
            }
            checkMeter();
            assert(sample().allTx==base.allTx+6+51 && sample().tx==base.tx+4);
        }
        frames.clear();
        if (mode>=2) {
            // After simultaneous congestion, prioritize address maintenance. Preserve system order when VO and VI share a downgraded TID.
            s.stallRing();
            const int burst[]={3,3,2,2,0,1,1,0};
            for (unsigned i=0;i<8;++i) post(burst[i],i+1);
            s.tick(2);
            s.queuePacket(arp(s.net.cached.bytes,false));
            s.tick();
            assert(frames.empty());
            s.freeRing();
            s.tick(10);
            assert(frames.size()==9 && frames[0][0]==8 && frames[0][31]==6);
            unsigned prev[8]{};
            for (unsigned i=1;i<=8;++i) {
                const auto &v=frames[i];
                const auto seq=number(v);
                assert(seq && seq<=8);
                const auto wanted=mode==3 && burst[seq-1]==3 ? 5 : tids[burst[seq-1]];
                assert(v[0]==0x88 && v[24]==wanted && seq>prev[wanted]);
                prev[wanted]=seq;
            }
            frames.clear();
        }
        for (unsigned i=0;i<257;++i) post(classes[i%4],i+1);
        s.tick(90);
        assert(frames.size()==257);
        unsigned last[8]{};
        for (unsigned i=0;i<frames.size();++i) {
            const auto &v=frames[i];
            const auto seq=number(v);
            if (mode<2) { assert(seq==i+1 && v[0]==8); continue; }
            assert(seq>=1 && seq<=257);
            const auto tid=mode==3 && seq%4==0 ? 5 : tids[(seq-1)%4];
            assert(v[0]==0x88 && v[24]==tid && seq>last[tid]);
            last[tid]=seq;
        }
        assert(s.bsd.freed==s.bsd.pulled && s.bsd.pending.empty() && !s.io.stats.busy);
        if (mode==2) {
            frames.clear();
            s.stallRing();
            for (unsigned i=0;i<8;++i) post(classes[i%4],i+1);
            s.tick(3);
            assert(frames.empty());
            s.freeRing();
            s.sleep();
            sleptNs+=30000000000ull;
            ap.acceptedQos.clear(); // AP declines WMM after reconnect. Never reuse old queues or classification.
            s.wake();
            s.connect();
            assert(sample().ns==mach_continuous_time() && sample().tx>=base.tx+4);
            s.tick(4);
            assert(frames.empty());
            post(3,11);
            s.tick(2);
            assert(frames.size()==1 && frames.front()[0]==8 && number(frames.front())==11);
        }
        s.sleep();
    }
}

template<class Backend> void qosNegotiation() {
    for (unsigned mode=0;mode<7;++mode) {
        Desktop<Backend> d;
        auto &r=*d.machine;
        auto &ap=d.access;
        r.mode=mode ? StationMode::Wmm : StationMode::Legacy;
        if (mode!=1) ap.advertisedQos=wmmParams();
        if (mode!=2) ap.acceptedQos=wmmParams();
        if (mode==3) ap.acceptedQos[10]=2; // Duplicate ACI.
        if (mode==4) ap.advertisedQos={221,7,0,80,242,2,0,1,0};
        if (mode==5) ap.acceptedQos[10]|=16; // VO requires admission.
        if (mode==6) ap.acceptedQos[10]|=16,ap.acceptedQos[18]|=16,ap.acceptedQos[14]|=16;
        d.associate(commandFor(ap.address));
        d.run(12);
        d.announce();
        assert(d.link && ap.requestedQos==(mode>=2));
        const auto v=echo(d.localMac,false);
        const Flow voice{d.link,{Interface::Station,0,6}};
        if (mode<4) {
            assert(r.pull(voice,false)==Pull::Stop);
            assert(r.send(voice,d.now,v.data(),unsigned(v.size()))==Offer::Drop);
            network(d);
            continue;
        }
        // TIDs 0 and 3 share an AC but have separate sequence spaces. Apply the same downgrade at dequeue and TX.
        unsigned seq[8]{};
        for (unsigned pass=0;pass<2;++pass) for (unsigned tid=0;tid<8;++tid) {
            Flow desired{d.link,{Interface::Station,0,uint8_t(tid)}};
            const auto expected=mode==6 && tid!=1 ? 2 : mode==5 && tid>=6 ? 5 : tid;
            assert(r.pull(desired,false)==Pull::All);
            assert(r.send(desired,d.now,v.data(),unsigned(v.size()))==Offer::Queued);
            d.step();
            const auto &frame=ap.last;
            assert(frame[0]==0x88 && frame[24]==expected && frame.size()==v.size()+20);
            assert((unsigned(frame[22] | frame[23]<<8)>>4)==seq[expected]++);
            assert(!memcmp(frame.data()+32,v.data()+12,v.size()-12));
        }
        if (mode==4) {
            auto check=[&](int tid) {
                assert(r.send(voice,d.now,v.data(),unsigned(v.size()))==Offer::Queued);
                d.step();
                assert(ap.last[0]==0x88 && ap.last[24]==tid);
            };
            auto changed=wmmParams();
            changed[10]|=16;
            ap.advertisedQos=changed;
            d.announce();
            check(6); // Same count.
            changed[8]=15;
            ap.advertisedQos=changed;
            auto wrong=ap.advertisement();
            wrong[15]^=2;
            wrong[21]^=2;
            d.injectFrame(wrong);
            d.step();
            check(6); // Another AP with the same SSID.
            ap.advertisedQos[14]=0x62;
            d.announce();
            check(6); // Corrupt update.
            ap.advertisedQos=changed;
            d.announce();
            check(5);
            ap.advertisedQos=wmmParams();
            ap.advertisedQos[8]=0;
            d.announce();
            check(6); // Four-bit counter wrap.
        }
        const auto down=echo(d.localMac,true);
        auto wire=data(ap.address,d.localMac,false,false,6);
        wire.resize(32);
        wire.insert(wire.end(),down.begin()+12,down.end());
        d.injectFrame(wire);
        d.step();
        assert(d.payload==down);
        d.stop();
    }
    puts("WMM passed four queues, eight priority sequence spaces, admission downgrade and fallback on invalid responses");
}
}
