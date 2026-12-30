#pragma once
#include "mt7922_radio.hpp"
#include "tests/wifi/contract/iphone_replay.hpp"

namespace crossband {
// Firmware sees only RLM, BSS_BASIC, STA_REC, radio commands and PM frames received by the AP.
// Check the known problematic command order without predicting whether removal retunes firmware.
struct Firmware : AccessPoint {
    struct Removal {
        uint8_t programmed,channel;
        unsigned path;
        bool protectedByAp;
    };
    std::vector<Removal> removals;
    bool refuseBss=false,refuseSecond=false;
    uint64_t stallNs=0;
    void command(Card &card,const uint8_t *p,unsigned n) override {
        if (refuseSecond && p[43]==7 && p[34]==3 && p[48]==1 && n>=76 && !p[64] && removeCommands) {
            assert(!directSta[14].stage && directSta[13].stage==2);
            refuseSecond=false;
            holdRemoval=true;
            AccessPoint::command(card,p,n);
            holdRemoval=false;
            return;
        }
        if (p[43]==7 && p[34]==2 && n==84 && p[48]==1 && !shortWord(p+52) && !p[56]) {
            removals.push_back({directBssChannel,lastChannel,paths,asleep});
            if (refuseBss) {
                refuseBss=false;
                fault=Fault::Rejected;
                Peer::command(card,p,n);
                fault=Fault::None;
                return;
            }
            timer+=stallNs;
            stallNs=0;
        }
        AccessPoint::command(card,p,n);
    }
};

enum class Situation { Shared, OtherChannel, RejectFirst, Late, NoContact, NewPeer,
                       JoinSix, SoleBand, Split, RejectSecond, Partial, RejectRebuild };

static void run(Situation mode,uint8_t home) {
    discovery_tests::Pair a;
    auto host=networkHost<Mt7922Radio<Firmware>>();
    auto &s=*host;
    auto &fw=s.access;
    fw.channel=home;
    s.connect();
    a.start(s,true,home);
    // Reuse home and 149 at 20 MHz. Request an explicit table-wide maximum to retain the trigger.
    a.sequence[1]|=1u;
    const bool pair=mode==Situation::Shared || mode==Situation::RejectSecond || mode==Situation::Split;
    if (pair || mode==Situation::NewPeer || mode==Situation::JoinSix) discovery_tests::hearSecond(a,s,home);
    const auto wait=[&](auto condition) {
        for (unsigned i=0;!condition();++i) { assert(i<1400); s.tick(); }
    };
    const auto set=[&](uint8_t channel) {
        for (unsigned i=0;i<16;++i) a.slot(i,channel);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    };
    const auto idle=[&] {
        set(0);
        wait([&]{ return !a.open && !fw.asleep; });
        s.tick(4);
        assert(linkUp && !fw.visiting && fw.lastChannel==home);
    };
    idle();
    assert(a.requestPeer(s,0,home));
    if (pair) assert(a.second.requestPeer(s,0,home));
    wait([&]{ return a.cached && (!pair || a.second.cached); });
    // Empty windows allow registration only. Establish programmed==home in real contact to exercise pre-removal.
    assert(!fw.secondBss && !fw.directSta[14].stage && !fw.directSta[13].stage);
    set(home);
    wait([&]{ return a.open && fw.directSta[14].stage==2 && (!pair || fw.directSta[13].stage==2); });
    idle();
    assert(fw.directBssChannel==home && fw.directSta[14].stage==2);
    assert(a.requestPeer(s,6,149));
    if (pair) assert(a.second.requestPeer(s,6,6));
    wait([&]{ return a.notifications.size()==2 && (!pair || a.second.notifications.size()==2); });
    const auto send=[&](uint8_t channel,unsigned token) {
        set(channel);
        assert(a.offer(s,token));
        wait([&]{ return !a.done.empty() && a.done.back()==token; });
        assert(fw.directFrames.back().channel==channel);
        idle();
    };
    if (mode==Situation::OtherChannel) {
        // Visit 6 then 149 to program a non-home channel. Switch first and remove afterward here.
        assert(a.requestPeer(s,6,6));
        send(6,31);
        assert(a.requestPeer(s,6,149));
    }
    send(149,32);
    // Both logical targets become 149 after reuse. Only firmware receipt of RLM distinguishes them.
    const bool other=mode==Situation::OtherChannel;
    assert(fw.directBssChannel==(other ? 149 : home));
    const auto paths=fw.paths,boots=s.attempts,wakes=fw.wakeFrames,removed=fw.removeCommands;
    const auto windows=a.windows.size(),count=fw.removals.size(),sent=fw.directFrames.size();
    if (mode==Situation::SoleBand || mode==Situation::Split) {
        // 129 retains 149 but 143 allows only 6. Local 5 GHz slots cannot exclude this peer.
        if (!pair) {
            assert(a.requestPeer(s,6,6));
            wait([&]{ return a.notifications.size()==3; });
        }
        for (unsigned i=0;i<16;++i) a.slot(i,i%2 ? 149 : 6);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
        assert(pair ? a.second.offer(s,38) : a.offer(s,38));
        wait([&]{ return a.done.size()>sent; });
        assert(a.done.back()==38 && fw.directFrames.back().channel==6 && fw.directBssChannel==6);
        assert(fw.removals.size()>count && fw.removals[count].channel==home && s.attempts==boots);
        s.sleep();
        return;
    }
    if (mode==Situation::JoinSix) {
        // Original 143 meets only on 149. Add a first 143 during a 6 announcement without permanent refusal or home table removal on 6.
        for (unsigned i=0;i<16;++i) a.slot(i,i%4==0 ? 6 : i%4==2 ? 149 : 0);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); a.automatic(s.e,UINT32_MAX); });
        wait([&]{ return a.open && a.windows.back().channel==6; });
        if (!discovery_tests::phone::check(fw.directBssChannel==home && fw.removals.size()==count,
            "retain/new-143","Preserve the table until a new request arrives")) { s.sleep(); return; }
        assert(a.second.requestPeer(s,0,6));
        const auto opened=a.windows.size();
        wait([&]{ return a.second.cached || a.windows.size()>opened+2; });
        assert(a.second.cached && a.second.notifications.size()==1);
        assert(a.second.offer(s,39));
        wait([&]{ return a.done.size()>sent; });
        assert(a.done.back()==39 && fw.directFrames.back().channel==6);
        assert(fw.removals.size()>count && fw.removals[count].channel==home && s.attempts==boots);
        s.sleep();
        return;
    }
    if (mode==Situation::NoContact || mode==Situation::NewPeer) {
        // Announcements alone, no overlap. Avoid immediate rebuild after removal and duplicate deletion on cache expiry.
        a.once(s);
        set(6);
        wait([&]{ return a.open; });
        assert(a.windows.back().channel==6 && !fw.secondBss);
        idle();
        assert(a.cached && !fw.secondBss && fw.removals.size()==count+1);
        if (mode==Situation::NewPeer) {
            // A new peer registration must rebuild retained peers at their original WCIDs without repeating identity notifications.
            assert(a.second.requestPeer(s,0,149));
            wait([&]{ return a.second.cached; });
            assert(!fw.secondBss && !fw.directSta[13].stage && !fw.directSta[14].stage);
            assert(a.notifications.size()==2 && a.second.notifications.size()==1);
            send(149,33);
            assert(fw.directSta[13].stage==2 && fw.directSta[14].stage==2);
            assert(fw.directBssChannel==149 && s.attempts==boots);
            s.sleep();
            return;
        }
        assert(a.requestPeer(s,2));
        wait([&]{ return !a.cached; });
        assert(a.notifications.back()==3 && fw.removeCommands==removed+1 && fw.removals.size()==count+1);
        assert(a.requestPeer(s,0,149));
        wait([&]{ return a.cached; });
        send(149,33);
        assert(fw.directSta[14].stage==2 && fw.directBssChannel==149 && s.attempts==boots);
        s.sleep();
        return;
    }
    assert(a.requestPeer(s,6,6));
    wait([&]{ return a.notifications.size()==(other ? 5 : 3); });
    unsigned failures=0;
    s.onStop=[&](Cause why){ if (why==Cause::Hardware) ++failures; };
    if (mode==Situation::RejectFirst) s.delayDetach(true);
    if (mode==Situation::RejectSecond) fw.refuseSecond=true;
    if (mode==Situation::Late) fw.stallNs=30000000;
    if (mode==Situation::Partial) fw.refuseBss=true;
    if (mode==Situation::RejectRebuild) s.failBandChange();
    assert(a.offer(s,34));
    if (pair) assert(a.second.offer(s,35));
    if (mode==Situation::Late) {
        // Separate channel 6 slots. Let 30 ms removal exhaust one slot's entry budget and retry later.
        for (unsigned i=0;i<16;++i) a.slot(i,i%2 ? 0 : 6);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    } else set(6);
    if (mode==Situation::Partial || mode==Situation::RejectSecond || mode==Situation::RejectRebuild) {
        wait([&]{ return failures!=0; });
        assert(failures==1 && !s.hardwareActive && fw.directFrames.size()==sent);
        assert(!a.online && a.done.size()==sent+1+pair && a.done[sent]==10034);
        if (pair) assert(a.done.back()==10035 && !fw.refuseSecond);
        if (mode==Situation::RejectRebuild) assert(fw.paths==paths+1 && a.windows.size()==windows+1);
        else assert(!fw.refuseBss && fw.paths==paths && a.windows.size()==windows);
        wait([&]{ return s.hardwareActive; });
        assert(s.attempts==boots+1 && !fw.secondBss);
        s.onStop={};
        s.sleep();
        return;
    }
    if (mode==Situation::RejectFirst || mode==Situation::Late) {
        // First STA removal fails or misses departure. End protection on schedule and keep packets for the next visit.
        wait([&]{ return fw.wakeFrames>wakes; });
        assert(!fw.asleep && fw.paths==paths && a.windows.size()==windows && fw.directFrames.size()==sent);
        assert(fw.removeCommands==removed+1 && fw.secondBss==(mode==Situation::RejectFirst));
        assert(a.cached && !failures && s.attempts==boots);
        s.delayDetach(false);
    }
    wait([&]{ return fw.directFrames.size()==sent+1+pair && a.done.size()==sent+1+pair; });
    assert(fw.directFrames[sent].channel==6);
    if (!pair) assert(a.done[sent]==34);
    else {
        // Both peers complete in order. Either may start the rotation.
        assert((a.done[sent]==34 && a.done[sent+1]==35) || (a.done[sent]==35 && a.done[sent+1]==34));
        assert(fw.directFrames[sent+1].channel==6);
        assert(fw.directSta[13].stage==2 && a.second.notifications.size()==2);
    }
    assert(fw.directSta[14].stage==2 && fw.directBssChannel==6 && fw.removals.size()==count+1);
    const auto &transition=fw.removals.back();
    assert(transition.protectedByAp && transition.programmed==(other ? 149 : home));
    assert(transition.channel==(other ? 6 : home) && transition.path==paths+other);
    idle();
    assert(!failures && fw.paths==paths+2 && fw.dozeFrames==fw.wakeFrames && s.attempts==boots);
    s.onStop={};
    s.sleep();
}

// Replay lt=25 home 161 backlog and seven long retries at slot 15 -> 0 (149).
// Home TX also observes shallow depth, three attempts, head age and pending airtime deadlines.
// Drain the tail then transmit on 149 immediately next slot without blocking later windows.
static void homeChannelDirectBudget() {
    auto host=networkHost<Mt7922Radio<Firmware>>();
    auto &s=*host;
    auto &fw=s.access;
    fw.channel=161;
    s.connect();
    discovery_tests::Skywalk a(s.e);
    a.setup(s,true,false);
    constexpr uint8_t sched[16]={149,0,0,0,0,0,0,0,6,0,0,0,0,0,0,161};
    a.advertise(s,true,sched,a.mine);
    discovery_tests::Skywalk::Packet seed{a.ethernet(true)};
    s.request([&]{ assert(a.createFlow(seed)); });
    auto beacon=timer;
    const auto wait=[&](auto condition) {
        for (unsigned i=0;!condition();++i) {
            if (!fw.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
            assert(i<4000 && linkUp);
            s.tick();
        }
    };
    wait([&]{ return a.cached; });
    discovery_tests::appleSlots(s,a,sched);
    wait([&]{ return a.open && (a.windows.back().number/4)%16==15 && a.windows.back().channel==161; });
    const auto slotEndUs=a.received41.back()+65536ULL;
    // Freeze hardware completions on home 161 for six near-full (~1400 B) direct unicasts.
    std::vector<discovery_tests::Skywalk::Packet> batch;
    batch.reserve(6);
    s.holdDirect();
    for (unsigned i=0;i<6;++i) {
        batch.push_back({a.ethernet(true,false,1400)});
        s.request([&]{ assert(a.pullCurrent(&batch.back())); });
    }
    s.tick(4);
    assert(a.open && !fw.asleep && s.heldDirectCount()==2 && fw.directFrames.size()==2);
    assert(s.directTxTries()==3);
    // After 15 ms, a timeout frees one slot but the next head also exceeds 15 ms. Stop adding frames.
    timer+=16000000ULL;
    s.completeDirect(false);
    s.tick(3);
    assert(s.heldDirectCount()==1 && fw.directFrames.size()==2);
    // With 4 ms left release the second frame. A 1454-byte unicast needs about 6.2 ms for three attempts.
    timer=(slotEndUs-4000ULL)*1000ULL;
    s.completeDirect(false);
    s.tick(1);
    assert(a.open && !s.heldDirectCount() && fw.directFrames.size()==2);
    // Unfreeze into slot 0 (149). Send and confirm the remaining four frames there.
    s.releaseDirect();
    wait([&]{ return a.returned==6; });
    assert(fw.directFrames.size()==6 && s.directTxTries()==3);
    for (unsigned i=2;i<6;++i) assert(fw.directFrames[i].channel==149);
    // Natural 43 for slot 15 marks phase.end exactly (16 slots in 1,048,576 us).
    assert(a.open && !a.ends.empty());
    const uint64_t slot15End1=((timer/1000)&~0xffffffffULL)|a.ends.back();
    wait([&]{ return !fw.asleep; });
    assert(!fw.asleep && linkUp && fw.dozeFrames==fw.wakeFrames);

    // Verify reservation accounting per token.
    // 1. With 9 ms left, two 1346-byte payloads need ~5.98 ms each for three tries. Admit one and reject >11.9 ms combined.
    const uint64_t secondEndUs=slot15End1+1048576ULL;
    wait([&]{ return a.open && (a.windows.back().number/4)%16==15 && a.windows.back().channel==161; });
    a.expectedChannel=161;
    a.advertise(s,true,sched,a.mine); // Refresh live schedule TTL.
    s.holdDirect();
    timer=(secondEndUs-9000ULL)*1000ULL;
    discovery_tests::Skywalk::Packet p1{a.ethernet(true,false,1346)},p2{a.ethernet(true,false,1346)};
    s.request([&]{ assert(a.pullCurrent(&p1) && a.pullCurrent(&p2)); });
    s.tick(1);
    assert(a.open && s.heldDirectCount()==1 && fw.directFrames.size()==7);
    timer=(secondEndUs-5000ULL)*1000ULL; // Completion after about 4 ms leaves only 5 ms. Defer the second to 149.
    s.releaseDirect();
    wait([&]{ return a.returned==8; });
    assert(fw.directFrames.size()==8 && fw.directFrames[6].channel==161 && fw.directFrames[7].channel==149);
    wait([&]{ return !fw.asleep; });

    // 2. Count announcements in the same RF budget. With 6.8 ms left, hold completion of a 763-byte one-shot (1.05 ms).
    //    Defer the 1400-byte unicast to 149 since 1.05+6.23=7.28 exceeds 6.8 ms.
    const uint64_t thirdEndUs=slot15End1+2*1048576ULL;
    wait([&]{ return a.open && (a.windows.back().number/4)%16==15 && a.windows.back().channel==161; });
    a.expectedChannel=161;
    a.advertise(s,true,sched,a.mine);
    const auto broadcastsBefore=fw.broadcasts.size();
    s.holdNext();
    s.request([&] {
        uint8_t bigMi[603]{199,uint8_t(600&255),uint8_t(600>>8)};
        uint8_t req[56]{};
        memset(req+4,255,6);
        memcpy(req+22,reinterpret_cast<const uint8_t *>(a.bssid)+4,6);
        const uint32_t len=sizeof bigMi;
        memcpy(req+40,&len,4);
        const uint8_t *content=bigMi;
        memcpy(req+48,&content,8);
        wa::tahoe::TemplateView view{};
        assert(view.borrow(149,req,bigMi,sizeof bigMi));
        assert(!s.e.directRequest(true,149,req,&view));
    });
    timer=(thirdEndUs-6800ULL)*1000ULL;
    discovery_tests::Skywalk::Packet p3{a.ethernet(true,false,1400)};
    s.request([&]{ assert(a.pullCurrent(&p3)); });
    s.tick(1);
    assert(a.open && fw.broadcasts.size()==broadcastsBefore+1 && fw.directFrames.size()==8 && !p3.disposed);
    timer=(thirdEndUs-5500ULL)*1000ULL;
    s.receipt(true);
    wait([&]{ return p3.disposed; });
    assert(p3.success && fw.directFrames.size()==9 && fw.directFrames[8].channel==149);
    wait([&]{ return !fw.asleep; });
    assert(!fw.asleep && linkUp && fw.dozeFrames==fw.wakeFrames);
    s.sleep();
}

// MT7922 end-to-end throughput simulation.
// 1. Reuse 149/80 and 161/80 without rebuilding, retain both BA directions, use firmware RA and A-MPDU (BA_DISABLE=0, SN_VALID=0).
//    With active TX BA at 80 MHz, associated off-channel depth exceeds two and reaches over eight.
// 2. Strip HT/VHT RX STBC for HW_BSSID_1 as checked by Air::directCommand.
// 3. Rebuilding from 149/80 to 6/20 sets contextReset=true. Drain reordered RX losslessly and notify via DELBA.
//    Use HT20 without VHT on 2.4 GHz. Rebuild VHT80 and reactivate TX BA on 149/80.
enum class BurstCase { Baseline, Transmit, Receive, Sparse, Quiet, Revoked, Retry };
static void directVht80HotReuseAndCrossbandBa(BurstCase test) {
    (void)test;
#if defined(WA_VHT80) && defined(WA_TX_BA) && defined(WA_RX_BA)
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    auto &fw=s.access;
    // Set home to VHT80 on 161/80 in the same block as 149/80.
    fw.channel=161;
    fw.advertisedQos=fw.acceptedQos=wmmParams();
    fw.advertisedHt=fw.acceptedHt=vht80(161,155);
    s.connect();
    Skywalk h(s.e);
    const auto epoch=timer;
    h.setup(s,true,false);
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    uint8_t chPlan[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    uint8_t clsPlan[16]={128,128,128,128,128,128,128,128,81,128,128,128,128,128,128,128};
    if (test==BurstCase::Quiet) {
        chPlan[8]=161;
        clsPlan[8]=128;
        chPlan[9]=6;
        clsPlan[9]=81;
    }
    direct_speed::socialSlots(s,h,chPlan);
    s.request([&]{
        assert(!s.e.directRequest(true,129,h.sequence));
        h.automatic(s.e,0);
    });
    h.expectedChannel=161;
    s.injectAt(direct_speed::peerWideAnnouncement(h,chPlan,clsPlan,true,true),161);
    s.tick(3);
    auto beacon=timer;
    const auto keepAlive=[&] {
        if (!fw.asleep && timer-beacon>102400000ull) { s.announce(); beacon=timer; }
    };
    const auto sendOn=[&](uint8_t tag) {
        Skywalk::Packet pkt{h.ethernet(true)};
        pkt.bytes[21]=tag;
        Skywalk::Packet *p=&pkt;
        s.request([&]{ assert(h.offer(&p,1)==1); });
        for (unsigned i=0;!pkt.disposed;++i) { assert(i<1200 && linkUp); keepAlive(); s.tick(); }
        assert(pkt.completed && pkt.success);
    };

    // 1. Set up VHT80 and both BA directions on 161/80.
    const auto createsBefore=fw.directCreates;
    sendOn(1);
    assert(fw.directCreates==createsBefore+1 && fw.directSta[14].vht);
    sendOn(2);
    for (unsigned i=0;fw.directActions.empty();++i) { assert(i<400); keepAlive(); s.tick(); }
    const uint8_t d1=fw.directActions.back().bytes[26];
    const uint8_t baCh=uint8_t(h.windows.back().channel);
    s.injectAt(direct_speed::directBaAction(h.other,h.mine,bssid,1,0,d1,64,0,0,false),baCh);
    s.injectAt(direct_speed::directBaAction(h.other,h.mine,bssid,0,0,7,64,10,0,false),baCh);
    s.tick(4);
    assert(s.directBaSize(true,0)==64 && s.directBaSize(false,0)==64);
    assert(fw.directSta[14].vht && fw.directSta[14].bw==2 && !(fw.directSta[14].htCap&0x0300u) &&
           !(fw.directSta[14].vhtCap&0x0700u));

    // 2. On 149/80 require hot reuse with no extra BSS rebuild or RLM and A-MPDU depth well over two.
    const auto addsBefore=fw.directAdds, removesBefore=fw.directRemoves, rlmsBefore=fw.directRlms;
    const auto ampduBefore=fw.directAmpduFrames;
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) {
        assert(i<1200 && linkUp);
        keepAlive();
        s.tick();
    }
    assert(fw.directAdds==addsBefore && fw.directRemoves==removesBefore && fw.directRlms==rlmsBefore);
    assert(s.directBaSize(true,0)==64 && s.directBaSize(false,0)==64);
    if (test!=BurstCase::Baseline) {
        // Infer retention and release from delivered 41 and firmware commands without reading internal policy.
        const auto waitAt=[&](unsigned first,unsigned last) {
            for (unsigned i=0;;++i) {
                if (h.open) {
                    const auto idx=h.windows.back().number/4%16;
                    if (idx>=first && idx<=last) break;
                }
                assert(i<1600 && linkUp);
                keepAlive();
                s.tick();
            }
        };
        for (unsigned turn=0;turn<2;++turn) {
            if (test==BurstCase::Quiet) waitAt(3,3);
            else waitAt(4,5);
            const auto cycle=h.windows.back().number/64;
            assert(h.windows.back().channel==149 && s.directBaSize(true,0)==64 &&
                   s.directBaSize(false,0)==64);
            if (test==BurstCase::Receive || test==BurstCase::Retry || test==BurstCase::Quiet) {
                for (unsigned i=0;i<10;++i)
                    s.injectAt(direct_speed::qosData(h,h.ethernet(false),10+turn*10+i,0,
                                                    test==BurstCase::Retry),149);
                s.tick(2);
                assert(h.delivered.size()==(turn+1)*10);
            } else {
                for (unsigned i=0;i<(test==BurstCase::Sparse ? 1u : 10u);++i)
                    sendOn(uint8_t(30+turn*10+i));
            }
            if (test==BurstCase::Revoked) {
                s.injectAt(direct_speed::directBaAction(h.other,h.mine,bssid,2,0,0,0,0,0,false),149);
                s.tick(3);
                assert(!s.directBaSize(true,0));
            }
            const auto social=test==BurstCase::Quiet ? 9u : 8u;
            waitAt(social,social);
            if (!discovery_tests::phone::check(h.windows.back().number/64==cycle && h.windows.back().channel==6,
                "active/slot-8","Visit channel 6 in the same cycle even during active transfers")) { s.sleep(); return; }
            s.tick(4);
            if (!discovery_tests::phone::check(fw.directRemoves==removesBefore && fw.directAdds==addsBefore &&
                   s.directBaSize(false,0)==64 && s.directBaSize(true,0)==(test==BurstCase::Revoked ? 0 : 64),
                   "active/cross-band","Keep agreements the peer has not revoked")) { s.sleep(); return; }
            waitAt(social+1,11);
            assert(h.windows.back().number/64==cycle && fw.directSta[14].vht);
            if (test!=BurstCase::Transmit && test!=BurstCase::Receive) break;
        }
        s.sleep();
        return;
    }
    s.holdDirect();
    s.limitAggregation(4);
    std::vector<Skywalk::Packet> burst;
    burst.reserve(12);
    for (unsigned k=0;k<12;++k) {
        burst.push_back({h.ethernet(true,false,1400)});
        auto *p=&burst.back();
        s.request([&]{ assert(h.offer(&p,1)==1); });
    }
    // Enforce coexistence limits on the current queue, then resume the same agreement and packets.
    s.tick(2);
    assert(s.heldDirectCount()==4 && fw.directAmpduFrames==ampduBefore+4);
    s.limitAggregation(0);
    s.tick(4);
    // With VHT80 and TX BA, allow at least 10 A-MPDU frames per off-channel visit, beyond the old two-frame cap.
    assert(s.heldDirectCount()>=10 && fw.directAmpduFrames>=ampduBefore+10);
    s.releaseDirect(true);
    for (unsigned i=0;!burst.back().disposed;++i) { assert(i<400); keepAlive(); s.tick(); }

    // 3. Buffer RX 11 without 10 on 149/80, then rebuild across bands on 2.4 GHz channel 6 with contextReset.
    auto e11=h.ethernet(false);
    e11[21]=77;
    s.injectAt(direct_speed::qosData(h,e11,11,0),uint8_t(h.windows.back().channel));
    s.tick(2);
    assert(h.delivered.empty());
    appleSlots(s,h,{0,0,0,0,0,0,0,0,6}); // Exercise a real rebuild and check pending sequence and both DELBAs.
    const auto actionsBefore=fw.directActions.size();
    const auto dataBefore=fw.directFrames.size();
    for (unsigned i=0;!h.open || h.windows.back().channel!=6;++i) {
        assert(i<1600 && linkUp);
        keepAlive();
        s.tick();
    }
    s.tick(6);
    // On 2.4 GHz downgrade to HT20 without VHT, deliver SN 11 intact and send DELBA.
    assert(fw.directSta[14].ht && !fw.directSta[14].vht && fw.directSta[14].bw==0);
    assert(h.delivered.size()==1 && h.delivered[0][21]==77);
    assert(s.directBaSize(true,0)==0 && s.directBaSize(false,0)==0);
    unsigned delbas=0;
    for (size_t i=actionsBefore;i<fw.directActions.size();++i)
        if (fw.directActions[i].bytes.size()==30 && fw.directActions[i].bytes[25]==2) ++delbas;
    assert(delbas>=2 && fw.directFrames.size()==dataBefore); // op635 requires clearing old BA even without unicast.

    // Within one window on 6, verify two unaggregated QoS unicasts before accepting ADDBA.
    // Check rate and aggregation from simulated TXDs independently of negotiated HT capabilities.
    const auto ra=fw.directRaFrames,aggregates=fw.directAmpduFrames;
    const auto before6=fw.directActions.size();
    for (uint8_t tag:{70,71}) {
        sendOn(tag);
        const auto &last=fw.directFrames.back();
        assert(last.channel==6 && last.bytes[0]==0x88 && fw.directLimit==3);
        assert(fw.directRaFrames==ra && fw.directAmpduFrames==aggregates);
    }
    for (unsigned i=0;fw.directActions.size()==before6;++i) { assert(i<20); s.tick(); }
    const auto &request6=fw.directActions.back();
    assert(request6.channel==6 && request6.bytes[25]==0);
    s.injectAt(direct_speed::directBaAction(h.other,h.mine,bssid,1,0,request6.bytes[26],64,0,0,false),6);
    s.tick(3);
    sendOn(72);
    assert(fw.directFrames.back().channel==6 && fw.directRaFrames==ra+1 && fw.directAmpduFrames==aggregates+1);

    // After returning from 6, wake 21 ms late in slot 10. Besides tuning to 149, rebuild the 5 GHz table.
    // Skip PM1 if this window is too short. Keep the later full 149 window available.
    const auto cycle=h.windows.back().number/64;
    for (unsigned i=0;fw.asleep;++i) { assert(i<150); s.tick(); }
    s.tick();
    const auto dozes=fw.dozeFrames,removed=fw.directRemoves;
    // Separate slots 10 and 12 with home to prevent borrowing adjacent residence.
    direct_speed::socialSlots(s,h,chPlan);
    h.slot(11,161);
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    const auto late=epoch+uint64_t(cycle*16+10)*65536000+21000000;
    assert(timer<late);
    timer=late;
    s.announce();
    s.tick();
    assert(!fw.asleep && fw.dozeFrames==dozes && fw.directRemoves==removed && fw.directBssChannel==6);

    // 4. Restore VHT80 on 149/80. After two ACKs rebuild TX BA and resume A-MPDU.
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) {
        assert(i<1200 && linkUp);
        keepAlive();
        s.tick();
    }
    s.tick(4);
    assert(fw.directSta[14].vht && fw.directSta[14].bw==2);
    const auto actRe=fw.directActions.size();
    sendOn(80);
    sendOn(81);
    assert(fw.directRaFrames==ra+3 && fw.directAmpduFrames==aggregates+1);
    for (unsigned i=0;fw.directActions.size()<=actRe;++i) { assert(i<400); keepAlive(); s.tick(); }
    const uint8_t d2=fw.directActions.back().bytes[26];
    s.injectAt(direct_speed::directBaAction(h.other,h.mine,bssid,1,0,d2,64,0,0,false),
               uint8_t(h.windows.back().channel));
    s.tick(4);
    assert(s.directBaSize(true,0)==64);
#ifdef WA_EVENT_PROBE
    // Feed WAMT7922Visit containing real off-channel Kind::Action (9) to the Python decoder.
    s.e.observe();
    {
        const auto &trace=s.board.visits;
        bool sawAction=false;
        for (unsigned i=0;i<trace.txCount;++i)
            if (trace.tx[i].kind==uint8_t(wa::Kind::Action) && (trace.tx[i].flags&1)) sawAction=true;
        assert(sawAction);
        printf("WA-SNAPSHOT ba-visit ");
        const auto *p=reinterpret_cast<const uint8_t *>(&trace);
        for (unsigned i=0;i<sizeof trace;++i) printf("%02x",p[i]);
        putchar('\n');
    }
#endif
    s.sleep();
    puts("MT7922 AWDL passed hot reuse between 161/80 and 149/80, deeper A-MPDU queues, disabled RX-STBC and lossless cross-band BA rebuilds");
#endif
}

// Review #2. A and B configured on 5 GHz with active BA on B. Only A overlaps on 6 and triggers rebuild.
// Before B is ready again, 143 op 2 or scan Detach must release stale agreements idempotently without device recovery.
// Also check MT7922 concurrency limited by a small BA window (width=4).
static void multiPeerCrossbandRevokeAndScan() {
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_VHT80)
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    auto &fw=s.access;
    fw.channel=161;
    fw.advertisedQos=fw.acceptedQos=wmmParams();
    fw.advertisedHt=fw.acceptedHt=vht80(161,155);
    s.connect();
    struct TwoPeer : DataManager {
        MacAddress peerB{{2,0x44,0x55,0x66,0x77,0x88}};
        static bool expectsAny(void *ctx,MacAddress target) {
            auto &m=*static_cast<TwoPeer *>(ctx);
            return target==m.other || target==m.peerB;
        }
        static bool eventAny(void *ctx,unsigned id,void *raw,size_t n) {
            auto &m=*static_cast<TwoPeer *>(ctx);
            if (id==51 || id==69) return true;
            return Observer::event(static_cast<Observer *>(&m),id,raw,n);
        }
        static bool actionAny(void *ctx,const uint8_t *p,size_t n,const wa::tahoe::ActionMetadata &) {
            auto &m=*static_cast<TwoPeer *>(ctx);
            assert(n>=74 && p[0]==0xd0 && p[24]==127 &&
                   (!memcmp(p+10,m.other.bytes,6) || !memcmp(p+10,m.peerB.bytes,6)));
            m.heard.emplace_back(p,p+n);
            return true;
        }
    } d;
    const uint8_t chPlan[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    const uint32_t flgPlan[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                8,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
    // A covers 149/161/6. B covers only 149/161 with no overlap on 6.
    const uint8_t chA[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    const uint8_t clsA[16]={128,128,128,128,128,128,128,128,81,128,128,128,128,128,128,128};
    const uint8_t chB[16]={149,149,149,149,149,149,161,161,0,149,149,149,149,149,161,161};
    const uint8_t clsB[16]={128,128,128,128,128,128,128,128,0,128,128,128,128,128,128,128};
    d.install(s,true);
    direct_speed::wideSlots(d,chPlan,flgPlan);
    s.request([&]{
        assert(!s.e.directRequest(true,129,d.sequence));
        d.automatic(s.e,1u | (1u<<8));
    });
    s.e.direct.sink.context=&d;
    s.e.direct.sink.event=TwoPeer::eventAny;
    s.e.direct.sink.action=TwoPeer::actionAny;
    s.e.direct.sink.input=DataManager::input;
    s.e.direct.sink.running=DataManager::running;
    s.e.direct.sink.complete=DataManager::finish;
    s.e.direct.sink.expects=TwoPeer::expectsAny;
    d.activate(s);
    auto beacon=timer;
    const auto keepAlive=[&] {
        if (!fw.asleep && timer-beacon>102400000ull) { s.announce(); beacon=timer; }
    };
    const MacAddress peerA=d.other;
    const MacAddress peerB=d.peerB;
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(d.bssid)+4;
    const auto setPeer=[&](const MacAddress &mac,unsigned op,const uint8_t (&chs)[16]) {
        uint8_t req[464]{1};
        req[4]=uint8_t(op);
        memcpy(req+8,mac.bytes,6);
        memcpy(req+14,d.echo,2);
        if (op!=2) {
            req[68]=1; req[69]=16; req[70]=3; req[71]=3;
            for (unsigned j=0;j<16;++j) {
                req[76+12*j]=chs[j] ? 1 : 0;
                req[80+12*j]=chs[j];
                req[84+12*j]=chs[j] ? (chs[j]<=14 ? 8 : 16) : 0;
            }
        }
        s.request([&]{ assert(!s.e.directRequest(true,143,req)); });
    };
    const auto announcePeer=[&](const MacAddress &mac,const uint8_t (&chs)[16],const uint8_t (&cls)[16],uint8_t onCh) {
        const auto saved=d.other;
        const auto savedCh=d.expectedChannel;
        d.other=mac;
        d.expectedChannel=onCh;
        s.injectAt(direct_speed::peerWideAnnouncement(d,chs,cls,true,true),onCh);
        d.other=saved;
        d.expectedChannel=savedCh;
    };
    const auto offerTo=[&](const MacAddress &mac,unsigned tok) {
        const auto saved=d.other;
        d.other=mac;
        assert(d.offer(s,tok));
        d.other=saved;
    };
    for (unsigned i=0;!d.open || d.windows.back().channel!=161;++i) { assert(i<900); keepAlive(); s.tick(); }
    announcePeer(peerA,chA,clsA,161);
    announcePeer(peerB,chB,clsB,161);
    setPeer(peerA,0,chA);
    setPeer(peerB,0,chB);
    s.tick(6);
    // Set up TX width 4 and RX width 64 on B. Verify MT7922 concurrency drops to four.
    const auto actBeforeB=fw.directActions.size();
    offerTo(peerB,1);
    offerTo(peerB,2);
    for (unsigned i=0;fw.directActions.size()==actBeforeB;++i) { assert(i<600); keepAlive(); s.tick(); }
    const uint8_t dB=fw.directActions.back().bytes[26];
    const uint8_t baCh=uint8_t(d.windows.back().channel);
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,1,0,dB,4,0,0,false),baCh);
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,0,0,5,64,10,0,false),baCh);
    s.tick(4);
    assert(s.directBaSize(true,0,1)==4 && s.directBaSize(false,0,1)==64);
    s.holdDirect();
    for (unsigned k=0;k<8;++k) offerTo(peerB,10+k);
    s.tick(6);
    assert(s.heldDirectCount()==4);
    s.releaseDirect(true);
    for (unsigned i=0;s.heldDirectCount();++i) { assert(i<200); keepAlive(); s.tick(); }
    s.tick(4);

    // 1. Review #1. B receives a TID 1 ADDBA before readiness after a band switch.
    //    Inject near the end of slot 7 (161) and enqueue after entering slot 8 with RF still on 161.
    //    Process after A rebuilds in slot 8 on 6. B is still unready (Legacy + baReset).
    //    No directAgreement(true), device recovery or early B setup. Follow with idempotent 143 op 2 for B.
    const auto bootsBefore=s.metrics.boots;
    // Wait for slot 7 on 161 before slot 8 on 6.
    for (unsigned i=0;!d.open || d.windows.back().channel!=161 || ((d.windows.back().number/4u)%16u)!=7u;++i) {
        assert(i<1600 && linkUp);
        keepAlive();
        s.tick();
    }
    // Full teardown requires 6 as the sole option. Restore A and B on 5 GHz before peer removal and scan checks.
    const auto socialOnly=[&](bool only) {
        for (unsigned i=0;i<16;++i) d.slot(i,only && i!=8 ? 0 : chPlan[i]);
        s.request([&]{ assert(!s.e.directRequest(true,129,d.sequence)); });
    };
    const uint64_t slot7EndUs=uint64_t(d.windows.back().start)+65536ull;
    socialOnly(true);
    if (timer/1000<slot7EndUs+50) timer=(slot7EndUs+50)*1000ull;
    // Still on 161, poll queues B's TID 1 ADDBA in baNotices before discovery switches to 6 in slot 8.
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,0,1,9,64,10,0,false),161);
    offerTo(peerA,30);
    for (unsigned i=0;!d.open || d.windows.back().channel!=6;++i) { assert(i<1600 && linkUp); keepAlive(); s.tick(); }
    s.tick(6);
    assert(linkUp && s.metrics.boots==bootsBefore);
    assert(fw.directSta[14].ht && !fw.directSta[14].vht && !fw.directSta[13].vht);
    assert(s.directBaSize(false,1,1)==0);
    socialOnly(false);
    setPeer(peerB,2,chB);
    for (unsigned i=0;i<24;++i) { keepAlive(); s.tick(); }
    assert(linkUp && s.metrics.boots==bootsBefore && s.directBaSize(true,0,1)==0 && s.directBaSize(false,0,1)==0);

    // 2. Register B again and enable TX/RX BA on 149/80. A triggers another rebuild on 6.
    //    Trigger Detach by external scan before B is ready. Revoke once without recovery and restore B on 149/80.
    for (unsigned i=0;!d.open || d.windows.back().channel!=149;++i) { assert(i<1600 && linkUp); keepAlive(); s.tick(); }
    announcePeer(peerA,chA,clsA,149);
    announcePeer(peerB,chB,clsB,149);
    setPeer(peerB,0,chB);
    s.tick(6);
    const auto actBeforeB2=fw.directActions.size();
    offerTo(peerB,40);
    offerTo(peerB,41);
    for (unsigned i=0;fw.directActions.size()==actBeforeB2;++i) { assert(i<600); keepAlive(); s.tick(); }
    const uint8_t dB2=fw.directActions.back().bytes[26];
    const uint8_t baCh2=uint8_t(d.windows.back().channel);
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,1,0,dB2,64,0,0,false),baCh2);
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,0,0,6,64,20,0,false),baCh2);
    s.tick(4);
    assert(s.directBaSize(true,0,1)==64 && s.directBaSize(false,0,1)==64);
    socialOnly(true);
    offerTo(peerA,50);
    for (unsigned i=0;!d.open || d.windows.back().channel!=6;++i) { assert(i<1600 && linkUp); keepAlive(); s.tick(); }
    s.tick(6);
    assert(!fw.directSta[13].vht);
    socialOnly(false);
    const auto scansBefore=s.scanStatus.size();
    s.requestScan({6});
    for (unsigned i=0;i<1600 && s.scanStatus.size()==scansBefore;++i) { keepAlive(); s.tick(); }
    assert(s.scanStatus.size()>scansBefore && !s.scanStatus.back() && linkUp && s.metrics.boots==bootsBefore);
    // After scanning B rebuilds VHT80 in the next 149/80 window and reestablishes TX BA after two frames.
    for (unsigned i=0;!d.open || d.windows.back().channel!=149;++i) { assert(i<1600 && linkUp); keepAlive(); s.tick(); }
    s.tick(4);
    assert(fw.directSta[13].vht && fw.directSta[13].bw==2);
    const auto actAfterScan=fw.directActions.size();
    offerTo(peerB,60);
    offerTo(peerB,61);
    for (unsigned i=0;fw.directActions.size()==actAfterScan;++i) { assert(i<600); keepAlive(); s.tick(); }
    const uint8_t dB3=fw.directActions.back().bytes[26];
    s.injectAt(direct_speed::directBaAction(peerB,d.mine,bssid,1,0,dB3,64,0,0,false),
               uint8_t(d.windows.back().channel));
    s.tick(4);
    assert(s.directBaSize(true,0,1)==64 && s.metrics.boots==bootsBefore);

    // 3. A (80 MHz, class 128) and B (20 MHz, class 124) share a 161/80 window.
    //    Separate window and peerPhy. No extra RLM from before B narrows through both transmissions (A=bw 2, B=bw 0).
    for (unsigned i=0;!d.open || d.windows.back().channel!=161;++i) { assert(i<1600 && linkUp); keepAlive(); s.tick(); }
    s.tick(2);
    const auto rlmsBeforeMixed=fw.directRlms;
    const uint8_t clsB20[16]={124,124,124,124,124,124,124,124,0,124,124,124,124,124,124,124};
    // B still has an 80 MHz ticket. Do not update STA_REC on a new announcement before token return.
    announcePeer(peerB,chB,clsB,161);
    s.tick(2);
    s.holdDirect();
    offerTo(peerB,69);
    for (unsigned i=0;!s.heldDirectCount();++i) { assert(i<60 && linkUp); s.tick(); }
    assert(s.heldDirectCount()==1 && d.windows.back().channel==161);
    announcePeer(peerA,chA,clsA,161);
    announcePeer(peerB,chB,clsB20,161);
    s.tick(2);
    assert(fw.directSta[13].bw==2);
    s.releaseDirect(true);
    s.tick(4);
    assert(fw.directRlms==rlmsBeforeMixed && fw.directSta[14].vht && fw.directSta[14].bw==2 &&
           fw.directSta[13].vht && fw.directSta[13].bw==0);
    const size_t framesBeforeMixed=fw.directFrames.size();
    const size_t doneBeforeMixed=d.done.size();
    offerTo(peerA,70);
    offerTo(peerB,71);
    bool done70=false,done71=false;
    for (unsigned i=0;!(done70 && done71);++i) {
        assert(i<400 && linkUp);
        keepAlive();
        s.tick();
        for (size_t k=doneBeforeMixed;k<d.done.size();++k) {
            if (d.done[k]==70) done70=true;
            if (d.done[k]==71) done71=true;
        }
    }
    bool airA=false,airB=false;
    for (size_t k=framesBeforeMixed;k<fw.directFrames.size();++k) {
        const auto &b=fw.directFrames[k].bytes;
        if (b.size()>=10 && !memcmp(b.data()+4,peerA.bytes,6)) airA=true;
        if (b.size()>=10 && !memcmp(b.data()+4,peerB.bytes,6)) airB=true;
    }
    assert(airA && airB && fw.directRlms==rlmsBeforeMixed &&
           fw.directSta[14].bw==2 && fw.directSta[13].bw==0 && s.metrics.boots==bootsBefore);
    // Resident on 161/80 with firmware still programmed for 149/80. Reuse the BSS for the second identity.
    assert(fw.directBssChannel==149 && d.windows.back().channel==161);
    setPeer(peerB,2,chB);
    s.tick(3);
    assert(!fw.directSta[13].stage);
    setPeer(peerB,0,chB);
    s.tick(3);
    assert(fw.directSta[13].stage==2 && fw.directSta[14].stage==2 &&
           fw.directBssChannel==149 && fw.directRlms==rlmsBeforeMixed);
    s.sleep();
    puts("MT7922 passed multi-peer cross-band revocation, isolation of unready peers, idempotent scan detach, small-window limits and mixed widths");
#endif
}

// Observed home 36/40 and peer 149/80. Listen within each actual block during visits and sharing.
static void channelWidthOnAir(bool narrow) {
#if defined(WA_HE80) && defined(WA_VHT80)
    using namespace discovery_tests;
    struct TimedRadio : AccessPoint {
        uint64_t pathUs=0,switchUs=0;
        void command(Card &card,const uint8_t *p,unsigned n) override {
            // Idle capture 0a8f53e2fee6. Distinguish band changes from same-band switches by received commands.
            // Even without RX_PATH, CHANNEL_SWITCH itself takes about 12.5 ms.
            if (asleep && p[43]==1 && p[36]==0xed) {
                if (p[41]==0x4e) {
                    const auto us=visiting ? 13554u : 10413u;
                    pathUs+=us;
                    timer+=us*1000u;
                }
                if (p[41]==8) {
                    const auto us=pathSet ? (visiting ? 2134u : 2135u) : (visiting ? 12590u : 12507u);
                    switchUs+=us;
                    timer+=us*1000u;
                }
            }
            AccessPoint::command(card,p,n);
        }
    };
    auto host=networkHost<Mt7922Radio<TimedRadio>>();
    auto &s=*host;
    auto &fw=s.access;
    fw.channel=36;
    fw.advertisedQos=fw.acceptedQos=wmmParams();
    auto ap=he80(36,42);
    assert(ap[66]==192 && ap[68]==1);
    ap[68]=ap[69]=0; // Follow upper secondary 40 from HT Operation.
    fw.advertisedHt=fw.acceptedHt=ap;
    s.connect();
    assert(fw.rlmChannel==36 && fw.rlmCenter==38 && fw.rlmBw==1);
    Skywalk h(s.e);
    const auto epoch=timer;
    h.setup(s,true,true,36);
    const uint8_t plan[16]={149,149,149,149,149,149,36,36,6,149,149,149,149,149,36,36};
    direct_speed::socialSlots(s,h,plan);
    if (narrow) h.sequence[1]|=1u;
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); h.automatic(s.e,1u<<3); });
    constexpr uint64_t slotNs=65536000;
    // Only 28.536 ms left in slot 3. Insufficient time to open between switching out and back.
    timer=epoch+3*slotNs+37000000;
    s.tick();
    assert(!fw.dozeFrames && !fw.awayTunes);
    // Request isolated slots 4 and 8. Even waking 6 ms late, return before slot 5.
    s.request([&]{ h.automatic(s.e,(1u<<4)|(1u<<8)); });
    timer=epoch+4*slotNs+6000000;
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<1500); s.tick(); }
    assert(bool(h.windows.back().flags&0x400u)==!narrow);
    assert(fw.lastChannel==149 && fw.lastBw==(narrow ? 0 : 2) && fw.lastCenter==(narrow ? 149 : 155));
    const auto payload=h.ethernet(false);
    const auto packet=direct_speed::qosData(h,payload,7);
    assert(s.receivePpdu(packet,149,155,80)==!narrow);
    s.tick(2);
    assert(h.delivered.size()==unsigned(!narrow));
    if (narrow) {
        assert(s.receivePpdu(direct_speed::qosData(h,payload,7,0,true),149,149,20));
        s.tick(2);
    }
    assert(h.delivered.size()==1 && h.delivered.front()==payload);
    for (unsigned i=0;fw.asleep;++i) { assert(i<150); s.tick(); }
    assert(fw.lastChannel==36 && fw.lastCenter==38 && fw.lastBw==1);
    assert(!fw.pathUs && fw.switchUs==25097 && fw.dozeFrames==1 && fw.wakeFrames==1);
    s.tick(); // AP receives PM0 before worker sees TX_FREE.
    assert(h.windows.back().number==16 && timer<=epoch+5*slotNs);
    // After idle switch to 6, two return commands alone exceed 15 ms.
    timer=epoch+8*slotNs;
    s.announce();
    for (unsigned i=0;fw.wakeFrames<2;++i) { assert(i<150 && linkUp); s.tick(); }
    assert(h.windows.back().channel==6 && h.windows.back().number==32);
    assert(fw.pathUs==23967 && fw.switchUs==29366 && fw.lastChannel==36 && !fw.asleep);
    s.tick();
    assert(timer<=epoch+9*slotNs);
    s.sleep();
#else
    (void)narrow;
#endif
}

// PM0 sent on return with AP receipt unknown. Judge via PCI completions, frames seen at AP and system traffic.
enum class WakeCase { Recover, FailTwice, Short, OtherStatus, NoPair, Scan };
static void lostWake(WakeCase mode) {
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    auto &ap=s.access;
    Skywalk h(s.e);
    if (mode==WakeCase::Scan) {
        s.connect();
        s.holdNext();
        s.requestScan({1});
    } else {
        prepareLinked(s,h,149);
        Skywalk::Packet data{h.ethernet(true)};
        auto *packet=&data;
        s.request([&]{ assert(h.offer(&packet,1)==1); });
        for (unsigned i=0;!data.disposed;++i) { assert(i<600); s.tick(); }
        assert(ap.asleep && h.open);
        s.holdNext();
        appleSlots(s,h,{});
    }
    for (unsigned i=0;!ap.deferred;++i) { assert(i<400); s.tick(); }
    assert(ap.wakeFrames==1 && ap.delayedWcid==1 && !ap.asleep && !h.open);
    const auto seq=[&] {
        assert(ap.last.size()==24 && ap.last[0]==0x48 && ap.last[1]==1);
        return unsigned(ap.last[22]) | unsigned(ap.last[23])<<8;
    };
    const auto first=ap.delayed;
    const auto sn=seq(),sent=ap.outbound,searches=ap.searches;
    unsigned failures=0;
    s.onStop=[&](Cause why){ if (why==Cause::Hardware) ++failures; };
    s.queuePacket(arp(s.localMac,false));
    if (mode!=WakeCase::Scan) s.requestScan({1});
    // Replay TX_FREE status 1 after 15 attempts. Also check short counts, other statuses and missing PAIR.
    const bool paired=mode!=WakeCase::NoPair;
    auto *p=s.f.card.radio.record(s.f.card,4,paired ? 16 : 12);
    p[2]=1; p[3]=6<<3;
    if (paired) { p[9]=0x40; p[11]=0x80; }
    auto *word=p+(paired ? 12 : 8);
    RadioCard::put16(word,mode==WakeCase::OtherStatus ? 0x400f : mode==WakeCase::Short ? 0x200e : 0x200f);
    RadioCard::put16(word+2,first);
    ap.deferred=false;
    const bool retry=mode==WakeCase::Recover || mode==WakeCase::FailTwice;
    if (retry) {
        s.holdNext();
        for (unsigned i=0;!ap.deferred;++i) { assert(i<10 && !failures); s.tick(); }
        assert(ap.wakeFrames==2 && ap.delayed!=first && ap.delayedWcid==1 && seq()==((sn+16)&0xffff));
        ap.completion(s.f.card,first,true); // Late first completion cannot replace a new token.
        s.tick(6);
        assert(!failures && linkUp && ap.outbound==sent && ap.searches==searches);
        ap.deferred=false;
        ap.completion(s.f.card,ap.delayed,mode==WakeCase::Recover,1,mode==WakeCase::Recover ? 1 : 15);
    }
    if (mode==WakeCase::Recover) {
        for (unsigned i=0;ap.outbound==sent || ap.searches==searches;++i) { assert(i<150); s.tick(); }
        assert(!failures && linkUp && ap.outbound==sent+1 && ap.searches==searches+1);
#ifdef WA_EVENT_PROBE
        // Use published visit logs. Retry and late reports must preserve the initial failure record.
        s.e.observe();
        const auto &trace=s.board.visits;
        unsigned wakes=0;
        uint64_t operation=0,firstFree=0;
        for (const auto &item:trace.tx) {
            if (item.kind!=uint8_t(wa::Kind::Power) || (item.flags&4)) continue;
            assert((item.flags&3)==3 && item.wcid==1 && item.reported==1);
            if (!wakes++) {
                operation=item.operation;
                firstFree=item.freeUs;
                assert(operation && item.token==first && item.raw==((unsigned(first)<<16)|0x200fu));
            } else {
                assert(item.operation==operation && item.submitUs>=firstFree && item.token!=first);
                assert(item.raw==((unsigned(item.token)<<16)|1u));
            }
        }
        assert(wakes==2);
#endif
    } else {
        for (unsigned i=0;i<40 && !failures;++i) s.tick();
        assert(failures==1 && !s.hardwareActive && ap.wakeFrames==(retry ? 2u : 1u));
        assert(ap.outbound==sent && ap.searches==searches);
    }
    s.onStop={};
    s.sleep();
}

// On departure from 161 HE80 hardware received eight AP unicasts while disabling dynamic power saving.
// Firmware changes power state only on commands. The AP sends the batch before receiving PM1.
static void downlinkBeforeDeparture() {
#if defined(WA_HE80) && defined(WA_RX_BA)
    using namespace discovery_tests;
    struct Burst : AccessPoint {
        std::vector<Bytes> frames;
        void command(Card &card,const uint8_t *p,unsigned n) override {
            const auto before=fwPm;
            AccessPoint::command(card,p,n);
            if (frames.empty() || before!=2 || fwPm) return;
            assert(!asleep && !dozeFrames && !visiting && lastChannel==161);
            for (const auto &f:frames) inject(card,f,0,0,MT_CIPHER_AES_CCMP,2,161,-46,true);
            frames.clear();
        }
    };
    auto host=networkHost<Mt7922Radio<Burst>>();
    auto &s=*host;
    auto &ap=s.access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    s.injectFrame(blockAction(ap.address,s.localMac,0,0,42,32,4095));
    s.tick(4);
    assert(!ap.actions.empty());
    const auto &reply=ap.actions.back();
    assert(reply.size()==33 && reply[25]==1 && reply[26]==42 && !reply[27] && !reply[28]);
    s.request([&] {
        uint32_t mode[]={1,1};
        assert(!s.e.configureLink(392,mode,sizeof mode));
    });
    s.tick(3);
    assert(ap.fwPm==2 && !ap.dozeFrames);
    std::vector<Bytes> expected,received;
    for (unsigned i=0;i<8;++i) {
        auto payload=echo(s.localMac,true);
        payload.back()^=i;
        expected.push_back(payload);
        ap.frames.push_back(numbered(ap.address,payload,0,(4095+i)&4095,false));
    }
    s.observe();
    const auto discarded=s.metrics.link.rxDiscarded;
    const auto sent=ap.outbound;
    s.bsd.capture=&received;
    // Select the next full announcement window to allow holding the PM1 completion.
    appleSlots(s,h,{0,0,0,0,149});
    s.holdNext();
    s.request([&]{ h.automatic(s.e,UINT32_MAX); });
    for (unsigned i=0;!ap.deferred;++i) { assert(i<1200); s.tick(); }
    s.tick(2);
    s.observe();
    assert(ap.frames.empty() && ap.asleep && ap.dozeFrames==1 && ap.lastChannel==161);
    assert(received==expected && s.metrics.link.rxDiscarded==discarded);
    s.queuePacket(echo(s.localMac,false));
    s.tick(2);
    assert(ap.outbound==sent && ap.deferred && !h.open);
    s.receipt(true);
    for (unsigned i=0;!h.open;++i) { assert(i<100); s.tick(); }
    assert(ap.lastChannel==149 && ap.outbound==sent);
    appleSlots(s,h,{});
    for (unsigned i=0;ap.outbound==sent;++i) { assert(i<200); s.tick(); }
    assert(linkUp && ap.wakeFrames==1 && !ap.asleep && ap.outbound==sent+1);
    s.injectAggregate(numbered(ap.address,expected.back(),0,6,false),0);
    s.tick(3);
    assert(received==expected);
    s.bsd.capture=nullptr;
    s.sleep();
#endif
}

// On 161 HE80 return, RX4 PM0 success and the first home RX2 frame appeared in one pass.
// Drive injection only from protection frames and management replies at the AP. Check actual system payloads.
enum class WakeRx { SameBatch, Retry, Later, Duplicate, Poll };
static void wakeAndDownlink(WakeRx mode) {
#if defined(WA_HE80) && defined(WA_RX_BA)
    using namespace discovery_tests;
    const bool events=mode!=WakeRx::Poll;
    auto host=networkHost<Mt7922Radio<>>(false,events);
    auto &s=*host;
    auto &ap=s.access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    s.injectFrame(blockAction(ap.address,s.localMac,0,0,43,32,4095));
    s.tick(4);
    assert(!ap.actions.empty());
    const auto &reply=ap.actions.back();
    assert(reply.size()==33 && reply[25]==1 && reply[26]==43 && !reply[27] && !reply[28]);
    Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    for (unsigned i=0;!data.disposed;++i) { assert(i<600); s.tick(); }
    assert(ap.asleep && h.open);
    s.holdNext();
    appleSlots(s,h,{});
    for (unsigned i=0;!ap.deferred;++i) { assert(i<400); s.tick(); }
    assert(ap.wakeFrames==1 && ap.delayedWcid==1 && !ap.asleep && !h.open && ap.lastChannel==161);
    const auto delivered=s.bsd.delivered;
    const auto payload=echo(s.localMac,true);
    const auto first=numbered(ap.address,payload,0,4095,false);
    ap.deferred=false;
    if (mode==WakeRx::Retry) {
        // After initial PM0 failure, old same-SN data cannot steal a reorder slot or gain validity on retry success.
        auto old=payload;
        old.back()^=2;
        s.holdNext();
        ap.completion(s.f.card,ap.delayed,false,1,15);
        s.injectAggregate(numbered(ap.address,old,0,4095,false),0);
        for (unsigned i=0;!ap.deferred;++i) { assert(i<10); s.tick(); }
        assert(ap.wakeFrames==2 && ap.delayedWcid==1 && s.bsd.delivered==delivered);
        ap.deferred=false;
    }
    s.observe();
    const auto budget=s.board.hardware.runtime.budget;
    const auto discarded=s.metrics.link.rxDiscarded;
    ap.completion(s.f.card,ap.delayed,true,1,1);
    if (mode==WakeRx::Duplicate) s.duplicateReceipt(true);
    const auto edges=s.f.card.runtimeEdges;
    const bool later=mode==WakeRx::Later || mode==WakeRx::Duplicate;
    if (later) {
        s.tick();
        assert(s.bsd.delivered==delivered);
        if (mode==WakeRx::Later) {
            // An empty ring consumes no RX budget. Reenable interrupts normally.
            s.observe();
            assert(s.board.hardware.runtime.budget==budget && s.f.card.bar[0xd4204]==0x400005);
        }
    }
    s.suppressEdge(true);
    s.injectAggregate(first,0);
    s.tick();
    if (events && !later && s.bsd.delivered==delivered)
        assert(task.deadline && task.deadline<=timer);
    s.tick(2);
    s.suppressEdge(false);
    s.observe();
    assert(s.f.card.runtimeEdges==edges && s.metrics.link.rxDiscarded==discarded);
    assert(linkUp && s.bsd.delivered==delivered+1 && s.bsd.last==payload);
#ifdef WA_EVENT_PROBE
    // Duplicate TX_FREE occupies RX4 alone. It prompts another pass without implying RX2 data.
    unsigned observed=0;
    for (const auto &mark:s.board.visits.mark) {
        if (mark.stage!=wa::mt792x::VisitTrace::Closed) continue;
        assert(mark.operation && mark.value==(later ? 1u : 2u));
        ++observed;
    }
    assert(observed==1);
#endif
    auto next=payload;
    next.back()^=1;
    s.injectAggregate(first,0);
    s.injectAggregate(numbered(ap.address,next,0,0,false),0);
    s.tick(3);
    assert(linkUp && s.bsd.delivered==delivered+2 && s.bsd.last==next);
    s.sleep();
#else
    (void)mode;
#endif
}

// 161/149 HE80 control from 77141a27cddd. Reuse the phone's 16 slots and MI down.
// Extend only 149 to 7 or 15 slots around AW wrap to detect artificial splitting.
static void linkedResidence(unsigned count) {
    using namespace discovery_tests::phone;
    discovery_tests::phone::Replay<Mt7922Radio<Firmware>> r(count==6 ? 32064 : 65520);
    auto &s=r.s;
    auto &ap=s.access;
    auto &a=r.a;
    uint8_t slots[16]{};
    for (unsigned i=0;i<16;++i) {
        const auto idx=(r.base/4+i)%16;
        slots[idx]=r.phone.wire[idx]=i<count ? 149 : 161;
        r.phone.op[idx]=128;
    }
    r.anchor();
    r.plan(slots);
    const auto sent=ap.outbound;
    const auto end=r.start+count*slotUs;
    std::vector<Bytes> input;
    // Consecutive MIs from 627.051127..627.314078 s. Extend at the same phone clock period.
    constexpr unsigned down[]={29,28,28,26,28};
    for (unsigned i=0;i<count;++i) {
        const auto start=r.start+i*slotUs;
        if (!i) {
            r.at(start+20000);
            assert(ap.asleep);
            s.queuePacket(echo(s.localMac,false));
        }
        const auto at=start+(64-down[i%5])*tu;
        r.announce(at);
        input.push_back(a.ethernet(false,false,64+i));
        auto frame=a.airData(input.back());
        frame[22]=uint8_t((i+1)<<4);
        if (s.listeningOn()==r.phone.channel(at)) {
            s.injectTimed(frame,149,at);
            r.now();
        }
        if (!ap.wakeFrames) assert(ap.outbound==sent);
        r.send(at+1000,i+1);
    }
    r.at(end-1);
    std::fprintf(stderr,"SPAN %u PM1=%u PM0=%u trips=%u rx=%zu tx=%zu\n",
                 count,unsigned(ap.dozeFrames),unsigned(ap.wakeFrames),unsigned(s.departures()),
                 a.delivered.size(),r.phone.received.size());
    const auto events=r.finish("SPAN",count);
    assert(events.complete(r.base,count) && events.pairs() && events.delivered(r.tx));
    assert(events.closes.back().until==uint32_t(end-17000));
    assert(a.delivered==input && !ap.asleep);
    check(ap.dozeFrames==1 && ap.wakeFrames==1,"SPAN","Protect and return just once for the entire span");
    assert(ap.outbound==sent+1 && linkUp);
}

// Inject 77 and 54-frame bursts from e2528ca8f823 on opposite sides of the return switch.
// Observe only RX2 doorbells at the device. Deliver the last packet still in DMA at the end of tuning.
static void returnBurst() {
    using namespace discovery_tests;
    struct Burst : Firmware {
        Bytes tail;
        bool switched=false,woke=false;
        static bool emptyRx(Card &card) {
            const auto &bar=card.bar;
            return (bar.at(0xd4528)+1)%bar.at(0xd4524)==bar.at(0xd452c);
        }
        void command(Card &card,const uint8_t *p,unsigned n) override {
            const bool back=!tail.empty() && visiting && n>64 && p[43]==1 &&
                            p[36]==0xed && p[41]==8 && p[64]==rlmChannel;
            if (back) assert(emptyRx(card));
            Firmware::command(card,p,n);
            if (!back) return;
            switched=true;
            for (unsigned i=0;i<54;++i) {
                inject(card,tail,0,0,MT_CIPHER_AES_CCMP,2,149);
                tail[1]|=8;
            }
        }
        void air(Card &card,const uint8_t *p,unsigned n) override {
            if (switched && n==24 && p[0]==0x48 && p[1]==1) {
                assert(emptyRx(card));
                woke=true;
            }
            Firmware::air(card,p,n);
        }
    };
    phone::Replay<Mt7922Radio<Burst>> r(0);
    auto &s=r.s;
    r.anchor();
    r.plan(phone::full);
    const auto stop=r.start+6*phone::slotUs-17000;
    r.at(stop-2000);
    assert(s.access.asleep && r.a.open);
    const auto first=r.a.ethernet(false,false,64),last=r.a.ethernet(false,false,65);
    auto frame=r.a.airData(first);
    frame[22]=16;
    s.access.tail=r.a.airData(last);
    s.access.tail[22]=32;
    timer=stop*1000;
    for (unsigned i=0;i<77;++i) {
        s.injectAt(frame,149);
        frame[1]|=8;
    }
    s.earlyHint();
    r.at(stop+5000);
    assert(s.access.switched && s.access.woke && r.a.delivered==std::vector<Bytes>({first,last}));
    s.access.tail.clear();
}

// d7e1eaacf0cf. Return relative to slot 8 start, next switch and rebuild times in us.
// Hold only PM0 completion. Phone uses its own clock for traffic in slots 9 and 10.
static void socialReturn(unsigned returned,unsigned tune,unsigned rebuild,unsigned firstPacket,unsigned emptyAt=0) {
    using namespace discovery_tests::phone;
    discovery_tests::phone::Replay<Mt7922Radio<Firmware>> r(32);
    auto &s=r.s;
    auto &ap=s.access;
    r.anchor();
    r.plan({0,0,0,0,0,0,0,0,6}); // Allow only 6 temporarily to force a rebuild.
    const auto t=r.start, nine=t+slotUs, ten=nine+slotUs;
    r.at(t+40000);
    assert(r.a.open && s.listeningOn().primary==6 && ap.asleep);
    r.plan(full);
    const auto first=r.a.windows.size()-1;
    if (emptyAt) {
        // Last TX_FREE crossed revocation in 630 and 318. Wait for tokens before compensating PM0.
        s.holdDirect();
        r.send(t+40000,7);
        r.at(t+emptyAt);
        assert(!r.a.open && ap.asleep && !ap.wakeFrames && s.heldDirectCount()==1);
        s.releaseDirect();
    }
    s.holdNext();
    r.at(t+returned);
    assert(ap.deferred && ap.delayedWcid==1 && !r.a.open && s.departures()==1);
    s.delayTune(tune);
    ap.stallNs=uint64_t(rebuild)*1000;
    s.receipt(true);
    s.earlyHint();
    std::vector<Bytes> input;
    for (auto us:{nine+firstPacket,ten+4000,ten+18000,ten+33000,ten+49000,ten+61000}) {
        input.push_back(r.a.ethernet(false,false,64+unsigned(input.size())));
        auto frame=r.a.airData(input.back());
        frame[22]=uint8_t(input.size()<<4);
        r.at(us);
        const auto rf=r.phone.channel(us);
        if (timer/1000==us && s.listeningOn()==rf) {
            s.injectTimed(frame,rf.primary,us);
            r.now();
        }
        r.send(us,unsigned(input.size()));
    }
    r.at(ten+slotUs);
    const unsigned prefix=emptyAt ? 1 : 0;
    std::fprintf(stderr,"HOME9 return=%u landed=%lld rx=%zu tx=%zu first=%lld\n",returned,
        (long long)s.landedUs-(long long)nine,r.a.delivered.size(),r.phone.received.size(),
        r.phone.received.size()<=prefix ? -1LL : (long long)r.phone.received[prefix].at-(long long)nine);
    assert(r.a.delivered==input && r.phone.received.size()==input.size()+prefix);
    if (prefix) assert(r.tx[0].success && r.phone.received[0].packet==r.tx[0].bytes);
    for (unsigned i=0;i<input.size();++i) {
        const auto &packet=r.phone.received[i+prefix];
        assert(packet.packet==r.tx[i+prefix].bytes && r.tx[i+prefix].success);
        assert(r.phone.clock.index(packet.at)==(i ? 10u : 9u));
        if (i==1) assert(packet.at<ten+18000);
    }
    for (unsigned i=0;i<3;++i) {
        assert(r.a.windows.at(first+i).number==32+4*i);
        if (i) assert(r.a.received43.at(first+i-1)<=r.a.received41.at(first+i));
    }
}

// Slots 8/9 in 3ce1f60d3e38. Extract only 225 offsets, RXD times relative to slot start and SN.
// Exclude old teardown, DELBA and firmware completion times from peer inputs. Start with 143 and let the phone advertise updates.
enum class Contact { Incoming, Waiting, Outgoing, Revoke, Scan, Delete, Refresh, Short, Group };
static void socialWithFive(Contact mode) {
    using namespace discovery_tests::phone;
    discovery_tests::phone::Replay<Mt7922Radio<Firmware>> r(9728);
    auto &s=r.s;
    auto &fw=s.access;
    auto &h=r.a;
    const bool waiting=mode==Contact::Waiting;
    const bool outgoing=mode==Contact::Outgoing;
    const unsigned offset=waiting ? 24700 : outgoing ? 34600 : 17300;
    const unsigned sn=waiting ? 2192 : outgoing ? 798 : 3080;
    r.anchor();
    r.plan(full);
    if (waiting) {
        // Scan tears down the table. After rebuilding, complete only the ADDBA request. Channel 6 must preserve pending negotiation.
        r.at(r.start+30000);
        assert(fw.secondBss);
        r.plan({});
        const auto prior=s.scanStatus.size();
        s.requestScan({6});
        r.at(r.start+260000);
        assert(s.scanStatus.size()==prior+1 && !s.scanStatus.back() && !fw.secondBss && h.cached);
        r.plan(full);
    }
    s.request([&]{ h.automatic(s.e,1u<<8,offset); });
    fw.listener=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        r.phone.listen(timer/1000,rf,p,n);
    };
    const auto five=r.start+5*slotUs, eight=five+3*slotUs, nine=eight+slotUs;
    r.send(five+29886,1);
    r.send(five+30475,2);
    r.at(five+40000);
    assert(!fw.directActions.empty() && fw.directActions.back().bytes[25]==0);
    const auto dialog=fw.directActions.back().bytes[26];
    const auto action=[&](unsigned op,unsigned ch) {
        auto msg=blockAction(h.other.bytes,h.mine.bytes,op,0,op==1 ? dialog : 17,64,op ? 0 : sn);
        memcpy(msg.data()+16,r.phone.bssid,6);
        s.injectTimed(msg,ch,timer/1000);
        s.earlyHint();
        r.now();
    };
    if (!waiting) {
        action(1,149);
        action(0,149);
        r.at(five+46000);
        assert(s.directBaSize(true)==64 && s.directBaSize(false)==64);
    }
    const auto programmed=fw.directBssChannel;
    assert(programmed==149 || programmed==161);
    const auto removed=fw.removals.size();
    const auto created=fw.directCreates;
    const auto actions=fw.directActions.size();
    const auto data=fw.directFrames.size();
    const auto receive=[&](uint64_t when,unsigned seq,uint8_t ch) {
        r.at(when);
        assert(timer/1000==when && s.listeningOn().primary==ch);
        auto packet=h.ethernet(false);
        packet[21]=uint8_t(seq);
        s.injectTimed(discovery_tests::direct_speed::qosData(h,packet,seq),ch,when);
        s.earlyHint();
        r.now();
    };
    // op452/453, 588/589, 1992/1993. Phone can still send unicast on 6. Verify delivery.
    if (mode==Contact::Short) {
        // Late wake leaves 32 ms, enough to tune but insufficient for cross-band rebuild.
        r.at(eight-1000);
        timer=(eight+12440)*1000;
        s.earlyHint();
        r.at(eight+30364);
        if (!check(s.listeningOn().primary==6,"retain/short-window","This visit needs no extra cross-band rebuild time")) return;
    }
    receive(eight+(waiting ? 29293 : mode==Contact::Short ? 30364 : outgoing ? 12440 : 10332),sn,6);
    if (mode==Contact::Incoming) {
        const auto heard=h.heard.size();
        r.announce(eight+17300);
        assert(h.heard.size()==heard+1);
    }
    r.at(eight+36000);
    std::printf("SOCIAL mode=%u offset=%u sn=%u\n",unsigned(mode),offset,sn);
    if (!check(fw.directSta[14].stage==2 && fw.directBssChannel==programmed && fw.directCreates==created &&
               fw.removals.size()==removed && fw.directActions.size()==actions,"retain/slot-8","Keep the 5 GHz WCID without initiating DELBA")) return;
    assert(h.open && h.windows.back().channel==6 && fw.asleep && h.delivered.size()==1);
    assert(!r.phone.announcements.empty() && r.phone.announcements.back().channel.primary==6);
    if (mode==Contact::Revoke || mode==Contact::Scan) {
        const auto reports=s.scanStatus.size();
        if (mode==Contact::Revoke) assert(h.requestPeer(s,2));
        else s.requestScan({6});
        r.at(nine+slotUs*6);
        assert(!fw.removals.empty() && fw.removals.front().channel==161);
        if (mode==Contact::Revoke) assert(!h.cached && h.notifications.back()==3);
        else assert(s.scanStatus.size()==reports+1 && !s.scanStatus.back());
        return;
    }
    const auto events=h.notifications.size();
    if (mode==Contact::Delete) {
        action(2,6);
        assert(!s.directBaSize(true) && s.directBaSize(false)==64);
    }
    discovery_tests::Skywalk::Packet group{h.ethernet(true,true)};
    if (outgoing || mode==Contact::Group) {
        if (outgoing) assert(h.unicast(s));
        auto *packet=&group;
        s.request([&]{ assert(h.offer(&packet,1)==1); });
    }
    r.send(eight+37000,3);
    if (mode==Contact::Refresh) assert(h.requestPeer(s,6,6));
    r.at(eight+41000);
    assert(r.tx.back().submitted && !r.tx.back().disposed && fw.directFrames.size()==data);
    if (waiting) {
        r.at(nine+15000);
        action(1,149);
    }
    // Fill one gap using adjacent SNs. SN delivered on 6 remains the predecessor in the original RX BA.
    if (mode==Contact::Incoming) {
        receive(nine+11848,sn+2,149);
        assert(h.delivered.size()==1);
    }
    receive(nine+(waiting ? 30168 : outgoing ? 73179 : 14107),sn+1,149);
    r.at(nine+(outgoing ? 82876 : 40000));
    assert(fw.removals.size()==removed && fw.directCreates==created && fw.directSta[14].stage==2 && fw.directBssChannel==programmed);
    if (mode==Contact::Refresh) assert(h.notifications.size()==events+1 && h.cached);
    assert(h.delivered.size()==(mode==Contact::Incoming ? 3u : 2u) && h.delivered[1][21]==uint8_t(sn+1));
    if (mode==Contact::Incoming) assert(h.delivered[2][21]==uint8_t(sn+2));
    assert(r.tx.back().success && r.phone.received.size()==3 &&
           r.phone.received.back().packet==r.tx.back().bytes && r.phone.clock.index(r.phone.received.back().at)==9);
    if (mode!=Contact::Delete) assert(s.directBaSize(true)==64);
    if (mode==Contact::Incoming) {
        assert(data && fw.directFrames.size()==data+1);
        const auto &prior=fw.directFrames[data-1].bytes;
        const auto &next=fw.directFrames[data].bytes;
        assert(prior[0]==0x88 && next[0]==0x88 && fw.directAmpduFrames);
        assert((fw.shortWord(next.data()+22)>>4)==(((fw.shortWord(prior.data()+22)>>4)+1)&4095));
    }
    if (!waiting) assert(s.directBaSize(false)==64);
    if (outgoing || mode==Contact::Group) {
        assert(group.disposed && fw.directFrames.size()==data+2+unsigned(outgoing));
        unsigned umi=0,multicast=0;
        for (auto k=data;k<fw.directFrames.size();++k) {
            const auto &v=fw.directFrames[k];
            assert(v.channel==149);
            umi+=v.bytes[0]==0xd0;
            multicast+=v.bytes[4]&1;
        }
        assert(umi==unsigned(outgoing) && multicast==1);
    }
#ifdef WA_EVENT_PROBE
    if (mode==Contact::Incoming) {
        s.e.observe();
        const auto &cost=s.board.cost;
        printf("WA-SNAPSHOT retained-six ");
        const auto *bytes=reinterpret_cast<const uint8_t *>(&cost);
        for (unsigned i=0;i<sizeof cost;++i) printf("%02x",bytes[i]);
        putchar('\n');
    }
#endif
    fw.listener={};
}

static void scenarios() {
    for (auto mode:{Contact::Incoming,Contact::Waiting,Contact::Outgoing,Contact::Revoke,Contact::Scan,Contact::Delete,Contact::Refresh,Contact::Short,Contact::Group})
        socialWithFive(mode);
    returnBurst();
    socialReturn(59398,10431,19019,34000); // 2073/74
    socialReturn(60517,18380,18390,44000); // 625/26
    // Reuse 2074 switch timing with each of three measured late returns.
    socialReturn(67070,10431,19019,44000,53570); // 630
    socialReturn(71670,10431,19019,44000);       // 303
    socialReturn(74790,10431,19019,44000,60200); // 318
    linkedResidence(6);
    linkedResidence(7);
    linkedResidence(15);
    downlinkBeforeDeparture();
    for (auto mode:{WakeRx::SameBatch,WakeRx::Retry,WakeRx::Later,WakeRx::Duplicate,WakeRx::Poll})
        wakeAndDownlink(mode);
    for (auto mode:{WakeCase::Recover,WakeCase::FailTwice,WakeCase::Short,WakeCase::OtherStatus,
                   WakeCase::NoPair,WakeCase::Scan}) lostWake(mode);
    for (auto mode:{Situation::Shared,Situation::OtherChannel,Situation::RejectFirst,
                    Situation::Late,Situation::NoContact,Situation::NewPeer,
                    Situation::RejectSecond,Situation::Partial,Situation::RejectRebuild})
        run(mode,36);
    run(Situation::JoinSix,161);
    run(Situation::SoleBand,161);
    run(Situation::Split,161);
    run(Situation::Shared,161);
    homeChannelDirectBudget();
    channelWidthOnAir(false);
    channelWidthOnAir(true);
    for (auto test:{BurstCase::Baseline,BurstCase::Transmit,BurstCase::Receive,BurstCase::Sparse,
                   BurstCase::Quiet,BurstCase::Revoked,BurstCase::Retry})
        directVht80HotReuseAndCrossbandBa(test);
    multiPeerCrossbandRevokeAndScan();
}
}
