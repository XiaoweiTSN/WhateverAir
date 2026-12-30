#pragma once
#include "mt7922_radio.hpp"

namespace latency {
// Measure time yielded from 117 start to 43 end. AP confirms PM1 and PM0 independently.
static void returnMargin(uint8_t target) {
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    s.access.channel=161;
    s.connect();
    Skywalk h(s.e);
    const uint64_t epoch=timer/1000;
    h.setup(s,true,false);
    appleSlots(s,h,{0,0,0,0,target});
    s.request([&]{ h.automatic(s.e,UINT32_MAX); });
    for (unsigned i=0;h.windows.size()<2 || !h.open;++i) { assert(i<1200); s.tick(); }
    assert(h.windows.back().channel==target && s.access.asleep && s.access.lastChannel==target);
    const auto number=h.windows.back().number;
    assert(number==16);
    const uint32_t slotEnd=uint32_t(epoch+5*65536);
    for (unsigned i=0;h.open || s.access.asleep;++i) { assert(i<200); s.tick(); }
    const uint32_t reserve=slotEnd-h.ends.back();
    assert(reserve==(target==149 ? 17000u : 21000u));
    // An announcement-only visit like op2009 on 6 does not imply peer setup.
    assert(!s.access.secondBss && s.access.directFrames.empty() && !s.access.directAdds);
    assert(std::any_of(s.access.broadcasts.begin(),s.access.broadcasts.end(),
                       [&](const auto &v){ return v.channel==target; }));
    assert(s.access.lastChannel==161 && s.access.dozeFrames==1 && s.access.wakeFrames==1 && linkUp);
    s.sleep();
}

#ifdef WA_EVENT_PROBE
static void printHome(const char *name,const wa::mt792x::CostTrace &cost) {
    printf("WA-SNAPSHOT %s ",name);
    const auto *p=reinterpret_cast<const uint8_t *>(&cost);
    for (unsigned i=0;i<sizeof cost;++i) printf("%02x",p[i]);
    putchar('\n');
}

// Generate completions only from received scan commands. Wrong ID first, correct channels reversed, PM0 late.
static void scanChain() {
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    auto &ap=s.access;
    ap.channel=161;
    s.connect();
    const auto scans=ap.searches;
    const auto wakes=ap.wakeFrames;
    s.holdScan();
    s.requestScan({1,6,11});
    for (unsigned i=0;ap.searches==scans;++i) { assert(i<200); s.tick(); }
    assert(ap.scanCount==1 && ap.firstChannel==1);
    auto &card=s.f.card;
    const auto done=[&](bool old) {
        auto *p=card.radio.event(card,4,13,0,476);
        p[0]=(ap.lastScan+old)&127;
        p[4]=p[16]=ap.scanCount;
        p[5]=7; p[6]=4;
        p[20]=ap.scanCount==2 ? ap.secondChannel : ap.firstChannel;
        p[21]=ap.scanCount==2 ? ap.firstChannel : 0;
        p[84]=old ? 99 : 17; p[86]=23;
        p[348]=old ? 98 : 33; p[350]=39; p[351]=1;
    };
    done(true);
    s.tick();
    assert(ap.wakeFrames==wakes);
    timer+=180000000;
    const auto completed=timer;
    done(false);
    for (unsigned i=0;ap.searches==scans+1;++i) { assert(i<200); s.tick(); }
    assert(timer>=completed+30000000); // Keep 30 ms only between scan slices.
    assert(ap.wakeFrames==wakes+1 && ap.scanCount==2 && ap.firstChannel==6 && ap.secondChannel==11);
    timer+=36000000;
    s.holdNext();
    done(false);
    for (unsigned i=0;!ap.deferred;++i) { assert(i<200); s.tick(); }
    assert(ap.wakeFrames==wakes+2);
    const auto &h=s.board.cost.home;
    assert(h.slices==2 && h.txs==2 && h.slice[0].returned && !h.slice[1].returned && !h.tx[1].taken);
    timer+=3900000;
    s.receipt(true);
    s.tick(3);
    assert(h.slice[1].returned && h.tx[1].taken>=h.tx[1].submitted+3900 &&
           h.slice[1].returned>=h.tx[1].handled && s.scanStatus.size()==1 && !s.scanStatus.back());
    printHome("home-scan",s.board.cost);
    s.sleep();
}

static void sleepPeak() {
    static uint64_t now;
    const wa::DeviceClock clock{[] { return now; }};
    auto log=std::make_unique<wa::mt792x::CostTrace>();
    wa::mt792x::VisitProbe trace;
    trace.clock=&clock;
    trace.cost=log.get();
    // A slow completion spans 512 successful submissions. Failures must survive ordinary ring overwrite.
    trace.launched(1,1,14,3,{100,200,32,7,1,3},55,19112);
    for (unsigned j=2;j<=600;++j) {
        const unsigned token=j%126+2;
        trace.launched(j,uint16_t(token),14,3,{100,200,32,1,1,3},56,19113);
        trace.freeWord=token<<16;
        trace.retired(token,14,true);
    }
    assert(!log->misses);
    trace.taken=888;
    trace.freeWord=(1u<<16)|(1u<<13)|3;
    trace.retired(1,14,true);
    const auto &miss=log->miss[0];
    assert(log->misses==1 && miss.id==1 && miss.slot==19112 && miss.epoch==55 &&
           miss.pending==7 && miss.raw==trace.freeWord && miss.free==888 && miss.wcid==14);
    trace.measuring(wa::mt792x::VisitTrace::PathBack,1);
    now=100;
    for (const auto elapsed:{1100u,8881u,1000u}) {
        now+=elapsed;
        trace.slept(now-elapsed);
    }
    trace.measured(true);
    const auto &cmd=log->command[0];
    assert(cmd.sleeps==3 && cmd.sleptUs==10981 && cmd.maxSleepUs==8881);
    trace.measuring(wa::mt792x::VisitTrace::SwitchBack,1);
    now+=70000;
    trace.slept(now-70000);
    trace.measured(true);
    assert(log->command[1].maxSleepUs==65535 && log->command[1].sleptUs==70000);
}

// Generate replies from ICMP requests received by the AP without using driver labels or reordering state.
static Bytes request(const uint8_t *mac,uint16_t seq) {
    auto p=ipv4(mac,false,false,1,1408);
    auto *icmp=p.data()+34;
    icmp[0]=8;
    put16(icmp+6,seq);
    memcpy(icmp+8,"WAEcho01",8);
    memcpy(icmp+16,"TEST",4);
    put16(icmp+20,seq);
    put16(icmp+22,uint16_t(~seq));
    put16(icmp+2,checkSum(icmp,1408));
    return p;
}

static Bytes reply(const Bytes &wire) {
    assert(wire.size()>34 && (wire[0]==8 || wire[0]==0x88));
    const unsigned ip=wire[0]==8 ? 32 : 34;
    assert(wire.size()==ip+1428 && wire[ip+9]==1 && !checkSum(&wire[ip],20));
    const auto *req=&wire[ip+20];
    assert(req[0]==8 && !checkSum(req,1408));
    auto response=ipv4(wire.data()+10,true,false,1,1408);
    auto *icmp=response.data()+34;
    memcpy(icmp+4,req+4,1404);
    put16(icmp+2,checkSum(icmp,1408));
    return response;
}

// Replay 870. After receiving eight packets the AP sends two frames on PM0 arrival. Hold TX_FREE.
// On retry after failure, reuse SN with new payload. The old frame cannot take a slot or gain validity on retry ACK.
static void wakeBurst(bool retry,bool msi,bool samePoll=false) {
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>(false,msi);
    auto &s=*host;
    auto &ap=s.access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    s.injectFrame(blockAction(ap.address,s.localMac,0,0,43,32,3585));
    s.tick(4);
    assert(!ap.actions.empty() && ap.actions.back()[25]==1 && !ap.actions.back()[27]);
    std::vector<Bytes> expected,received;
    for (unsigned i=0;i<8;++i) {
        const auto sent=ap.outbound;
        s.queuePacket(request(s.localMac,uint16_t(i+185)));
        for (unsigned j=0;sent==ap.outbound;++j) { assert(j<120); s.tick(); }
        expected.push_back(reply(ap.last));
    }
    s.tick(2);
    appleSlots(s,h,{0,0,0,0,149});
    s.request([&]{ h.automatic(s.e,UINT32_MAX); });
    const auto waiting=timer;
    for (unsigned i=0;!h.open;++i) { assert(i<2300 && timer-waiting<2200000000ULL); s.tick(); }
    assert(ap.asleep && h.open);
    s.holdNext();
    appleSlots(s,h,{});
    for (unsigned i=0;!ap.deferred;++i) { assert(i<400); s.tick(); }
    assert(ap.wakeFrames==1 && !ap.asleep && ap.lastChannel==161 && !h.open);
    s.bsd.capture=&received;
    for (unsigned i=0;i<2;++i)
        s.injectAggregate(numbered(ap.address,expected[i],0,3585+i,false),0);
    if (samePoll) {
        // Other RX4 completions come first in this poll. The old order would consume the first two frames now.
        for (unsigned i=0;i<2;++i) ap.completion(s.f.card,ap.delayed-1,true);
    } else {
        s.tick(3);
        assert(received.empty() && linkUp);
        if (msi) assert(s.f.card.bar[0xd4204]==0x400005 && task.deadline>timer);
    }
    ap.deferred=false;
    if (retry) {
        s.holdNext();
        // Put failure last in the RX4 budget. Finish processing the old prefix across passes before retrying.
        for (unsigned i=0;i<31;++i) ap.completion(s.f.card,ap.delayed-1,true);
        ap.completion(s.f.card,ap.delayed,false,1,15);
        for (unsigned i=0;!ap.deferred;++i) { assert(i<12); s.tick(); }
        assert(ap.wakeFrames==2 && received.empty());
        ap.deferred=false;
        for (unsigned i=0;i<2;++i) {
            expected[i]=echo(s.localMac,true);
            expected[i].back()^=uint8_t(i);
            s.injectAggregate(numbered(ap.address,expected[i],0,3585+i,false),0);
        }
        s.tick();
        assert(received.empty());
    }
    ap.completion(s.f.card,ap.delayed,true,1,1);
    if (samePoll) s.tick();
    for (unsigned i=2;i<8;++i)
        s.injectAggregate(numbered(ap.address,expected[i],0,3585+i,false),0);
    s.tick(4);
    assert(linkUp && received==expected);
    s.observe();
    const auto &cost=s.board.cost;
    assert(cost.home.rxs==8);
    assert(s.metrics.link.rxDiscarded==(retry ? 2u : 0u));
    if (msi) printHome(retry ? "home-failed" : samePoll ? "home-same" : "home-early",cost);
    s.bsd.capture=nullptr;
    s.sleep();
}

static void homeEcho() {
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    auto &ap=s.access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    s.connect();
    // AP allocates AID 32. Partial bitmap starts at byte 4. Multicast bit cannot replace unicast.
    auto signal=ap.advertisement();
    unsigned tim=36;
    while (tim+2<=signal.size() && signal[tim]!=5) tim+=2u+signal[tim+1];
    assert(tim+6<=signal.size() && signal[tim+1]==4);
    signal[tim+4]=5;
    const auto hint=[&](unsigned expected) {
        s.injectFrame(signal);
        s.tick(2);
        s.e.observe();
        const auto &log=s.board.visits;
        assert(log.version==3 && log.rxCount && log.rxCount<=log.rxMax);
        const auto &page=log.rx[log.rxCount-1];
        assert(!page.operation && (page.flags>>4)==5 && page.format.tim==expected);
    };
    signal[tim+5]=1;
    hint(2);
    signal[tim+5]=2;
    hint(1);
    signal[16]^=2;
    hint(0);
    signal[16]^=2;
    signal.insert(signal.end(),{5,4,0,2,4,1});
    hint(0);
    auto &trace=s.io.engine.diagnostics.timing.echo;
    const auto send=[&](uint16_t seq) {
        const auto sent=ap.outbound;
        s.queuePacket(request(s.localMac,seq));
        for (unsigned i=0;ap.outbound==sent;++i) { assert(i<40); s.tick(); }
        const auto frame=reply(ap.last);
        s.tick(2);
        return frame;
    };
    s.queuePacket(echo(s.localMac,false));
    s.tick(3);
    // Unsolicited echoes and same-sequence packets with invalid trailers cannot occupy the ring.
    auto unsolicited=ipv4(s.localMac,true,false,1,1408);
    const auto probe=request(s.localMac,123);
    memcpy(&unsolicited[38],&probe[38],1404);
    put16(unsolicited.data()+36,checkSum(unsolicited.data()+34,1408));
    s.receive(unsolicited);
    auto bad=request(s.localMac,4);
    bad[57]^=1;
    put16(bad.data()+36,0);
    put16(bad.data()+36,checkSum(bad.data()+34,1408));
    s.queuePacket(bad);
    s.tick(3);
    assert(!trace.total);
    const auto plain=send(1);
    s.receive(plain);
    assert(s.bsd.last==plain && trace.total==4);

    s.injectFrame(blockAction(ap.address,s.localMac,0,0,42,32,4095));
    s.tick(4);
    assert(!ap.actions.empty() && ap.actions.back()[25]==1 && !ap.actions.back()[27]);
    const auto first=send(2),second=send(3),delayed=send(4);
    std::vector<Bytes> received;
    s.bsd.capture=&received;
    const auto origin=timer/1000;
    s.injectTimed(numbered(ap.address,second,0,0,false),161,origin);
    s.tick();
    assert(received.empty());
    timer+=2000000;
    s.injectTimed(numbered(ap.address,first,0,4095,false),161,origin+1250);
    for (unsigned i=0;received.size()!=2;++i) { assert(i<50); s.tick(); }
    assert(received[0]==first && received[1]==second);
    const auto before=timer;
    auto retry=numbered(ap.address,delayed,0,2,false);
    retry[1]|=0x28;
    s.injectTimed(retry,161,origin+1900);
    s.tick();
    assert(received.size()==2);
    for (unsigned i=0;received.size()!=3;++i) { assert(i<200); s.tick(); }
    assert(timer-before>=100000000 && received.back()==delayed);
    s.bsd.capture=nullptr;
    assert(trace.total==19);
    assert(trace.events[10].present && trace.events[11].present && trace.events[16].present);
    assert(uint32_t(trace.events[11].tick-trace.events[10].tick)==1250);
    assert(uint32_t(trace.events[16].tick-trace.events[10].tick)==1900);
    assert(trace.events[11].firstUs+750<=trace.events[11].atUs);
    printf("WA-SNAPSHOT home-echo ");
    const auto *p=reinterpret_cast<const uint8_t *>(&trace);
    for (unsigned i=0;i<sizeof trace;++i) printf("%02x",p[i]);
    putchar('\n');
    s.injectTimed(retry,161,timer/1000);
    s.tick(2);
    assert(trace.total==19);
    printHome("home-rx",s.board.cost);
    s.sleep();
}
#endif
}
