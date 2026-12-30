#pragma once
#ifdef WA_RADIO_PROBE
#include <initializer_list>
#include "vendors/mediatek/mt792x/radio_probe.hpp"

namespace {
void observationTests() {
    using namespace wa::mt792x;
    static uint64_t us=2000000;
    wa::QueueProbe timing;
    timing.clockUs=[] { return us; };
    RadioProbe d(timing);
    RadioTrace t;
    d.bind(17,1);
    const auto start=us;
    us+=26;
    d.begin(start,161,2,0,0,127);
    us+=24;
    d.submitted();
    us=start+401000;
    ++timing.scan.expired;
    d.cancel();
    d.snapshot(t);
    assert(t.first.flags==257 && t.expired.serial==1 && t.expired.terminalUs==401000 &&
           !t.expired.eventUs && !t.expired.homeUs && t.first.enterUs==26 && t.first.sentUs==50);
    us+=32000;
    uint8_t event[476]={127};
    event[4]=1;
    event[5]=7;
    event[6]=4;
    event[16]=1;
    event[20]=161;
    event[84]=1;
    event[85]=2;
    event[348]=3;
    event[349]=4;
    d.detail(event,476);
    d.matched();
    event[348]=0;
    d.detail(event,476);
    us+=10000;
    d.drained();
    us+=1282;
    d.beginHold();
    us+=13;
    d.endHold();
    us+=5;
    d.returned();
    us+=100;
    d.wake(9,12);
    d.receipt(8,12,true,15,true);
    d.receipt(9,11,true,16,true);
    d.snapshot(t);
    assert(!t.expired.ackUs && !(t.expired.flags&32));
    us+=30;
    d.receipt(9,12,true,7,true);
    us+=700;
    d.receipt(9,12,false,0x2007,false);
    d.begin(us,36,1,0,1,0);
    d.submitted();
    d.cancel();
    d.snapshot(t);
    assert(t.bins[t.tick%40].awayMaxUs==444300 && t.bins[t.tick%40].wakeMaxUs==130);
    const auto &a=t.bins[t.tick%40];
    assert(a.holdMaxUs==13 && t.expired.holdUs==13 && !t.recent.holdUs);
    assert(a.pmResults==1 && a.wakeQueueUs==100 && a.wakeAtUs==44430 && a.pmCount==7 &&
           !a.pmStatus && a.pmPaired && t.expired.pmCount==7 && t.expired.pmPaired);
    assert(t.expired.fw.size==476 && t.expired.fw.version==4 && t.expired.fw.state==7 &&
           t.expired.fw.completed==1 && t.expired.fw.entries==1 && t.expired.fw.channel==161 &&
           t.expired.fw.idle==513 && t.expired.fw.scan==1027);
    assert(t.first.flags==383 && t.expired.flags==383 && t.expired.eventUs==433000 &&
           t.first.drainUs==443000 && t.expired.homeUs==444300 && t.expired.ackUs==444430);
    assert(t.recent.flags==129 && t.recent.serial==2 && !t.recent.eventUs);
    for (const auto n:{347u,348u,475u,476u}) {
        d.begin(us,161,2,0,1,0);
        d.submitted();
        event[0]=0;
        event[20]=n==476 ? 36 : 161;
        d.detail(event,n);
        d.matched();
        d.snapshot(t);
        const auto &e=t.recent.fw;
        assert(!e.scan && e.idle==unsigned(n==348 ? 513 : 0));
        assert(e.size==((n==348 || n==476) ? n : 0));
    }
    d.clear();
    d.bind(17,1);
    d.begin(us,1,2,0,0,1);
    d.submitted();
    d.snapshot(t);
    assert(t.link==2 && t.first.serial==7 && t.first.link==2 && t.expired.serial==1);

    // AID 17 in a partial bitmap starting at byte 2. Reject wrong BSSID, channel and malformed TIM as buffering evidence.
    uint8_t ap[]={2,1,2,3,4,5}, beacon[48]{};
    beacon[0]=0x80;
    __builtin_memcpy(beacon+10,ap,6);
    __builtin_memcpy(beacon+16,ap,6);
    beacon[32]=100;
    beacon[36]=5;
    beacon[37]=4;
    beacon[39]=3;
    beacon[40]=3;
    beacon[41]=2;
    d.frame(beacon,42,1,-65,ap);
    beacon[41]=0;
    d.frame(beacon,42,1,-61,ap);
    beacon[41]=2;
    d.frame(beacon,41,1,-41,ap);
    d.frame(beacon,42,6,-41,ap);
    beacon[16]++;
    d.frame(beacon,42,1,-41,ap);
    for (unsigned n=0;n<36;++n) assert(!d.frame(beacon,n,1,-62,ap));
    d.snapshot(t);
    const auto &b=t.bins[t.tick%40];
    assert(t.interval==100 && b.beacons==3 && b.timSet==1 && b.timClear==1);

    uint8_t page[1536]{};
    page[3]=16;
    page[7]=0x0a;
    page[11]=1;
    d.page(page,1536,true);
    d.page(page,5,true);
    page[7]=page[11]=0;
    page[5]=0x58;
    uint8_t frame[1512]={8,0x6a};
    __builtin_memcpy(frame+10,ap,6);
    __builtin_memset(page+56,255,4);
    d.page(page,sizeof page,false);
    auto *hit=d.frame(frame,sizeof frame,1,-52,ap);
    assert(hit);
    d.deliver(hit,sizeof frame,true,false,false);
    d.snapshot(t);
    assert(b.raw==3 && b.bigRaw==2 && b.bad==2 && b.bigBad==1 && b.fcs==1 &&
           b.integrity==1 && b.shape==1 && b.retry==1 && b.more==1 &&
           b.big==1 && b.bigAccepted==1 && b.accepted==1 && !b.paired);
    const auto tick=t.tick;
    us+=1011000;
    // After 32-bit hardware timestamp wrap, missing Group 2 cannot reuse a previous reading to compute a delta.
    __builtin_memset(page+56,0,4);
    page[56]=55;
    d.page(page,sizeof page,false);
    hit=d.frame(frame,sizeof frame,1,-60,ap);
    d.deliver(hit,sizeof frame,false,true,false);
    d.snapshot(t);
    const auto &next=t.bins[t.tick%40];
    assert(next.hostGapUs==1011000 && next.macGap==56 && next.paired && next.blocked==1);
    us+=1012000;
    page[5]=0;
    d.page(page,sizeof page,false);
    hit=d.frame(frame,sizeof frame,1,-60,ap);
    d.deliver(hit,sizeof frame,false,false,false);
    d.snapshot(t);
    assert(!t.bins[t.tick%40].paired && t.bins[t.tick%40].filtered==1);
    us=uint64_t(tick+40)*100000;
    d.poll();
    d.snapshot(t);
    assert(b.tick==tick+40 && b.polls==1 && !b.raw && !b.timSet && !b.paired);
    for (unsigned i=0;i<65536;++i) d.poll();
    d.snapshot(t);
    assert(b.polls==65535);
    d.clear();
    d.frame(beacon,42,1,-65,ap);
    d.snapshot(t);
    assert(!t.home && !b.beacons);
    // Track delivered large frames separately across small packets, rejected large frames and a scan.
    d.bind(17,1);
    us+=200000;
    const auto large=us;
    const auto send=[&](unsigned n,uint32_t stamp,bool accepted,bool hasStamp=true) {
        page[5]=hasStamp ? 0x10 : 0;
        __builtin_memcpy(page+24,&stamp,4);
        d.page(page,sizeof page,false);
        auto *rx=d.frame(frame,n,1,-50,ap);
        assert(rx);
        d.deliver(rx,n,accepted,!accepted,false);
    };
    d.poll();
    send(1450,0xffffff00,true);
    us+=500000;
    send(90,0,true);
    d.begin(us,6,1,0,0,2);
    d.submitted();
    d.matched();
    d.drained();
    d.returned();
    d.wake(12,8);
    d.receipt(12,8,true,0,false);
    us+=510000;
    send(1450,63,false);
    us+=8000;
    d.poll();
    d.service(true,true,false);
    d.service(false,false,true);
    d.descriptor(0);
    d.descriptor(2);
    d.descriptor(4);
    send(1450,64,true);
    const auto offset=us%100000;
    frame[1]=2;
    us+=1000;
    send(1450,65,true);
    d.snapshot(t);
    const auto &x=t.bins[t.tick%40];
    assert(t.version==5 && x.bigGapUs==1018000 && x.bigMacGap==320 && x.bigAtUs==offset);
    assert(x.bigFlags==31 && x.bigStamped==2 && x.hostGapUs<us-large-1000);
    assert(x.rx0==1 && x.rx2==1 && x.rx4==1 && x.serviceGapUs==1018000 &&
           x.edgePolls==1 && x.fullPolls==1 && x.pausedPolls==1);
    us+=1120000;
    send(1450,8,true,false);
    d.snapshot(t);
    assert(t.bins[t.tick%40].bigGapUs==1120000 && !t.bins[t.tick%40].bigFlags &&
           !t.bins[t.tick%40].bigMacGap && !t.bins[t.tick%40].bigStamped);
    d.bind(18,1);
    us+=2000000;
    d.poll();
    send(1450,800,true);
    d.snapshot(t);
    assert(!t.bins[t.tick%40].bigGapUs && !t.bins[t.tick%40].serviceGapUs);
    // Faster success cannot erase slower failure in one slot. Never sum separate peaks.
    for (unsigned k:{1u,2u}) {
        d.begin(us,6,1,0,0,uint8_t(k));
        d.submitted();
        d.matched();
        d.drained();
        d.returned();
        us+=k==1 ? 100 : 500;
        d.wake(3,k);
        us+=k==1 ? 45000 : 200;
        d.receipt(3,k,k==2,k==1 ? 0x6009 : 1,k==2);
    }
    d.snapshot(t);
    const auto &y=t.bins[t.tick%40];
    assert(y.pmResults==2 && y.pmOk==1 && y.wakeMaxUs==45100 && y.wakeQueueUs==100 &&
           y.pmCount==9 && y.pmStatus==3 && !y.pmPaired);
    assert(t.first.pmCount==9 && t.first.pmStatus==3 && !t.first.pmPaired &&
           t.recent.pmCount==1 && !t.recent.pmStatus && t.recent.pmPaired);
    // Record waiting only on the first slice per request. Exclude firmware execution from wait time.
    d.bind(18,1);
    timing.admission={us,140000};
    us+=141500;
    d.begin(us,1,1,0,0,3);
    d.submitted();
    d.snapshot(t);
    assert(t.first.initialHomeUs==140000 && t.first.waitUs==141500 && t.first.sentUs==0);
    us+=210000;
    d.begin(us,6,1,0,1,4);
    d.snapshot(t);
    assert(!t.recent.waitUs && !t.recent.initialHomeUs);

    // Compare consecutive unicasts under one PTK and TID. Count sequence wrap separately from PN skips.
    // Keep both endpoints of the longest interval despite fast bursts after recovery.
    d.bind(19,1);
    const auto unicast=[&](unsigned seq,uint64_t pn,unsigned tid,uint8_t flags,bool accepted=true,
                           bool blocked=false,bool dropped=false) {
        frame[0]=tid==16 ? 8 : 0x88;
        frame[1]=0x42|flags;
        frame[22]=uint8_t(seq<<4);
        frame[23]=uint8_t(seq>>4);
        frame[24]=uint8_t(tid);
        d.page(page,page[5]==0x78 ? 184 : 160,false);
        auto *h=d.frame(frame,110,1,-55,ap);
        assert(h);
        d.deliver(h,110,accepted,blocked,dropped,frame,pn);
        d.snapshot(t);
        return t.bins[t.tick%40];
    };
    us=us/100000*100000+100000;
    const auto base=uint64_t(1)<<35;
    assert(!unicast(4094,base,16,0x20).gapFlags);
    us+=1018000;
    const auto pair=unicast(2,base+5,16,8);
    assert(pair.hostGapUs==1018000 && pair.gapAtUs==18000 && pair.gapFlags==19);
    assert(pair.seqStep==4 && pair.pnStep==5);
    us+=1000;
    assert(unicast(3,base+6,16,0).pnStep==5);
    const auto unknown=[&](uint64_t pn,unsigned tid,bool accepted=true) {
        us+=100000;
        const auto z=unicast(17,pn,tid,0,accepted);
        assert(!(z.gapFlags&1) && !z.pnStep && !z.seqStep);
    };
    unknown(base+7,0); // Separate non-QoS and TID 0.
    unknown(base+8,1);
    unknown(base+9,1,false);
    unknown(base+10,1);
    unknown(0,1);
    unknown(base+11,1);
    unknown(base+10,1);
    d.pairwiseChange();
    unknown(base+12,1);
    us+=100000;
    assert(unicast(18,base*2,1,0).pnStep==UINT32_MAX);
    d.bind(19,1);
    unknown(base*2+1,1);
    // Repeated retries follow delivery. Leave the legacy adjacent delta empty and track the delta across retries separately.
    const auto resume=[&] {
        us+=1024000;
        return unicast(3,base+7,16,0);
    };
    const auto anchor=[&] {
        d.bind(19,1);
        us+=100000;
        unicast(4095,base,16,0);
        us+=2300;
        unicast(4095,base,16,8,false);
    };
    anchor();
    us+=1200;
    unicast(4095,base,16,8,false);
    const auto burst=resume();
    const auto verify=[](const RadioInterval &q) {
        assert(q.gapFlags==8 && !q.pnStep && !q.seqStep && q.hostGapUs==1024000);
        assert(q.sameRetries==2 && q.retrySpanUs==3500 && q.resumeSeqStep==4 && q.resumePnStep==7);
    };
    verify(burst);
    us+=20;
    verify(unicast(4,base+8,16,0));
    const auto empty=[](const RadioInterval &q) {
        assert(!q.sameRetries && !q.retrySpanUs && !q.resumeSeqStep && !q.resumePnStep);
    };
    // Retry alone is insufficient. Break comparison on SN, TID or address change, missing decryption, bad entry or failed delivery.
    for (unsigned mismatch=0;mismatch<11;++mismatch) {
        anchor();
        us+=500;
        if (mismatch==0) d.pairwiseChange();
        else if (mismatch==1) d.bind(20,1);
        else {
            frame[4]^=mismatch==2 ? 2 : 0;
            frame[16]^=mismatch==3 ? 2 : 0;
            unicast(mismatch==4 ? 1 : 4095,mismatch==5 ? base+1 : mismatch==6 ? 0 : base,
                    mismatch==7 ? 0 : 16,mismatch==8 ? 0 : 8,false,mismatch==9,mismatch==10);
            frame[4]^=mismatch==2 ? 2 : 0;
            frame[16]^=mismatch==3 ? 2 : 0;
        }
        empty(resume());
    }
    anchor();
    us+=1024000;
    auto crossed=unicast(2,base+7,0,0);
    assert(crossed.sameRetries==1 && crossed.retrySpanUs==2300 && !crossed.resumePnStep && !crossed.resumeSeqStep);
    // A longer interval in the same slot replaces both endpoints and discards old retry evidence.
    us=us/100000*100000+100000;
    anchor();
    us+=3000;
    assert(unicast(2,base+1,16,0).sameRetries==1);
    us+=10000;
    empty(unicast(3,base+2,16,0));
    // One unicast spans two synchronous commands during scanning. The frame ending the gap may still be a retry.
    d.bind(19,1);
    us=us/100000*100000+100000;
    __builtin_memset(page,0,sizeof page);
    page[5]=0x78; // Groups 4, 1, 2 and 3 coexist. Use only Group 3 for rate, mode and width.
    page[64]=0xcd;
    page[65]=0xa5;
    page[67]=0xf1;
    const auto put=[&](unsigned i,RxPhase phase) {
        us+=100;
        const auto row=unicast(i,base+i,16,0);
        assert(row.right.phase==phase && row.right.result==RxResult::Delivered);
        return row;
    };
    unicast(1,base+1,16,0);
    d.begin(us,161,2,0,0,5);
    d.submitted();
    put(2,RxPhase::Scan);
    d.matched();
    us+=1000;
    put(3,RxPhase::Drain);
    d.drained();
    us+=1300;
    put(4,RxPhase::RxPath);
    d.descriptor(4);
    us+=300;
    unicast(4,base+4,16,8,false);
    d.pathSet();
    d.descriptor(2);
    us+=500;
    const auto repeats=unicast(4,base+4,16,8,false);
    assert(repeats.verifiedPhases==15 && repeats.repeatPhases==24);
    d.channelSet();
    d.snapshot(t);
    assert(!t.recent.pathUs && !t.recent.switchUs && !t.recent.homeUs);
    d.returned();
    d.snapshot(t);
    assert(t.recent.pathUs==1700 && t.recent.switchUs==500);
    d.wake(30,31);
    us+=1024000;
    d.descriptor(0);
    page[5]=0; // A page without timestamp or rate cannot reuse the prior page's values.
    const auto bridged=unicast(4,base+4,16,8,false);
    assert(bridged.gapFlags==10 && bridged.sameRetries==2 && !bridged.resumePnStep);
    assert(bridged.retryOrigin==4 && bridged.retryTrail==24);
    assert(bridged.left.phase==RxPhase::Switch && bridged.right.phase==RxPhase::Wake);
    assert(bridged.left.result==RxResult::SameRetry && bridged.right.result==RxResult::SameRetry);
    assert(bridged.left.ring==2 && bridged.right.ring==0 && bridged.left.signal==-55);
    assert(bridged.left.frameBytes==110 && bridged.left.pageBytes==184);
    assert(bridged.left.vector==0xa14d && !bridged.right.vector && !bridged.paired);
    assert(bridged.repeatPhases==128 && !bridged.verifiedPhases);
    d.receipt(30,29,true,1,true);
    us+=100000;
    const auto still=put(5,RxPhase::Wake);
    assert(still.sameRetries==3 && still.retryTrail==152 && still.resumePnStep==1);
    d.receipt(30,31,true,1,true);
    us+=100000;
    assert(put(6,RxPhase::Home).verifiedPhases==1);

    // Reused SN after rekey cannot identify a retry of the previous frame.
    d.pairwiseChange();
    us+=100000;
    const auto reset=unicast(6,base+6,16,8,false);
    assert(!reset.retryOrigin && !reset.retryTrail && !reset.repeatPhases &&
           reset.right.result==RxResult::Filtered);
    // Group 3 works without Group 2. Short pages, blocked RX or drops must leave no verification record.
    page[5]=0x20;
    page[24]=0x06;
    page[25]=page[27]=0;
    us+=100000;
    const auto stop=unicast(7,base+7,16,0,false,true);
    assert(!stop.verifiedPhases && stop.right.vector==0x8006 && stop.right.result==RxResult::Blocked);
    us+=100000;
    d.page(page,31,false);
    auto *shortRx=d.frame(frame,110,1,-58,ap);
    d.deliver(shortRx,110,false,false,true);
    d.snapshot(t);
    const auto &loss=t.bins[t.tick%40];
    assert(loss.right.result==RxResult::Dropped && !loss.right.vector && !loss.verifiedPhases);
    d.bind(1,1);
    us+=100000;
    const auto nextLink=unicast(1,base+1,16,0);
    assert(!nextLink.hostGapUs && !nextLink.left.frameBytes && !nextLink.right.frameBytes);
    // Wait for path ACK before advancing. Track filter restoration separately from returned RF awaiting PM0 submission.
    d.begin(us,161,2,0,0,6);
    d.submitted();
    d.matched();
    d.drained();
    d.channelSet();
    put(2,RxPhase::RxPath);
    d.pathSet();
    us+=200;
    d.pathSet();
    d.channelSet();
    put(3,RxPhase::Restore);
    d.returned();
    us+=500;
    const auto pending=put(4,RxPhase::BeforeWake);
    assert(t.recent.pathUs==100 && t.recent.switchUs==200 && !t.recent.holdUs);
    assert(pending.left.phase==RxPhase::Restore && pending.verifiedPhases==(1|8|32|64));
    puts("MT7922 diagnostics passed slice timing, TIM, separate timing for large frames, PM0 ACK ownership and cleanup between links");
}
}
#endif
