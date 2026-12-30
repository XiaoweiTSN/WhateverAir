#include "tests/wifi/contract/recovery.hpp"
#include "tests/wifi/contract/desktop_cases.hpp"
#include "mt7922_radio.hpp"

#ifdef WA_AWDL
#include "mt7922_crossband.hpp"
#include "mt7922_latency.hpp"

// Standalone residence spans two same-channel windows. The final 3 ms fits only one large frame.
// Check firmware descriptors and system 41/return events independently of driver budgets.
static void directFrameCutoff() {
    using namespace discovery_tests;
    auto host=networkHost<Mt7922Radio<>>();
    auto &s=*host;
    Skywalk a(s.e);
    const auto epoch=timer;
    a.setup(s,false,false);
    field::cache(s,a,{6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6});
    s.request([&]{ a.automatic(s.e,0); });
    constexpr uint64_t slotNs=65536000;
    timer=epoch+slotNs;
    field::until(s,[&]{ return a.open && field::slot(a)==1; });
    Skywalk::Packet first{a.ethernet(true,false,1436)},second{a.ethernet(true,false,1436)};
    Skywalk::Packet *list[]={&first,&second};
    s.holdDirect();
    timer=epoch+2*slotNs-3000000;
    s.request([&]{ assert(a.offer(list,2)==2); });
    field::until(s,[&]{ return s.heldDirectCount()!=0; });
    assert(field::slot(a)==1 && s.heldDirectCount()==1 && s.access.directFrames.size()==1);
    timer=epoch+2*slotNs;
    s.releaseDirect();
    field::until(s,[&]{ return a.returned==2; });
    assert(field::slot(a)==2 && first.success && second.success && s.access.directFrames.size()==2);
    s.sleep();
}

// Check rebuild via firmware replies and actual entries. Clean up BASIC if first RLM fails.
static void directRebuild() {
    struct RefuseFirstRlm : AccessPoint {
        bool refuse=true;
        void command(Card &card,const uint8_t *p,unsigned n) override {
            if (refuse && n==68 && p[43]==7 && p[34]==2 && p[48]==1 && shortWord(p+52)==2) {
                assert(secondBss && !directBssChannel && fault==Fault::None);
                refuse=false;
                fault=Fault::Rejected;
                Peer::command(card,p,n);
                fault=Fault::None;
                return;
            }
            AccessPoint::command(card,p,n);
        }
    };
    auto host=networkHost<Mt7922Radio<RefuseFirstRlm>>();
    auto &s=*host;
    auto &fw=s.access;
    discovery_tests::DataManager a;
    a.start(s);
    assert(a.requestPeer(s,0));
    s.tick(6);
    assert(!fw.refuse && !a.cached && !fw.secondBss && !fw.directRlms);
    assert(fw.directAdds==1 && fw.directRemoves==1);
    assert(a.requestPeer(s,6));
    s.tick(6);
    assert(a.cached && fw.directRlms==1 && fw.directBssChannel==6);
    const uint8_t replacement[6]={2,3,4,5,6,9};
    s.request([&]{ assert(!s.e.changeAddress(replacement,6)); });
    for (unsigned i=0;memcmp(s.net.address,replacement,6);++i) { assert(i<300); s.tick(); }
    assert(a.offer(s,17));
    for (unsigned i=0;a.done.empty();++i) { assert(i<300); s.tick(); }
    assert(a.done.back()==17 && fw.directAdds==3 && fw.directRemoves==2 && fw.directRlms==2);
    assert(fw.directSta[14].stage==2 && fw.directBssChannel==6);
    assert(fw.directFrames.size()==1 && fw.directFrames.back().channel==6);
    s.sleep();
}
#endif

#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
static void receiveCalibration() {
    wa::mt792x::RxClock c{};
    using Stamp=wa::RxMoment;
    const uint64_t base=0x1ffffff10ULL;
    assert(c.observe(base,0xffffff00,true).source==Stamp::Arrival);
    const auto wrap=c.observe(base+4256,0,true);
    assert(wrap.us==base+256 && wrap.source==Stamp::Mapped);
    assert(c.observe(base+4260,0xffffff80,true).us==base+128); // Earlier frame from another ring.
    assert(c.observe(base+4300,0,false).source==Stamp::Arrival);
    assert(c.observe(base+5000,5000-256+1,true).us==base+5000); // Timestamp cannot be in the future.
    assert(c.observe(base+5300,0x80000000,true).source==Stamp::Arrival);
    assert(c.observe(base+0x100000000ULL,60,true).source==Stamp::Arrival);
    c={};
    assert(c.observe(base,200,true).source==Stamp::Arrival);
    for (uint64_t i=1;i<=600;++i) {
        // At -7 ppm, rolling calibration must avoid charging minutes of accumulated skew to one timestamp.
        const auto r=c.observe(base+i*250000,uint32_t(200+i*250000-i*7/4),true);
        assert(r.us<=base+i*250000 && r.us+16>=base+i*250000);
    }
}

// Trace one batch through MT7922 pages, common dispatch, native staging and system inbox.
static void directProbePublication() {
    auto s=networkHost<Mt7922Radio<>>();
    discovery_tests::Skywalk h(s->e);
    h.setup(*s);
    auto eth=h.ethernet(false);
    auto frame=h.airData(eth);
    h.defer=true;
    uint8_t confirmation[12]={1};
    memcpy(confirmation+4,h.heard.back().data()+10,6);
    // Hardware registration once completed before arrival. Deliver the first packet directly.
    s->request([&]{ assert(!h.presenceDone(confirmation)); });
    s->injectAt(frame,149);
    s->injectAt(frame,6);
    s->tick(3);
    assert(h.held.empty() && h.delivered==std::vector<Bytes>{eth});
    s->e.observe();
    const auto &raw=s->board.directProbe;
    const auto &front=s->owner.discovery;
    assert(raw.version==2 && raw.generation==front[1] && raw.generation);
    assert(raw.candidates==2 && raw.unicast==2 && !raw.malformed && raw.lastChannel==6);
    assert(raw.rawHintOk==2 && !raw.rawHintRejected && raw.lastGroups==0x38 && !raw.lastSecurity);
    assert(front[120]==2 && front[126]==1 && !front[129] && front[133]==6);
    // Distinguish retry bit, host deduplication and hardware address matching. Group 2 zero is a valid reading.
    frame[1]|=8;
    auto inject=[&](uint32_t tick,uint8_t bss,uint8_t wcid,uint8_t type) {
        auto *p=s->access.inject(s->f.card,frame,0,0,MT_CIPHER_AES_CCMP,2,6);
        assert(p && (p[5]&0xf8)==0x38);
        p[4]=wcid;
        p[8]=bss;
        p[14]=type;
        memcpy(p+40,&tick,4);
    };
    inject(0xfffffffe,1,14,1);
    inject(0,0,1,0);
    s->tick(2);
    s->e.observe();
    const auto &air=s->board.airProbe;
    assert(air.version==1 && air.generation==front[1] && air.local==4 && air.retry==2);
    assert(air.duplicate==2 && air.delivered==1 && h.delivered.size()==1);
    const auto &a=air.frame[2], &b=air.frame[3];
    assert(a.bss==1 && a.wcid==14 && a.addressType==1 && a.hasTick && a.tick==0xfffffffe);
    assert(!b.bss && b.wcid==1 && !b.addressType && b.hasTick && !b.tick && b.channel==6);
    s->sleep();
}

// Withdraw before data drain. Even without PM1 or retune, account for cancellation and resource return by visit ID.
static void cancelledBeforeTune() {
    auto s=networkHost<Mt7922Radio<>>();
    discovery_tests::Skywalk h(s->e);
    discovery_tests::prepareLinked(*s,h,149);
    s->holdNext();
    s->transmit(arp(s->localMac,false));
    discovery_tests::Skywalk::Packet data{h.ethernet(true)};
    auto *packet=&data;
    s->request([&]{ assert(h.offer(&packet,1)==1); });
    for (unsigned i=0;;++i) {
        assert(i<300 && s->io.runtime);
        if (s->io.runtime->pull({s->io.active},false)==Pull::Stop) break;
        s->tick();
    }
    discovery_tests::appleSlots(*s,h,{});
    s->tick(3);
    s->receipt(true);
    s->tick(6);
    assert(linkUp && !s->departures() && !s->access.dozeFrames && !s->access.wakeFrames);
    s->e.observe();
    using V=wa::mt792x::VisitTrace;
    const auto &trace=s->board.visits;
    assert(trace.marks<V::marksMax);
    uint64_t op=0;
    unsigned drains=0,closed=0;
    for (unsigned i=0;i<trace.marks;++i) {
        const auto &m=trace.mark[i];
        if (m.stage==V::Recall) { assert(!op && m.operation); op=m.operation; }
        if (!op || op!=m.operation) continue;
        drains+=m.stage==V::Drain;
        closed+=m.stage==V::Closed;
        assert(m.stage!=V::Prepare && m.stage!=V::Begin && m.stage!=V::Wake);
    }
    assert(op && drains==1 && closed==1);
    s->sleep();
}

// Reproduce an MT7922 channel switch race.
// 1. RX2 receives target frames after pipe.home(149/6) completes but before readyVisit.
// 2. RX2 still contains residual target frames while pipe.home(161) switches back.
// Deliver both via passive RX without loss. Count target frames after return as rxWrongChannel.
static void linkedSwitchRxRace(uint8_t target) {
    struct SwitchInject : AccessPoint {
        Bytes onEnter,onExit;
        uint8_t target=149;
        unsigned enterInjected=0,exitInjected=0;
        unsigned removedOn=0,pathsAtRemove=0;
        bool removedProtected=false;
        void command(Card &card,const uint8_t *p,unsigned n) override {
            const bool wasVisiting=visiting;
            // Judge by firmware commands and PM frames seen by the AP independently of driver-reported position.
            if (p[43]==7 && p[34]==2 && n==84 && p[48]==1 && !shortWord(p+52) &&
                !p[56] && associatedBss && directBssChannel==rlmChannel) {
                removedOn=lastChannel;
                pathsAtRemove=paths;
                removedProtected=asleep && !visiting;
            }
            AccessPoint::command(card,p,n);
            if (fault!=Fault::None || p[43]!=1 || p[36]!=0xed || p[41]!=8 || !associatedBss) return;
            if (!wasVisiting && visiting && !onEnter.empty()) {
                // Hold the first broadcast completion only across bands to measure table migration wait even if 41 arrives first.
                if (target==6) delayNext=true;
                inject(card,onEnter,0,0,MT_CIPHER_AES_CCMP,2,target);
                onEnter.clear();
                ++enterInjected;
            } else if (wasVisiting && !visiting && !onExit.empty()) {
                inject(card,onExit,0,0,MT_CIPHER_AES_CCMP,2,target);
                onExit.clear();
                ++exitInjected;
            }
        }
    };
    auto host=networkHost<Mt7922Radio<SwitchInject>>();
    auto &s=*host;
    discovery_tests::Skywalk h(s.e);
    s.access.target=target;
    h.sequence[1]|=1u; // Keep both channels at 20 MHz. Isolate mid-switch RX and same-width reuse.
    // Establish RX context on shared home before reuse or pre-removal. Empty-window registration never programs firmware.
    s.connect();
    h.setup(s,true);
    const uint8_t home[16]={161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161};
    appleSlots(s,h,home);
    h.advertise(s,true,home);
    s.request([&]{ h.automatic(s.e,0); assert(h.demand(h.other)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<100); s.tick(); }
    assert(s.access.directBssChannel==161 && s.access.directSta[14].stage==2);
    const uint8_t other[16]={161,target,target,0,0,0,0,0,target,target,target,0,0,0,0,0};
    h.advertise(s,true,other);
    assert(h.requestPeer(s,6,target));
    appleSlots(s,h,{149,149,149,0,0,0,0,0,6,149,149,0,0,0,0,0});
    const auto paths=s.access.paths,switches=s.access.switches;
    const auto rx=h.ethernet(false);
    auto makeRx=[&](unsigned seq) {
        auto frame=h.airData(rx);
        frame[22]=uint8_t(seq<<4);
        frame[23]=uint8_t(seq>>4);
        return frame;
    };
    s.access.onEnter=makeRx(11);
    s.access.onExit=makeRx(12);
    discovery_tests::Skywalk::Packet out{h.ethernet(true)};
    auto *packet=&out;
    if (target==149) s.holdDirect();
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    if (target==6) {
        for (unsigned i=0;!s.access.deferred;++i) { assert(i<1200); s.tick(); }
        assert(s.access.delayedWcid==19);
        s.tick(2);
        assert(h.open && !out.disposed && !s.access.secondBss && s.access.directFrames.empty() &&
               s.access.directRemoves==1);
        // Use observed 90-136 ms channel 6 tails from f79481c8f4de and retain successful completions.
        s.holdDirect();
        s.receipt(true);
        for (unsigned i=0;!s.heldDirectCount();++i) { assert(i<1200); s.tick(); }
        const auto heldAt=timer;
        for (unsigned i=0;timer-heldAt<90000000;++i) { assert(i<200); s.tick(); }
        assert(s.access.asleep && !out.disposed);
        assert(s.access.enterInjected==1 && h.delivered.size()==1 && h.delivered.back()==rx);
        s.releaseDirect();
    }
    if (target==149) {
        // Firmware holds a frame until past visit end then reports failure without PAIR. Take the token from actual TXD.
        for (unsigned i=0;!s.heldDirectCount();++i) { assert(i<1200); s.tick(); }
        const auto started=timer;
        for (unsigned i=0;timer-started<190000000;++i) { assert(i<250); s.tick(); }
        assert(s.access.asleep && s.heldDirectCount()==1);
        assert(s.access.enterInjected==1 && h.delivered.size()==1 && h.delivered.back()==rx);
        auto *msg=s.f.card.radio.record(s.f.card,4,12);
        msg[2]=1; msg[3]=6<<3;
        RadioCard::put16(msg+8,0x2002);
        RadioCard::put16(msg+10,s.access.heldDirect.front().token);
        s.access.heldDirect.pop_front();
        s.access.delayDirect=false;
    }
    for (unsigned i=0;!out.disposed;++i) { assert(i<1200); s.tick(); }
    for (unsigned i=0;s.access.asleep || h.open;++i) { assert(i<200); s.tick(); }
    s.tick(4);
    assert(s.access.exitInjected==1 && h.delivered.size()==2 && h.delivered.back()==rx);
    // Distinguish RF switch, BSS 1 programming and Apple-visible traffic. Probes cannot replace these checks.
    assert(s.access.paths==paths+(target==6 ? 2u : 0u) && s.access.switches==switches+2 &&
           s.access.lastChannel==161);
    assert(s.access.directFrames.size()==1 && s.access.directFrames.front().channel==target);
    if (target==149) {
        assert(!s.access.removedOn);
        assert(s.access.directRlms==1 && s.access.directBssChannel==161);
        assert(s.access.directAdds==1 && !s.access.directRemoves);
    } else {
        assert(s.access.removedOn==161 && s.access.pathsAtRemove==paths && s.access.removedProtected);
        assert(s.access.directRlms==s.access.directAdds && s.access.directAdds>=2);
        assert(s.access.directRemoves+1==s.access.directAdds);
    }
    s.e.observe();
    const auto &probe=s.owner.discovery;
    // rxRetained >= 2, rxWrongChannel == 0, rxTransition == 0
    assert(probe.at(144)>=2 && probe.at(145)==0 && probe.at(146)==0);
    // Cross-check published values with frames, commands and events. PM1 belongs to this visit even before begin.
    using V=wa::mt792x::VisitTrace;
    const auto &trace=s.board.visits;
    assert(trace.generation==probe.at(1) && trace.marks<V::marksMax && trace.txCount<V::txMax && trace.rxCount<V::rxMax);
    const auto &cost=s.board.cost;
    assert(cost.commands && cost.commands<=cost.commandCount && cost.frames==1);
    if (target==6) {
        bool drained=false,rebuilt=false;
        for (unsigned i=0;i<cost.tails;++i) {
            const auto &v=cost.tail[i];
            if (v.operation!=cost.frame[0].operation) continue;
            if (v.resetWcid) rebuilt|=v.resetWcid==14 && v.channel==6;
            else drained|=v.pending && v.oldest && v.at>=v.oldest && v.empty>v.at;
        }
        assert(drained && rebuilt);
    }
    assert(cost.frame[0].id && cost.frame[0].submit && cost.frame[0].free>=cost.frame[0].submit);
    unsigned transitions=0,removals=0;
    for (unsigned i=0;i<cost.commands;++i) {
        const auto &c=cost.command[i];
        if (c.operation==cost.frame[0].operation && c.kind==V::BssRemove) {
            assert(c.programmed==161 && c.to==6);
            ++removals;
        }
        if (c.operation!=cost.frame[0].operation || c.kind<20 || c.kind>24 || c.kind==22) continue;
        assert(c.boot==cost.frame[0].boot && c.submit && c.dma>=c.submit && c.reply>=c.dma &&
               c.done>=c.reply && !c.status && c.ok);
        ++transitions;
    }
    assert(transitions==(target==6 ? 4u : 2u) && removals==unsigned(target==6) && !cost.interrupted);
    uint64_t op=0,draining=0,empty=0;
    unsigned commands=0,answers=0,mask=0,frames=0,moves=0,reused=0;
    for (unsigned i=0;i<trace.marks;++i) {
        const auto &r=trace.mark[i];
        if (r.stage==V::Begin && r.to==target) { assert(!op); op=r.operation; }
        if (!op || r.operation!=op) continue;
        if (r.stage==V::Begin) assert(r.value==161 && r.detail==161);
        if (r.stage==V::Move) {
            const unsigned previous=target==6 ? 0 : 161;
            assert(r.value==previous && r.detail==previous);
        }
        if (r.stage==V::Reuse) {
            assert(r.from==161 && r.to==149 && r.value==161);
            ++reused;
        }
        if (r.stage==V::EndMove) {
            assert(r.value==target && r.detail==(target==149 ? 161 : 6));
            ++moves;
        }
        if (r.stage==V::Drain) draining=r.atUs;
        if (r.stage==V::Empty) empty=r.atUs;
        if (r.point==V::Submit) commands++;
        if (r.point==V::Reply) { assert(r.sequence && !r.value && r.stage<32); answers++; mask|=1u<<r.stage; }
    }
    assert(op && commands==answers && moves==1 && reused==unsigned(target==149));
    assert(mask&(1u<<V::SwitchBack));
    assert(mask&(1u<<V::SwitchOut));
    assert(bool(mask&(1u<<V::PathOut))==(target==6));
    assert(bool(mask&(1u<<V::Rlm))==(target==6));
    assert(bool(mask&(1u<<V::PathBack))==(target==6));
    assert(draining && empty>=draining && (target!=149 || empty-draining>=65000));
    if (target==6) assert((mask&(1u<<V::BssAdd)) && (mask&(1u<<V::StaAssociate)));
    else assert(!(mask&(1u<<V::BssAdd)));
    for (unsigned i=0;i<trace.txCount;++i) {
        const auto &v=trace.tx[i];
        if (v.operation!=op) continue;
        assert((v.flags&1) && v.raw>>16==v.token && v.freeUs>=v.submitUs);
        if (target==149 && v.kind==uint8_t(wa::Kind::Network))
            assert(!(v.flags&2) && !v.reported && (v.raw&0xffff)==0x2002 && draining<v.freeUs && v.freeUs<=empty);
        else assert((v.flags&2) && v.reported==v.wcid && !(v.raw&0x6000));
        if (v.kind==uint8_t(wa::Kind::Power)) {
            assert(v.wcid==1 && (v.raw&8191)==3);
            frames|=(v.flags&4) ? 1u : 2u;
        } else if (v.kind==uint8_t(wa::Kind::Network)) {
            assert(v.wcid==14 && v.triesWritten==s.access.directLimit);
            frames|=4;
        }
    }
    assert(frames==7 && !trace.orphans && !trace.mismatches);
    unsigned entered=0,left=0;
    for (unsigned i=0;i<trace.rxCount;++i) {
        const auto &r=trace.rx[i];
        if (r.operation!=op || r.channel!=target || (r.flags>>4)!=1) continue;
        assert(r.ring==2 && (r.flags&4) && r.dispatchUs>=r.atUs);
        entered+=r.stage==V::SwitchOut;
        left+=r.stage==V::SwitchBack;
    }
    assert(entered==1 && left==1);
    // Pass real exported layouts to the packaging parser to check C++ and Python enums, lengths and endianness.
    {
        printf("WA-SNAPSHOT visits ");
        auto p=reinterpret_cast<const uint8_t *>(&trace);
        for (unsigned i=0;i<sizeof trace;++i) printf("%02x",p[i]);
        for (const auto *report:{&s.owner.clockReport,&s.owner.monitorReport,&s.owner.stepReport,&s.owner.sequenceReport,&s.owner.evidenceReport}) {
            putchar(' ');
            for (auto value:*report) printf("%02x",value);
        }
        putchar(' ');
        p=reinterpret_cast<const uint8_t *>(&cost);
        for (unsigned i=0;i<sizeof cost;++i) printf("%02x",p[i]);
        puts("");
    }
    // Inject target frames after return. Reject and count rxWrongChannel.
    s.injectAt(makeRx(13),target);
    s.tick(3);
    assert(h.delivered.size()==2);
    s.e.observe();
    assert(s.owner.discovery.at(145)==1 && s.owner.discovery.at(146)==0);
    s.sleep();
}
#endif

// Change only hardware startup readings. WCL must learn identity via 49, join on notifications and complete DHCP.
static void restartBeforePublication() {
    struct Restarted : Mt7922Radio<> {
        Restarted() {
            firstCard=[](Card &c) { c.bar[0xe0010]=0; c.bar[0xe00f0]=3; c.bar[0xd4208]=5; };
        }
    };
    auto s=networkHost<Restarted>();
    s->connect();
    s->exercise();
#ifdef WA_EVENT_PROBE
    const auto boot=s->board.firstBoot;
    assert(boot.owner==2 && boot.fwState==3 && boot.revision==0x10 && boot.chip==0x7922);
    assert(!boot.initialMaster && boot.dmaFlags==5);
    assert(boot.sampleUs==0 && boot.giveUs==2000 && boot.takeUs==5000 && boot.resetUs==5000);
    assert(boot.resetDoneUs>=105000 && boot.checkedUs>boot.resetDoneUs && boot.resetState==1);
    assert(boot.masterUs>=boot.checkedUs && boot.dmaUs>=boot.masterUs && boot.romUs>boot.dmaUs);
    assert(boot.readyUs>=boot.romUs && boot.ready==3 && boot.attempts==1 && boot.polls==1);
    printf("WA-SNAPSHOT attach ");
    const auto *p=reinterpret_cast<const uint8_t *>(&boot);
    for (unsigned i=0;i<sizeof boot;++i) printf("%02x",p[i]);
    puts("");
#endif
    s->sleep();
    s->wake();
    s->connect();
    s->exercise();
    assert(s->attempts==2);
#ifdef WA_EVENT_PROBE
    assert(!memcmp(&s->board.firstBoot,&boot,sizeof boot));
#endif
    s->sleep();
}

int main() {
    using Backend=Mt7922Radio<>;
    {
        // Independent world fixture. Only passive reception on 149 until China domain allows active use.
        struct Cold : Backend {
            static const Region &world() {
                static constexpr Region data =
#include "region_00.inc"
                ;
                return data;
            }
            Cold() : Backend(world()) {}
        };
        auto s=networkHost<Cold>();
        const unsigned initial=s->access.domains;
        assert(!memcmp(s->access.domainCode,"00",2) && s->access.powerComplete);
        apple80211_country_code_data answer{};
        assert(!s->e.countryCode(&answer) && !memcmp(answer.cc,"XZ",3));
        const auto *choice=s->wcl.localeFromScan(answer.cc,{"CN","CN","CN","CN","CN","CN","CN","CN","CN"});
        assert(choice && !memcmp(choice,"CN",2));
        const char cn[]={choice[0],choice[1]}, jp[]={'J','P'};
        s->request([&] {
            assert(!s->e.setCountry(1,cn) && s->access.domains==initial);
            assert(!s->e.countryCode(&answer) && !memcmp(answer.cc,"XZ",3) && !s->countryEvents);
            assert(s->e.setCountry(1,jp)==kIOReturnBusy);
        });
        s->tick(2);
        assert(s->access.domains==initial+1 && !memcmp(s->access.domainCode,"CN",2));
        assert(s->access.powerComplete && s->access.powerChannels[149] && s->access.powerChannels[161]);
        assert(s->countryEvents==1 && !s->e.countryCode(&answer) && !memcmp(answer.cc,"CN",3));
#ifdef WA_VHT80
        assert(s->access.powerChannels[155]);
#endif
        s->request([&] { assert(!s->e.setCountry(1,jp)); });
        s->tick(2);
        assert(s->access.domains==initial+2 && !memcmp(s->access.domainCode,"JP",2));
        assert(s->access.powerComplete && s->access.powerChannels[36] && !s->access.powerChannels[149]);
        s->sleep();
    }
    boardReports();
    restartBeforePublication();
    sharedScenarios<Backend>();
#ifdef WA_AWDL
    directRebuild();
    crossband::scenarios();
    latency::returnMargin(149);
    latency::returnMargin(6);
    directFrameCutoff();
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    latency::sleepPeak();
    latency::scanChain();
    latency::homeEcho();
    latency::wakeBurst(false,true);
    latency::wakeBurst(false,true,true);
    latency::wakeBurst(false,false);
    latency::wakeBurst(true,true);
    receiveCalibration();
    directProbePublication();
    cancelledBeforeTune();
    linkedSwitchRxRace(149);
    linkedSwitchRxRace(6);
#endif
#ifdef WA_HT20
    {
        // Check grouping from CE scan commands received by MT7922. Revert to single-channel slices on traffic.
        struct DelayedReturn : AccessPoint {
            uint64_t delayNs=0;
            void command(Card &card,const uint8_t *p,unsigned n) override {
                const auto before=switches;
                AccessPoint::command(card,p,n);
                if (switches!=before) {
                    timer+=delayNs;
                    delayNs=0;
                }
            }
        };
        auto test=networkHost<Mt7922Radio<DelayedReturn>>();
        auto &s=*test;
        auto &ap=s.access;
        s.connect();
        const auto until=[&](auto done) {
            for (unsigned i=0;i<200 && !done();++i) s.tick();
            assert(linkUp && done());
        };
        auto searches=ap.searches,wakes=ap.wakeFrames;
        auto part=[&](uint8_t first,uint8_t second=0) {
            s.holdScan();
            until([&]{return ap.searches>searches;});
            ++searches;
            assert(ap.searches==searches && ap.scanCount==1+bool(second) &&
                   ap.firstChannel==first && ap.secondChannel==second);
            s.finishScan();
            until([&]{return ap.wakeFrames>wakes;});
            ++wakes;
        };
        s.requestScan({1,6,11,36,40,44,52,56,60});
        // 441 requests 110 ms passive dwell with a 110 ms slice budget. Two DFS channels cannot share a trip.
        part(1); part(6,11); part(36,40); part(44); part(52); part(56); part(60);
        assert(s.scanStatus.size()==1 && !s.scanStatus.back());
        for (bool upload:{false,true}) {
            s.requestScan({1,6,11,36,40,44,48});
            part(1); part(6,11);
            if (upload) s.queuePacket(echo(s.localMac,false));
            else s.receive(echo(s.localMac,true));
            part(36); part(40); part(44); part(48);
            assert(!s.scanStatus.back());
        }
        s.requestScan({1,6,11,36,40});
        part(1);
        s.holdScan();
        until([&]{return ap.searches>searches;});
        assert(ap.scanCount==2);
        ++searches;
        timer+=401000000;
        until([&]{return s.scanStatus.size()==4;});
        s.finishScan();
        until([&]{return ap.wakeFrames>wakes;});
        ++wakes;
        s.requestScan({1,6,11});
        part(1); part(6); part(11);
        assert(s.scanStatus.size()==5 && !s.scanStatus.back());
        s.sleep();
        s.wake();
        s.connect();
        searches=ap.searches;
        wakes=ap.wakeFrames;
        s.requestScan({1,6,11});
        part(1); part(6,11);
        assert(s.scanStatus.size()==6 && !s.scanStatus.back());
        // Only synchronous return crosses 400 ms. Completion and RX drain fit the budget.
        // Keep existing results valid but stop merging later commands until reassociation.
        s.requestScan({1,6,11,36,40});
        part(1);
        s.holdScan();
        until([&]{return ap.searches>searches;});
        ++searches;
        assert(ap.scanCount==2 && ap.firstChannel==6 && ap.secondChannel==11);
        timer+=362000000;
        ap.delayNs=42000000;
        s.finishScan();
        until([&]{return ap.wakeFrames>wakes;});
        ++wakes;
        assert(!ap.delayNs && s.scanStatus.size()==6);
        part(36); part(40);
        assert(s.scanStatus.size()==7 && !s.scanStatus.back());
        s.requestScan({1,6,11});
        part(1); part(6); part(11);
        assert(s.scanStatus.size()==8 && !s.scanStatus.back());
        s.sleep();
        s.wake();
        s.connect();
        searches=ap.searches;
        wakes=ap.wakeFrames;
        auto scanWith=[&](uint8_t away,uint8_t dwell) {
            apple80211ScanRequest r{};
            assert(s.wcl.makeScan(r,{1,6,11},1,true));
            r.data[8]=away;
            r.data[0x48]=dwell;
            s.request([&]{
                const uint32_t value[2]={39,77};
                assert(!s.e.configureScan(value,sizeof value));
                assert(!s.e.scan(&r));
                const uint32_t later[2]={110,1};
                assert(!s.e.configureScan(later,sizeof later));
            });
        };
        scanWith(0,20);
        part(1); part(6); part(11); // An accepted scan ignores subsequent 446.
        scanWith(40,20);
        part(1); part(6,11);
        scanWith(40,21);
        part(1); part(6); part(11);
        assert(s.scanStatus.size()==11 && !s.scanStatus.back());
        s.sleep();
        puts("MT7922 passed first slice, band switch, active and passive scans, single-channel fallback under traffic in both directions and connection isolation after timeout");
    }
#endif
#ifdef WA_RADIO_PROBE
    {
        // Check backend hardware slice timestamps separately. lateFirstSlice covers shared behavior.
        auto scenario=networkHost<Backend>();
        auto &s=*scenario;
        auto &ap=s.access;
        ap.channel=1;
        s.connect();
        auto until=[&](auto done) {
            for (unsigned i=0;i<100 && !done();++i) s.tick();
            assert(done() && linkUp);
        };
        auto beacons=[&] {
            s.e.observe();
            unsigned count=0;
            for (auto &b:s.board.observation.bins) count+=b.beacons;
            return count;
        };
        const auto initial=beacons();
        // 6 GHz also has primary 1. Even a matching BSSID cannot supply home TIM there.
        s.inject6(ap.advertisement(),1);
        s.tick();
        assert(beacons()==initial);
        s.injectFrame(ap.advertisement());
        s.tick();
        assert(beacons()==initial+1);
        auto searches=ap.searches;
        s.holdScan();
        s.requestScan({1,161});
        until([&]{return ap.searches>searches;});
        timer+=401000000;
        until([&]{return !s.scanStatus.empty();});
        s.e.observe();
        const auto &r=s.board.observation;
        assert(r.version==5 && r.generation==s.publication && r.link==1 && r.home==1);
        assert(r.first.initialHomeUs && r.first.waitUs>=r.first.initialHomeUs && r.first.waitUs<=201000);
        assert(r.first.ageUs>=r.first.waitUs);
        assert(r.expired.flags==257 && r.expired.terminalUs>=400000 && !r.expired.eventUs);
        assert(r.expired.checked && !r.expired.eventRank && !r.expired.ready4);
        timer+=35000000;
        s.finishScan();
        until([&]{return ap.wakeFrames==1;});
        s.tick(15);
        s.transmit(echo(s.localMac,false));
        s.receive(gatewayReply(ap));
        s.requestScan({161});
        until([&]{return s.scanStatus.size()==2 && ap.wakeFrames==2;});
        s.tick(12);
        s.e.observe();
        const auto &f=r.first;
        assert(f.serial==1 && r.expired.serial==1 && f.flags==383 && f.channel==1 &&
               f.sentUs<=f.terminalUs && f.terminalUs<f.eventUs && f.eventUs+9000<=f.drainUs &&
               f.drainUs<=f.homeUs && f.homeUs<=f.wakeUs && f.wakeUs<=f.ackUs);
        assert(r.recent.serial==2 && r.recent.channel==161 && r.recent.flags==127);
        assert(!r.recent.initialHomeUs && !r.recent.waitUs);
        assert(f.pmPaired && f.pmCount==3 && !f.pmStatus);
        assert(f.eventLane==4 && f.eventRank>f.ready4 && f.checkedUs>=f.terminalUs);
        unsigned starts=0,homes=0,delivered=0,wakes=0,edges=0,rx4=0,rx2=0;
        for (auto &slot:r.bins) {
            starts+=slot.starts;
            homes+=slot.homes;
            delivered+=slot.accepted;
            wakes+=slot.pmOk;
            edges+=slot.edgePolls;
            rx4+=slot.rx4;
            rx2+=slot.rx2;
        }
        assert(starts==2 && homes==2 && delivered && wakes==2);
        assert(edges && rx4 && rx2);
        sample(s,"late");
        s.sleep();
    }
#endif
    {
        auto scenario=networkHost<Backend>(false,true);
        auto &s=*scenario;
        s.connect();
        s.tick(2);
        auto &card=s.f.card;
        const auto count=s.bsd.delivered;
        auto frame=data(wlan::ap,s.localMac,false,false);
        frame.insert(frame.end(),{0,1,2,3});
        // Exclude first ROM MSI from runtime wake counts. Preserve status bits not enabled by this driver.
        assert(card.bound && card.bar[0x10188] && card.bar[0xd4204]==0x400005);
        card.bar[0xd4200]|=1u<<29;
        bool injected=false;
        card.onRearm=[&]{
            if (!injected) {
                injected=true;
                card.loseEdge=true;
                s.injectFrame(frame);
                card.loseEdge=false;
            }
        };
        const auto edges=card.runtimeEdges;
        s.tick();
        card.onRearm={};
        assert(injected && edges==card.runtimeEdges && task.deadline==timer);
        s.tick();
        assert(s.bsd.delivered==count+1 && (card.bar[0xd4200]&(1u<<29)));
        assert(card.bar[0xd4204]==0x400005);
        s.observe();
        const auto &rx=s.board.hardware.runtime;
        assert(rx.active && rx.edges==card.runtimeEdges && rx.again && (rx.causes&4));
        // Count immediate continuation after reenable separately from timed polling without interrupts.
        const auto noEdge=rx.withoutEdge;
        card.loseEdge=true;
        s.injectFrame(frame);
        card.loseEdge=false;
        assert(task.deadline>timer);
        s.tick();
        s.observe();
        assert(rx.withoutEdge==noEdge+1 && s.bsd.delivered==count+2);
        // If the cause vanishes before callback, avoid continuous queue rechecks.
        const auto empty=rx.spurious;
        card.receiveEvent(4);
        card.bar[0xd4200]&=~0x400000u;
        assert(task.deadline==timer);
        s.tick();
        s.observe();
        assert(rx.spurious==empty+1 && task.deadline>=timer+8000000);
        assert(s.bsd.delivered==count+2);
        s.sleep();
        assert(!s.board.hardware.runtime.active && s.board.hardware.runtime.edges==card.runtimeEdges);
        assert(!card.bound && !card.bar[0xd4204] && !card.bar[0x10188]);
    }
    // On interrupt reenable write or readback failure, never spin or hand off an invalid mask.
    for (bool write:{false,true}) {
        auto scenario=networkHost<Backend>(false,true);
        auto &s=*scenario;
        s.connect();
        s.tick(2);
        const auto boots=s.attempts;
        auto &bus=s.f;
        assert(bus.card.bar[0xd4204]==0x400005);
        if (write) bus.failMaskOnce=true;
        else {
            bus.injectAt=0xd4204;
            bus.samples=0;
            bus.injectSample=2;
            bus.replacement=0;
        }
        s.tick();
        assert(!s.io.runtime && !s.blocked && !linkUp && !s.strayEdge());
        assert(!bus.card.bound && !bus.card.bar[0xd4204] && !bus.card.bar[0x10188]);
        s.tick(2);
        assert(s.attempts==boots+1 && s.io.runtime && !s.e.menu.current());
        s.connect();
        s.transmit(echo(s.localMac,false));
        s.sleep();
    }
    desktopScenarios<Backend>(countedNetwork<Desktop<Backend>>);
    recovery<Backend>([](auto &s,RecoveryPoint stage) {
        const auto &state=s.metrics;
        switch (stage) {
        case RecoveryPoint::Linked: sample(s,"linked"); break;
        case RecoveryPoint::Sleep: sample(s,"sleep"); break;
        case RecoveryPoint::Off: sample(s,"off"); break;
        case RecoveryPoint::BootFailure:
            assert(state.faultBoot==4 && !strcmp(s.board.faultResult,"msi-missing"));
            break;
        case RecoveryPoint::Lost:
            assert(state.faultBoot==s.attempts);
            break;
        case RecoveryPoint::Restarted:
            assert(state.online && state.faultBoot+1==s.attempts &&
                   !strcmp(s.board.faultResult,"runtime-not-ready"));
            break;
        }
    });
#ifdef WA_AWDL
    return discovery_tests::phone::result();
#endif
}
