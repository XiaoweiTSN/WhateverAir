#pragma once
#include "direct_visits.hpp"
#include "aggregation.hpp"
#ifdef WA_EVENT_PROBE
#include "timing.hpp"
#endif

namespace discovery_tests::phone {

// Merge driver work, completion interrupts and external input by absolute monotonic time. When RF is unready,
// the phone still sends. Drop the frame without waiting for 41 or compensating next slot.
template<class S,class After> void advance(S &s,uint64_t us,After after) {
    for (unsigned count=0;;++count) {
        assert(count<10000 && task.deadline);
        const auto edge=s.deviceEvent();
        if (edge && edge<=us && edge*1000<=task.deadline) {
            if (edge*1000>timer) timer=edge*1000;
            s.earlyHint();
        }
        if (task.deadline>us*1000 || timer>us*1000) break;
        s.tick();
        after();
    }
    if (timer<us*1000) timer=us*1000;
}
template<class S> void advance(S &s,uint64_t us) { advance(s,us,[]{}); }

// Judge only 41/43 and phone receipts. Use the wrapping low word in 43 for grant expiry
// independently of callback time. Adjacent windows must close before reopening without exact timestamp equality.
struct Receipt {
    struct Start { uint32_t number,flags; uint64_t at; };
    struct End { uint32_t until; uint64_t at; };
    std::vector<Start> opens;
    std::vector<End> closes;
    std::vector<Handset::Delivery> frames;
    bool complete(uint16_t first,unsigned expected) const {
        if (opens.size()!=expected) return false;
        for (unsigned i=0;i<expected;++i)
            if (opens[i].number!=uint16_t(first+4*i)) return false;
        return true;
    }
    bool pairs() const {
        if (opens.size()!=closes.size()) return false;
        for (unsigned i=0;i<opens.size();++i) {
            if (int32_t(closes[i].until-uint32_t(opens[i].at))<=0 ||
                int32_t(uint32_t(closes[i].at)-closes[i].until)<0 ||
                (i && closes[i-1].at>opens[i].at)) return false;
        }
        return true;
    }
    bool within(uint64_t until) const {
        for (const auto &v:closes) if (int32_t(v.until-uint32_t(until))>0) return false;
        for (const auto &p:frames) if (p.at>=until) return false;
        return true;
    }
    bool delivered(const std::deque<Skywalk::Packet> &expected) const {
        if (frames.size()!=expected.size()) return false;
        for (unsigned i=0;i<frames.size();++i) {
            const auto &p=expected[i];
            const auto air=frames[i].at;
            if (!p.submitted || !p.completed || !p.disposed || !p.success || p.bytes!=frames[i].packet ||
                air<p.queuedAt/1000 || air>p.completedAt/1000) return false;
        }
        return true;
    }
    unsigned inOwnSlot(uint16_t first,uint64_t start) const {
        unsigned matched=0;
        for (const auto &p:frames) {
            const auto id=p.packet.at(61);
            // Check phone reception on its own clock even if the Mac treats a late announcement as a new anchor.
            if (!id || p.at<start || (p.at-start)/slotUs!=unsigned(id-1)) continue;
            for (unsigned i=0;i<closes.size() && i<opens.size();++i)
                if (opens[i].number==uint16_t(first+4*(id-1)) && p.at>=opens[i].at &&
                    int32_t(uint32_t(p.at)-closes[i].until)<0) { ++matched; break; }
        }
        return matched;
    }
    bool inWindow() const {
        if (!pairs()) return false;
        for (const auto &p:frames) {
            unsigned i=0;
            while (i<opens.size() && int32_t(uint32_t(p.at)-closes[i].until)>=0) ++i;
            if (i==opens.size() || p.at<opens[i].at) return false;
            const auto flags=opens[i].flags;
            if ((flags&0x2018)!=16 || !(flags&0x400) || p.channel!=spec(149,128)) return false;
        }
        return true;
    }
};

template<class Backend> struct Replay {
    decltype(networkHost<Backend>()) host=networkHost<Backend>();
    NetworkTask<Backend> &s=*host;
    Skywalk a{s.e};
    Handset phone{a.other,reinterpret_cast<const uint8_t *>(a.bssid)+4};
    uint64_t start=0;
    uint16_t base;
    std::deque<Skywalk::Packet> tx;
    size_t offered=0,apAction=0;
    unsigned heard=0;
    explicit Replay(uint16_t first,bool linked=true,const uint8_t (&prior)[16]=cached143) : base(first) {
        s.continuousRadio();
        s.access.advertisedHt=s.access.acceptedHt=he80(161,155);
        s.access.advertisedQos=s.access.acceptedQos=wmmParams();
        if (linked) {
            s.connect();
            advance(s,timer/1000+250000);
            s.announce();
        }
        a.setup(s,linked,false);
        s.request([&]{ a.automatic(s.e,0); });
        appleSlots(s,a,{161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161});
        // 143 came from an earlier announcement. Learn live TLV 18 separately while keeping the sparse cached request.
        advance(s,timer/1000+(linked ? 3000 : slotUs+3000));
        assert(s.listeningOn().primary==161);
        a.expectedChannel=161;
        a.advertise(s,true,prior);
        Skywalk::Packet flow{a.ethernet(true)};
        s.request([&]{ assert(a.createFlow(flow)); });
        advance(s,timer/1000+8000);
        assert(a.cached && !a.waiting && !memcmp(a.current.requested,prior,16));
        s.access.handset=[this](ChannelSpec rf,const uint8_t *p,unsigned n) {
            return phone.receive(timer/1000,rf,p,n);
        };
    }
    ~Replay() {
        assert(!a.wrongState && (!s.access.joins || linkUp));
        a.activate(s,false);
        advance(s,timer/1000+10000);
        assert(!a.open && a.windows.size()==a.ends.size());
        s.sleep();
        s.access.handset={};
    }
    // Skywalk holds packets awaiting 41. Pull only when permitted. Distinguish late delivery from loss.
    void pull() {
        if (!a.open || offered==tx.size()) return;
        s.request([&] {
            while (offered<tx.size() && a.pullCurrent(&tx[offered])) ++offered;
        });
    }
    void at(uint64_t us) {
        advance(s,us,[&] {
            // Reply only to STA ADDBA actually received at the AP to avoid pending negotiations in the next span.
            auto &ap=s.access;
            while (apAction<ap.actions.size()) {
                const auto &req=ap.actions[apAction++];
                if (req.size()!=33 || req[24]!=3 || req[25]!=0) continue;
                const auto params=unsigned(req[27])+(unsigned(req[28])<<8);
                s.injectFrame(blockAction(ap.address,req.data()+10,1,(params>>2)&15,req[26],params>>6,0));
            }
            pull();
        });
    }
    void now() { at(timer/1000); }
    void announce(uint64_t us,const Sample *record=nullptr) {
        assert(us>=timer/1000);
        const auto frame=phone.emit(us,record);
        at(us);
        const auto rf=phone.channel(us);
        if (!rf.primary || us<timer/1000 || s.listeningOn()!=rf) return;
        ++heard;
        a.expectedChannel=rf.primary;
        s.injectTimed(frame,rf.primary,us);
        now();
    }
    // The phone announces the root on the preceding 161 slot. Derive 229/134/155 from real received frames.
    void anchor(unsigned previous=1,unsigned elapsed=29*tu,const Sample *record=nullptr) {
        phone.clock={timer/1000-elapsed,uint16_t(base-previous*4)};
        start=phone.clock.epoch+previous*slotUs;
        const auto old=a.heard.size();
        if (record) assert(!record->us && phone.clock.counter(timer/1000)==record->counter &&
                           phone.clock.down(timer/1000)==record->down);
        announce(timer/1000,record);
        assert(a.heard.size()==old+1 && a.current.measured);
        a.elect(s,1,a.current.fw);
        now();
        assert(!s.departures());
    }
    void plan(const uint8_t (&slots)[16],int narrow=-1) {
        for (unsigned i=0;i<16;++i) a.slot(i,slots[i]);
        if (narrow>=0) a.sequence[5+3*narrow]|=0x10002u;
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
        now();
    }
    // Submit traffic at fixed independent times per slot. Dequeue only after 41 and with peer overlap.
    void send(uint64_t us,unsigned id) {
        at(us);
        tx.push_back({a.ethernet(true,false,64)});
        // ICMPv6 Echo sequence low byte and final payload byte share parity. Opposite increments preserve checksum.
        auto &v=tx.back().bytes;
        assert(!v[61] && id && id<=v.back());
        v[61]=uint8_t(id);
        v.back()-=uint8_t(id);
        pull();
        now();
    }
    Receipt finish(const char *name,unsigned count,unsigned skip=0) {
        assert(tx.size()==count);
        const auto end=start+(skip+count)*slotUs;
        at(end-1);
        const auto trips=s.departures();
        at(end+4000);
        Receipt events;
        for (size_t i=0;i<a.windows.size();++i) {
            const auto &w=a.windows[i];
            const auto posted=a.received41[i];
            if (posted<start || posted>=end || w.channel!=149) continue;
            events.opens.push_back({w.number,w.flags,posted});
            if (i<a.ends.size()) events.closes.push_back({a.ends[i],a.received43[i]});
        }
        for (const auto &p:phone.received) {
            // A missed sixth packet may go out on 161 later. Exclude it from both 149 throughput and overrun counts.
            if (p.at>=end && p.channel.primary==161) {
                assert(a.open && a.windows.back().channel==161 && a.received41.back()<=p.at);
                std::fprintf(stderr,"DETAIL %s deferred id=%u channel=161 after=%llu\n",
                             name,p.packet.at(61),(unsigned long long)(p.at-end));
            } else events.frames.push_back(p);
        }
        const auto first=uint16_t(base+4*skip);
        const auto timely=events.inOwnSlot(first,start+skip*slotUs);
        std::fprintf(stderr,"CASE %s  41=%zu 43=%zu trips=%u MI=%u/%u payload=%zu/%u timely=%u ids=",name,
                     events.opens.size(),events.closes.size(),trips,heard,phone.emitted,
                     events.frames.size(),count,timely);
        for (const auto &p:events.frames) std::fprintf(stderr,"%u",p.packet.at(61));
        std::fprintf(stderr,"\n");
        for (const auto &p:events.frames) {
            const auto id=p.packet.at(61);
            const auto firstUs=start+(skip+id-1)*slotUs;
            if (p.at<firstUs || p.at>=firstUs+slotUs)
                std::fprintf(stderr,"DETAIL %s id=%u airOffset=%lld\n",name,id,(long long)p.at-(long long)firstUs);
        }
        check(events.complete(first,count) && events.pairs(),name,"41/43 pair in each slot");
        check(trips==1,name,"One physical visit");
        if (s.departures()==1)
            check(s.listeningOn().primary!=149,name,"No extension at the end of the span");
        check(events.within(end),name,"Original grant deadline");
        check(events.inWindow(),name,"Transmission before 41, after 43 or on the wrong channel geometry");
        check(!phone.missed && events.delivered(tx),name,"Complete in-order delivery and ACKs within the original span");
        check(timely==count,name,"Each sequence number arrives in its own slot");
        return events;
    }
};

// Mutate only observation copies. Challenge each criterion on a passing sample without changing driver state.
inline void rejectCorruption(const Receipt &ok,const std::deque<Skywalk::Packet> &packets,
                             uint16_t first,uint64_t end) {
    assert(ok.complete(first,6) && ok.pairs() && ok.delivered(packets) &&
           ok.inWindow() && ok.within(end));
    auto bad=ok;
    bad.opens.erase(bad.opens.begin()+2);
    assert(!bad.complete(first,6));
    bad=ok;
    bad.frames.erase(bad.frames.begin()+2);
    assert(!bad.delivered(packets));
    // Use the actual returned deadline. Late tuning cannot restart a full slot.
    bad=ok;
    const auto until=ok.closes.back().until;
    bad.closes.back().until=until+slotUs;
    assert(!bad.within(end));
    bad=ok;
    bad.opens[2].flags=0x12;
    assert(!bad.inWindow());
    bad=ok;
    bad.closes.insert(bad.closes.begin(),{uint32_t(ok.opens.front().at-1),ok.opens.front().at-1});
    assert(!bad.pairs());
    std::fprintf(stderr,"OK 5/5 rejected missing 41, missing packet, grant overrun, wrong width and orphan 43\n");
}

template<class Backend> void six() {
    enum class Input { Clean, Plus, Quantised, Mixed, Series, Both };
    for (auto input:{Input::Clean,Input::Plus,Input::Quantised,Input::Mixed,Input::Series,Input::Both}) {
        Replay<Backend> r(9728);
        r.anchor(1,(64-plus[0].down)*tu,plus);
        r.plan(full);
        const auto initial=r.start-plus[0].down*tu;
        for (unsigned i=0;i<6;++i) {
            const auto t=r.start+i*slotUs;
            if (input==Input::Both && !i) {
                const Sample offset{0,uint16_t(r.base+1),minus[0].down};
                r.announce(t+(64-offset.down)*tu,&offset);
            }
            if (input==Input::Series) {
                // Replay only recorded MIs. Other cases cover an independent MI per slot.
                if (!(i&1)) {
                    const auto &p=plus[1+i/2];
                    r.announce(initial+p.us,&p);
                }
            } else if (!i && (input==Input::Plus || input==Input::Mixed || input==Input::Both)) {
                r.announce(initial+plus[1].us,plus+1);
            } else if (input==Input::Both && i==2) {
                // Combine positive and negative offsets. Shift only #1955's window number, keeping down and spacing from #1954.
                const Sample negative{minus[1].us,uint16_t(r.base+4*i+1),minus[1].down};
                r.announce(r.start+(64-minus[0].down)*tu+negative.us,&negative);
            } else if (input==Input::Quantised || input==Input::Mixed) {
                r.announce(t+25*tu+101*i);
            }
            if (input==Input::Series && i==3) {
                // #1332 delays the next slot. Sample silence and physical residence separately between 43 and 41.
                const auto prior=initial+plus[1].us+plus[1].down*tu+2*slotUs;
                const auto next=initial+plus[2].us+plus[2].down*tu;
                assert(next>prior);
                r.at(prior+(next-prior)/2);
                check(!r.a.open && r.a.ends.back()==uint32_t(prior) && r.s.listeningOn()==spec(149,128),
                      "A-gap","Stay silent on channel after closing the old window until the next boundary");
            }
            r.send(t+(input==Input::Series ? 40000 : 34000),i+1);
        }
        const char *names[]={"A-control","A+161","A-TU","A-mixed","A-1330","A-both"};
        const auto record=r.finish(names[unsigned(input)],6);
        if (input==Input::Clean) {
            rejectCorruption(record,r.tx,r.base,r.start+6*slotUs);
#ifdef WA_EVENT_PROBE
            // Check late first openings using copies of published records. Never feed them back to the driver.
            r.s.e.observe();
            auto log=readProbe<ClockTrace>(r.s.owner.clockReport,r.s.owner.discovery[1]);
            unsigned continued;
            assert(countVisits(log,continued)==1 && continued==5);
            for (unsigned i=0;i<log.slots;++i) {
                auto &v=log.slot[i];
                if (!(v.flags&ClockTrace::Granted)) continue;
                v.flags&=~(ClockTrace::Posted|ClockTrace::Ended|ClockTrace::Open);
                v.calls=v.call41=v.done41=v.call43=v.done43=v.posted=v.ended=v.opened=0;
            }
            assert(countVisits(log,continued)==1 && continued==4);
#endif
        }
    }
    // Keep original window numbers, spacing and five-slot table for second-half MIs #1954 and #1955.
    Replay<Backend> r(13604);
    r.anchor(2);
    r.at(r.start-4000);
    r.plan(full);
    const auto first=r.start+slotUs+(64-minus[0].down)*tu;
    for (unsigned i=0;i<5;++i) {
        if (i==1) r.announce(first,minus);
        if (i==3) r.announce(first+minus[1].us,minus+1);
        r.send(r.start+i*slotUs+34000,i+1);
    }
    r.finish("A-448",5);
}

template<class Backend> void landing(bool pm,bool sparse=false) {
    Replay<Backend> r(4644);
    auto &s=r.s;
    constexpr auto elapsed=(64-before717[0].down)*tu;
    r.anchor(2,elapsed,before717);
    // Replay only eligibility time independently of the previous return. Leave 4644 empty to avoid opening 161
    // and then expecting 149 in that slot (covered by alreadyOpen). Preserve previous 41 history.
    r.plan({});
    if (sparse) {
        memcpy(r.phone.wire,sparse717,16);
        for (unsigned i=0;i<16;++i) if (!sparse717[i]) r.phone.op[i]=0;
        r.announce(r.phone.clock.epoch+elapsed+before717[1].us,before717+1);
        assert(r.heard==1 && r.phone.emitted==2);
    }
    if (pm) s.hostVisitPower();
    const auto boundary=r.start+slotUs;
    const auto request=boundary-left717;
    r.at(request);
    assert(!r.a.open && !s.departures() && !r.a.windows.empty());
    const auto posted=r.a.windows.size();
    assert(r.a.received43.size()==posted);
    // The first case specifies only submission-to-ready delay. Firmware-managed backends may omit host PM.
    // The second case puts the same delay on departure acknowledgment alone.
    const auto latency=prepare717+switch717;
    if (pm) s.holdNext();
    s.delayTune(pm ? 0 : latency);
    r.plan(sparse ? sparse717 : full);
    if (pm) {
        r.at(request+latency);
        assert(!s.departures() && s.access.asleep);
        s.receipt(true);
        s.earlyHint();
    }
    r.at(boundary+1000);
    assert(s.landedUs==boundary+96);
    for (const auto &w:r.a.windows) assert(w.number!=r.base);
    assert(r.a.received43.size()==posted);
    std::fprintf(stderr,"DETAIL landing pm=%d delta=%lld trips=%u\n",pm,
                 (long long)s.landedUs-(long long)boundary,s.departures());
    const unsigned count=sparse ? 1 : 4;
    for (unsigned i=0;i<count;++i) r.send(boundary+i*slotUs+32000,i+1);
    const auto name=sparse ? "B-717-short" : pm ? "B-PM" : "B-717";
    const auto posts=r.finish(name,count,1);
    if (!posts.opens.empty()) {
        const auto &first=posts.opens.front();
        std::fprintf(stderr,"DETAIL %s first=%u offset=%lld\n",name,first.number,
                     (long long)first.at-(long long)boundary);
        check(first.number==uint16_t(r.base+4) && first.at>=boundary+96 &&
              first.at<=boundary+32000,name,"First packet must follow 41 in the second slot of the same visit");
    }
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto trace=readProbe<ClockTrace>(s.owner.clockReport,s.owner.discovery[1]);
    unsigned continued;
    const auto visits=countVisits(trace,continued);
    assert(visits && continued==s.owner.discovery.at(2+wa::tahoe::DiscoveryProbe::ContinuedWindows));
#endif
}

template<class Backend> void alreadyOpen(const Refresh &event) {
    Replay<Backend> r(event.number);
    auto &a=r.a;
    r.anchor();
    r.s.request([&]{ a.automatic(r.s.e,1u); });
    r.at(r.start+event.offset);
    assert(a.open && a.windows.back().number==event.number && a.windows.back().channel==161);
    const auto first=a.received41.size();
    r.plan(full);
    r.at(r.start+slotUs-1000);
    std::fprintf(stderr,"DETAIL repeat AW=%u trips=%u\n",event.number,r.s.departures());
    assert(a.received41.size()==first);
    check(!r.s.departures(),"B-same","No empty retune after opening the same slot number on 161");
    r.send(r.start+slotUs+30000,1);
    r.at(r.start+2*slotUs-1);
    check(a.windows.size()==first+1 && a.windows.back().number==uint16_t(event.number+4) &&
          r.phone.received.size()==1 && r.tx.back().success,"B-next","Resume service in the next eligible 149 slot");
}

// Cross-tree control from e2528ca8f823. Virtual phone and Mac start 9984 AW apart.
// 129 changed between MIs. Schedule the update in the idle gap without inferring call time from 41.
template<class Backend> void differentTrees() {
    Replay<Backend> r(9984,true,prior143);
    const auto t=r.a.localTree.epoch;
    r.phone.clock={t,r.base};
    r.plan(busy);
    const auto first=t+2*slotUs+(64-differentRoot[0].down)*tu;
    for (unsigned i=0;i<4;++i) {
        const auto &p=differentRoot[i];
        if (i==1 || i==3) {
            r.at(t+(i==1 ? 6 : 20)*slotUs);
            r.plan(i==1 ? middle : full);
        }
        r.announce(first+p.us,&p);
        if (i==0 || i==3) r.send(first+p.us+8000,i+1);
    }
    r.at(first+differentRoot[3].us+slotUs);
    assert(r.phone.emitted==4 && r.heard>=2 && r.a.heard.size()>=3);
    for (const auto &w:r.a.windows) assert(w.root==r.a.mine && w.number<r.base);
    assert(!r.phone.missed && r.tx.size()==2 && r.phone.received.size()==2);
    for (unsigned i=0;i<2;++i) {
        const auto &packet=r.tx[i];
        const auto &air=r.phone.received[i];
        assert(packet.disposed && packet.success && packet.bytes==air.packet);
        assert(air.channel==r.phone.channel(air.at));
    }
    std::fprintf(stderr,"OK Retained local root across trees, MI=%u/%u, both packets delivered on the phone's actual channel\n",
                 r.heard,r.phone.emitted);
}

template<class Backend> void replan() {
    for (unsigned mode=0;mode<3;++mode) {
        Replay<Backend> r(9728);
        r.anchor();
        r.plan(mode==1 ? busy : full);
        const unsigned count=mode ? 4 : 6;
        for (unsigned i=0;i<count;++i) {
            r.send(r.start+i*slotUs+24000,i+1);
            if (i==0) {
                if (!mode) {
                    uint8_t changed[16];
                    memcpy(changed,full,16);
                    changed[13]=161;
                    r.plan(changed);
                } else r.plan(mode==1 ? middle : busy);
            }
            if (mode==1 && i==1) r.plan(full);
        }
        const auto name=!mode ? "C-unrelated" : mode==1 ? "C-grow" : "C-shrink";
        r.finish(name,count);
        if (mode==2) assert(!r.a.open || r.a.windows.back().channel==161);
    }
}

// Separate immediate revocation and next-slot change. Both invalidate old channel or width usage in that slot.
enum class Cut { Here, Width, Next, Narrow, Gone, Refused, NoGrant };
template<class Backend> void cutoff(Cut cut) {
    Replay<Backend> r(9728);
    auto &s=r.s;
    auto &a=r.a;
    r.anchor();
    if (cut==Cut::NoGrant) {
        const uint8_t one[16]={149};
        s.delayTune(slotUs+2000);
        const auto n=a.windows.size();
        r.plan(one);
        r.at(r.start+slotUs+30000);
        assert(s.switchAt>r.start+slotUs); // A real request went out, but even earliest arrival misses the full grant.
        assert(a.windows.size()==n && a.received43.size()==n && !s.access.asleep);
        return;
    }
    if (cut==Cut::Refused) a.refuse=true;
    r.plan(full);
    r.at(r.start+18000);
    if (cut==Cut::Refused) {
        assert(a.lost==1 && !a.open);
        const auto n=a.windows.size();
        r.at(r.start+slotUs+20000);
        // Rejected 41 has no 43. Distinguish any new visit in the next slot.
        assert(a.received43.size()==n && (a.windows.size()==n || s.departures()>1));
        for (const auto &w:a.windows) assert(w.channel!=149 || w.number!=r.base);
        assert(!a.wrongState);
        return;
    }
    assert(a.open && a.windows.back().channel==149);
    r.send(r.start+18000,1);
    r.at(r.start+26000);
    assert(r.tx.front().success && r.phone.received.size()==1);
    const auto n=a.windows.size();
    if (cut==Cut::Gone) {
        assert(a.requestPeer(s,2));
    } else {
        const int slot=cut==Cut::Here || cut==Cut::Width ? 0 : 1;
        uint8_t changed[16];
        memcpy(changed,full,16);
        if (cut==Cut::Here || cut==Cut::Next) changed[slot]=6;
        r.plan(changed,cut==Cut::Width || cut==Cut::Narrow ? slot : -1);
    }
    const bool immediate=cut==Cut::Here || cut==Cut::Width;
    if (cut==Cut::Gone) {
        r.at(r.start+32000);
        assert(!a.cached && !a.notifications.empty() && a.notifications.back()==3);
        // 143 revokes unicast while 129 retains the slot. A test packet after 51/3 cannot report false success.
        r.send(r.start+32000,2);
        assert(a.open && a.ends.size()==n-1);
    }
    r.at(r.start+(immediate ? 32000 : slotUs+3000));
    assert(a.ends.size()>=n);
    if (cut==Cut::Gone) {
        assert(!a.open && a.windows.size()==n && a.ends.size()==n);
        assert(a.received43.at(n-1)>=r.start+slotUs && s.listeningOn().primary==161 && !s.access.asleep);
        assert(!r.tx.back().success && !r.phone.missed && r.phone.received.size()==1);
        std::fprintf(stderr,"DETAIL C-gone 143@26000, 51<=32000, 43@%llu, frames=%zu\n",
                     (unsigned long long)(a.received43.at(n-1)-r.start),r.phone.received.size());
    }
    // Old permission expires here. Allow draining or a distinct grant for the next slot.
    if (a.windows.size()>n) assert(!immediate && s.departures()>1);
    if (cut==Cut::Width || cut==Cut::Narrow) {
        // Narrow the phone's listening band too. Neither TX nor ACK may rely on the old 80 MHz grant.
        const auto i=unsigned(!immediate);
        r.phone.op[i]=124;
        r.send(r.start+i*slotUs+35000,2);
        r.at(r.start+i*slotUs+41000);
        assert(!r.phone.missed);
        if (r.tx.back().success) {
            // Allow TX on a new narrower grant if ready next slot.
            assert(!immediate && s.departures()>1 && a.windows.size()>n &&
                   (a.windows.back().flags&0x406)==2 && r.phone.received.size()==2 &&
                   r.phone.received.back().packet==r.tx.back().bytes);
            return;
        }
    }
    assert(r.phone.received.size()==1);
}

// Multiple frames confirm the new phase. Once the phone leaves, old phase cannot justify an empty window.
template<class Backend> void realShift() {
    Replay<Backend> r(9728);
    r.anchor();
    r.plan(full);
    const auto t=r.start;
    r.send(t+15000,1);
    r.at(t+18000);
    assert(r.tx.back().success && r.a.open);
    const auto n=r.a.windows.size();
    r.phone.wire[1]=161;
    r.phone.clock.epoch-=20*tu;
    r.announce(t+22*tu);
    r.announce(t+34*tu);
    assert(r.heard==3);
    r.at(t+56*tu);
    assert(!r.a.open && r.a.ends.size()==n && r.a.windows.size()==n);
    r.send(t+57*tu,2);
    r.at(t+slotUs);
    assert(!r.phone.missed && r.phone.received.size()==1 && !r.tx.back().success);
}

template<class Backend> void outlier() {
    Replay<Backend> r(13952);
    r.anchor();
    r.plan(full);
    const auto t=r.start+(64-late5[0].down)*tu;
    for (unsigned i=0;i<6;++i) {
        if (i==0) r.announce(t,late5);
        if (i==2) r.announce(t+late5[1].us,late5+1);
        if (i==3) {
            // Sample before #2007 so clock correction cannot mask a gap caused by #2006.
            r.at(t+late5[2].us-1);
            check(r.a.open && r.a.windows.back().number==r.base+12u,"D-2006","Enter slot four at the original phase before the correction reverses");
            r.announce(t+late5[2].us,late5+2);
        }
        r.send(r.start+i*slotUs+44000,i+1);
    }
    assert(r.heard==4 && r.a.heard.size()==5);
    r.finish("D-2005",6);
}

// #1346 went on air near the end of the channel 6 slot. Use standalone residence to avoid injecting into an untuned radio.
template<class Backend> void lateSocial(bool delayed,bool duplicate=false) {
    Replay<Backend> r(9824,false);
    r.anchor(1,22*tu,late2);
    r.plan(full);
    const auto first=r.start-late2[0].down*tu;
    const auto sample=delayed ? first+late2[1].us : first+slotUs;
    r.announce(sample,late2+1);
    if (duplicate) {
        // Replay one RX record twice. An identical timestamp cannot count as independent evidence.
        assert(r.a.heard.size()==3 && r.s.listeningOn().primary==6);
        r.s.injectTimed(r.a.heard.back(),6,sample);
        r.now();
    }
    r.send(r.start+slotUs+20000,1);
    const bool ready=r.tx[0].submitted;
    r.at(r.start+slotUs+slotUs/2);
    const bool onTime=ready && r.phone.received.size()==1 && r.phone.received.front().packet==r.tx[0].bytes;
    r.announce(first+late2[2].us,late2+2);
    r.send(r.start+3*slotUs+36000,2);
    r.at(r.start+4*slotUs);
    const auto name=duplicate ? "D-duplicate" : delayed ? "D-1345" : "D-1345-control";
    std::fprintf(stderr,"CASE %s MI=%u/%u firstTimely=%u delivered=%zu firstAt=%lld\n",name,r.heard,r.phone.emitted,
                 unsigned(onTime),r.phone.received.size(),r.phone.received.empty() ? -1ll :
                 (long long)(r.phone.received.front().at-(r.start+slotUs)));
    assert(r.heard==3 && r.a.heard.size()==4u+duplicate);
    check(onTime && r.phone.received.size()==2 && r.tx[0].success && r.tx[1].success &&
          r.phone.received[0].packet==r.tx[0].bytes && r.phone.received[1].packet==r.tx[1].bytes,
          name,"After returning from 6 to 149, the first slot must accept the first packet and delivery must continue after the next MI");
}

// #1452 and #1453 have independent RX times. Verify tracking without guessing why the peer shifted.
template<class Backend> void coherentSamples() {
    Replay<Backend> r(10528,false);
    r.anchor(1,(64-pairShift[0].down)*tu,pairShift);
    r.plan(full);
    const auto first=r.start-pairShift[0].down*tu;
    r.announce(first+pairShift[1].us,pairShift+1);
    const auto oldEnd=r.start+slotUs;
    const auto lateEnd=first+pairShift[1].us+pairShift[1].down*tu;
    r.at((oldEnd+lateEnd)/2);
    check(r.a.open && r.a.windows.back().number==r.base+4u,"D-1452","One outlier must not delay the switch from 6 to 149");
    r.announce(first+pairShift[2].us,pairShift+2);
    assert(r.heard==3);
    const auto original=r.start+3*slotUs;
    const auto next=first+pairShift[2].us+pairShift[2].down*tu;
    r.at((original+next)/2);
    check(!r.a.open && r.s.listeningOn()==spec(149,128),"D-1453","Wait for the new boundary after two independent matching announcements");
    r.send(original+slotUs/2,1);
    r.at(original+slotUs*3/4);
    check(r.a.open && r.a.windows.back().number==r.base+12u && r.a.received41.back()>=next &&
          r.tx.front().success && r.phone.received.size()==1 && r.phone.received.front().packet==r.tx.front().bytes,
          "D-1453","Deliver data in the first window of the new phase");
}

template<class Backend> void wrap(bool jitter) {
    Replay<Backend> r(65532);
    r.phone.wire[15]=149;
    r.phone.wire[5]=161;
    r.anchor(1);
    r.plan(r.phone.wire);
    std::vector<Bytes> captured;
    r.s.access.capture=&captured;
    auto ordinary=numberedEcho(r.s.localMac,23);
    r.at(r.start+20000);
    assert(r.s.listeningOn()==spec(149,128));
    r.s.queuePacket(ordinary);
    r.at(r.start+22000);
    assert(captured.empty());
    for (unsigned i=0;i<6;++i) {
        const auto t=r.start+i*slotUs;
        if (jitter) r.announce(t+23*tu+uint64_t(71*i));
        r.send(t+33000,i+1);
    }
    r.finish(jitter ? "E-wrap-TU" : "E-wrap",6);
    r.at(r.start+6*slotUs+24000);
    r.s.access.capture=nullptr;
    assert(captured.size()==1);
    const unsigned header=captured.front().at(0)==0x88 ? 32 : 30;
    assert(captured.front().size()==ordinary.size()+header-12 &&
           std::equal(ordinary.begin()+12,ordinary.end(),captured.front().begin()+header));
    r.s.announce();
    r.announce(r.start+7*slotUs+24*tu);
    // After home drain and social channel 6, a new 149 visit must deliver to the user.
    const auto trips=r.s.departures();
    const auto received=r.phone.received.size();
    r.send(r.start+11*slotUs+32000,7);
    r.at(r.start+11*slotUs+42000);
    std::fprintf(stderr,"DETAIL reuse jitter=%u ACK=%d delivered=%zu trips=%u\n",
                 unsigned(jitter),r.tx.back().success,r.phone.received.size()-received,r.s.departures()-trips);
    check(r.s.departures()>trips && r.tx.back().success && r.phone.received.size()==received+1 &&
          r.phone.received.back().packet==r.tx.back().bytes,"E-reuse","Obtain a new grant and deliver in the next span after returning");
}

// Change only actual phone reception without informing the system. All three failed transmissions must report failure.
// The same driver, channel and queue must deliver on renewed contact.
template<class Backend> void receiverDecides() {
    Replay<Backend> r(9728);
    r.anchor();
    r.plan(full);
    for (unsigned i=0;i<4;++i) {
        const auto t=r.start+i*slotUs;
        if (i==0) r.phone.wire[i]=0;
        if (i==1) r.phone.wire[i]=161;
        if (i==2) r.phone.op[i]=124;
        r.send(t+20000,i+1);
        r.at(t+30000);
        const auto &p=r.tx.back();
        assert(p.submitted && p.disposed && p.completed && p.success==(i==3));
        assert(r.phone.received.size()==unsigned(i==3));
    }
    assert(r.phone.missed==3 && r.phone.received[0].packet==r.tx.back().bytes);
    std::fprintf(stderr,"OK No ACK in empty slots, on mismatched channels or at narrow receivers. Delivered on next contact\n");
}

// Continuous 149 demand after a scan slice permits one data window before completing the remaining scan.
template<class Backend> void scanGap(bool refresh) {
    Replay<Backend> r(9728);
    auto &s=r.s;
    const auto before=s.access.searches;
    const auto reports=s.scanStatus.size();
    r.anchor();
    const auto issued=timer/1000;
    s.holdScan();
    s.requestScan({1,161});
    r.at(r.start-1000);
    assert(s.access.searches==before+1 && s.scanStatus.size()==reports);
    // Combine independent e2528ca8f823 slice 72 and #1062 -> #1063, retaining selected 149.
    r.plan(refresh ? middle : full);
    r.at(issued+scanEventUs);
    const auto count=r.a.windows.size();
    r.send(issued+scanEventUs,1);
    assert(!r.tx.front().submitted && s.scanStatus.size()==reports);
    s.finishScan();
    s.earlyHint();
    // Allow any eligible slot. Use the next real slice and 237 as bounds independent of vendor rest policy.
    bool updated=false;
    while (s.scanStatus.size()==reports) {
        assert(timer/1000<issued+20000000);
        s.tick();
        if (refresh && r.a.open && !updated) {
            const auto i=(r.a.windows.back().number/4)%16;
            assert(middle[i]==149 && full[i]==149);
            updated=true;
            r.plan(full);
        }
        r.pull();
        if (r.a.open) assert(s.access.searches==before+1);
    }
    assert(s.access.searches==before+2 && s.scanStatus.size()==reports+1 && !s.scanStatus.back());
    assert(updated==refresh && r.a.windows.size()==count+1 && r.a.ends.size()==count+1 && s.departures()==1 &&
           r.a.windows.back().channel==149 && r.a.received41.back()>=issued+scanEventUs);
    const bool sent=r.tx.front().success && r.phone.received.size()==1 && r.phone.received[0].packet==r.tx.front().bytes;
    if (refresh) check(sent,"C-gap","An unrelated 129 refresh must preserve the single window selected between scan slices");
    else assert(sent);
    if (sent) std::fprintf(stderr,"OK 441 delivered in one window between two slices, 237 completed exactly once, refresh=%d\n",refresh);
}

// Replay RX separately so reception cannot count as extra presence evidence for TX.
// The phone sends six IPv6 sizes on a fixed timeline even if the receiver misses a slot.
template<class Backend> void incoming(bool quantised) {
    Replay<Backend> r(9728);
    r.anchor();
    r.plan(full);
    std::vector<Bytes> expected;
    for (unsigned i=0;i<6;++i) {
        const auto t=r.start+i*slotUs;
        r.announce(t+21*tu+(quantised ? 71u*i : 0u));
        const auto at=t+32000;
        expected.push_back(r.a.ethernet(false,false,64+i));
        auto data=r.a.airData(expected.back());
        data[22]=uint8_t((1+i)<<4);
        r.at(at);
        const auto rf=r.phone.channel(at);
        if (timer/1000==at && r.s.listeningOn()==rf) {
            r.s.injectTimed(data,rf.primary,at);
            r.now();
        }
    }
    r.at(r.start+6*slotUs);
    std::fprintf(stderr,"CASE RX-%s MI=%u/%u app=%zu/6 trips=%u ids=",quantised ? "TU" : "aligned",
                 r.heard,r.phone.emitted,r.a.delivered.size(),r.s.departures());
    for (const auto &v:r.a.delivered) {
        const auto index=std::find(expected.begin(),expected.end(),v);
        assert(index!=expected.end());
        std::fprintf(stderr,"%td",index-expected.begin()+1);
    }
    std::fprintf(stderr,"\n");
    if (quantised)
        check(r.a.delivered==expected,"A-RX","Despite MI quantization per slot, all six phone packets must reach the system in order");
    else assert(r.a.delivered==expected && r.s.departures()==1);
}

// Replay first seven arrivals relative to slot start in f79481c8f4de op2072 with the later full table.
// Only action ACK outcomes were recorded. Inject lost requests, lost replies, next-slot replies and explicit rejection.
#ifdef WA_EVENT_PROBE
template<class S> auto readEvidence(S &s) {
    s.e.observe();
    auto result=std::make_unique<wa::DirectEvidence>();
    assert(s.owner.evidenceReport.size()==sizeof(*result));
    memcpy(result.get(),s.owner.evidenceReport.data(),sizeof(*result));
    return result;
}

// Compare frames seen by the virtual radio independently of driver templates. The phone keeps its own clock and schedule.
// Use the observed 1197-byte template length and iOS election layout. Allocate separate space for larger templates.
template<class Backend> void electionEvidence() {
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    r.plan(full);
    uint8_t payload[2144]={24,40,0,2,4,6,8,10,12};
    payload[19]=1;
    payload[23]=60;
    payload[27]=30;
    payload[43]=21; payload[44]=2; payload[46]=0x32; payload[47]=2;
    payload[48]=12; payload[49]=2; payload[51]=0x15;
    payload[53]=2;
    auto submit=[&](unsigned id,uint16_t n,bool umi=false) {
        payload[54]=uint8_t(n-56); payload[55]=uint8_t((n-56)>>8);
        if (id==151) { r.a.syncTemplate(s,payload,n); return; }
        uint8_t raw[56]{};
        memset(raw+4,255,6);
        memcpy(raw+22,reinterpret_cast<const uint8_t *>(r.a.bssid)+4,6);
        uint32_t offset=29200;
        memcpy(raw+12,&offset,4);
        memset(raw+16,255,4);
        if (umi) memcpy(raw+4,r.a.heard.front().data()+10,6);
        raw[20]=6;
        memcpy(raw+40,&n,2);
        const uint8_t *src=payload;
        memcpy(raw+48,&src,8);
        TemplateView view{};
        assert(view.borrow(id,raw,src,n));
        assert(!s.e.directRequest(true,id,raw,&view));
    };
    s.request([&]{ submit(151,156); submit(225,1197); });
    r.at(r.start+slotUs+19000);
    s.request([&]{ submit(149,2144); });
    r.at(r.start+2*slotUs+19000);
    s.request([&]{ submit(225,1200); submit(149,2144,true); });
    r.at(r.start+5*slotUs+45000);
    auto report=readEvidence(s);
    bool psf=false,longMi=false,fullMi=false,once=false;
    for (const auto &packet:s.access.broadcasts) {
        const auto &v=packet.bytes;
        if (v.size()<184 || v[116]!=5) continue;
        assert(v[119+3]==1 && !memcmp(v.data()+124,payload+3,6) &&
               !memcmp(v.data()+130,payload+23,8) && v[140]==18 && v[184]==24);
        bool found=false;
        for (const auto &f:report->frame) if (f.size==v.size() && !memcmp(f.header+22,v.data()+22,18)) {
            assert(f.legacy==2 && f.versionInfo==0x232 && f.pathFlags==0x15 && f.header[116]==18);
            found=true;
            psf|=f.source==151 && v.size()==340;
            longMi|=f.source==225 && v.size()==1381;
            fullMi|=f.source==225 && v.size()==1384;
            once|=f.source==149 && v.size()==2328;
        }
        assert(found);
    }
    assert(psf && longMi && fullMi && once);
    bool umi=false;
    for (const auto &packet:s.access.directFrames) {
        const auto &v=packet.bytes;
        if (v.size()!=2328 || v[0]!=0xd0) continue;
        assert(v[116]==5 && v[140]==18 && v[184]==24);
        for (const auto &f:report->frame)
            if (f.source==1 && f.size==v.size() && !memcmp(f.header+22,v.data()+22,18))
                umi|=f.target && f.legacy==2;
    }
    assert(umi);
}
template<class Backend> void airEvidence() {
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    r.plan(busy);
    s.request([&]{ r.a.automatic(s.e,UINT32_MAX,29200); });
    r.at(r.start+slotUs+19000);
    r.a.once(s);
    r.at(r.start+slotUs+45000);
    r.plan(full);
    r.at(r.start+2*slotUs+19000);
    assert(r.a.unicast(s));
    r.at(r.start+5*slotUs+45000);
    auto report=readEvidence(s);
    bool umi=false,once=false,psf=false,shrunk=false,expanded=false;
    assert(report->frames && report->frames<64);
    for (unsigned i=0;i<report->frames;++i) {
        const auto &f=report->frame[i];
        assert(f.done>=f.submit && f.submit>=f.built && f.headerSize==160 && f.revision && f.result);
        const auto &air=f.source==1 ? s.access.directFrames : s.access.broadcasts;
        bool found=false;
        for (const auto &packet:air) {
            const auto &v=packet.bytes;
            if (v.size()!=f.size || v[0]!=0xd0 || memcmp(v.data()+22,f.header+22,18)) continue;
            for (unsigned j=0;j<f.headerSize;++j) {
                const bool hidden=(j>=4 && j<22) || (j>=64 && j<70);
                assert(f.header[j]==(hidden ? 0 : v[j]));
            }
            unsigned tags=0;
            for (unsigned at=160;at+3<=v.size();at+=3+v[at+1]+256u*v[at+2]) {
                assert(tags<32 && !memcmp(v.data()+at,f.directory+3*tags,3));
                ++tags;
            }
            assert(tags==f.tags);
            found=true;
            break;
        }
        assert(found);
        if (f.source==1) umi=true;
        if (f.source==149) once=true;
        if (f.source==151) psf=true;
        if (f.source==225 && f.offset==29200) {
            shrunk|=f.header[125+8]==161;
            expanded|=f.header[125+8]==149;
        }
    }
    assert(umi && once && psf && shrunk && expanded && report->candidates && report->controls);
}
#endif
enum class Answer { Lost, Silent, NextContact, Late, No37, No38, Rebuild };
template<class Backend> void handshake(Answer how) {
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    r.plan(full);
    if (how==Answer::Rebuild) s.volatileRadio();
    std::vector<uint8_t> requests;
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        if (n==33 && p[0]==0xd0 && p[24]==3 && !p[25]) {
            requests.push_back(p[26]);
            if (how==Answer::Lost && requests.size()==1) return false;
        }
        return r.phone.receive(timer/1000,rf,p,n);
    };
    const auto reply=[&](uint8_t dialog,unsigned status) {
        auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,1,0,dialog,64,status);
        memcpy(msg.data()+16,r.phone.bssid,6);
        const auto rf=s.listeningOn();
        assert(rf==r.phone.channel(timer/1000));
        s.injectTimed(msg,rf.primary,timer/1000);
        s.earlyHint();
        r.now();
    };
    const auto first=r.start+(how==Answer::Rebuild ? 5*slotUs : 0);
    unsigned id=0;
    for (auto offset:{29886u,30475u,30821u,32511u,33156u,33600u,34081u})
        r.send(first+offset,++id);
    r.at(first+40000);
    assert(requests.size()==1);
    const auto old=requests.front();
    const bool refused=how==Answer::No37 || how==Answer::No38;
    if (refused) reply(old,how==Answer::No37 ? 37 : 38);
    const unsigned next=how==Answer::Silent ? 5 : how==Answer::NextContact ? 4 : how==Answer::Rebuild ? 8 : 1;
    const auto again=r.start+next*slotUs+(how==Answer::NextContact ? 16000 : 0);
    // Test actual context loss by removing other overlaps this cycle. Discovery alone does not imply reset.
    if (how==Answer::Rebuild) r.plan({0,0,0,0,0,0,0,0,6});
    r.at(again+19000);
    if (how==Answer::Late) reply(old,0);
    for (unsigned i=0;i<5;++i) r.send(again+21000+i*1450,++id);
    r.at(again+30200);
    std::fprintf(stderr,"BA replay %u requests=%zu received=%zu\n",unsigned(how),requests.size(),r.phone.received.size());
    if (refused) {
        assert(requests.size()==1 && !s.directBaSize(true));
        return;
    }
    if (how!=Answer::Late) {
        if (!check(requests.size()==2 && requests.back()!=old,
                   how==Answer::Lost ? "BA-failed" : how==Answer::NextContact ? "P1-A/timeout" :
                   how==Answer::Silent ? "BA-timeout" : "BA-context",
                   "Retry in a real contact window. Apply rejection backoff only to explicit rejection")) return;
        const auto fresh=requests.back();
        reply(old,37);
        reply(fresh,0);
        reply(old,38);
    }
    r.send(again+32511,++id);
    r.at(again+36700);
#ifdef WA_EVENT_PROBE
    auto report=readEvidence(s);
    assert(report->events<128 && report->confirmed==id && report->sent==id);
    assert(report->confirmedBytes==id*r.tx.front().bytes.size() && report->sentBytes==report->confirmedBytes);
    bool result=false,active=false,expired=false,reset=false;
    for (unsigned i=0;i<report->events;++i) {
        const auto &e=report->action[i];
        if (!e.tx) continue;
        if (e.event==wa::DirectEvidence::Done && e.dialog==old)
            result=e.code==unsigned(how==Answer::Lost ? wa::TxResult::Failed : wa::TxResult::Confirmed);
        active|=e.state==wa::DirectBa::TxSession::Active;
        expired|=e.event==wa::DirectEvidence::Expired;
        reset|=e.event==wa::DirectEvidence::Reset;
    }
    assert(result && active && expired==(how==Answer::Silent || how==Answer::NextContact) && (how!=Answer::Rebuild || reset));
#endif
    assert(s.directBaSize(true)==64 && r.phone.received.size()==id &&
           r.phone.received.back().packet==r.tx.back().bytes && r.tx.back().success);
}

// Queue eight rejections for distinct dialogs alongside RX BA expiry. Inspect actual actions at the recipient.
template<class Backend> void fullResponses() {
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    r.plan(full);
    unsigned rejects=0,revoked=0;
    bool held=false;
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        if (!r.phone.receive(timer/1000,rf,p,n)) return false;
        if (p[0]!=0xd0 || p[24]!=3) return true;
        if (p[25]==1) {
            if (p[26]==247) { assert(!held && !p[27]); held=true; s.holdNext(); }
            else {
                assert(p[27]==38 && p[26]>=1 && p[26]<=8 && !(rejects&(1u<<p[26])));
                rejects|=1u<<p[26];
            }
        }
        if (p[25]==2) {
            assert(n==30 && !p[27] && p[28]==39);
            ++revoked;
        }
        return true;
    };
    const auto ask=[&](uint8_t dialog) {
        auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,0,0,dialog,64,10,10);
        memcpy(msg.data()+16,r.phone.bssid,6);
        if (dialog!=247) msg[27]&=~2u;
        s.injectTimed(msg,149,timer/1000);
    };
    r.at(r.start+29886);
    ask(247);
    s.earlyHint();
    r.at(r.start+33156);
    assert(held && s.directBaSize(false));
    for (uint8_t dialog=1;dialog<=8;++dialog) ask(dialog);
    s.earlyHint();
    r.at(r.start+45000);
    assert(!rejects && !revoked && !s.directBaSize(false));
    s.receipt(true);
    s.earlyHint();
    r.at(r.start+2*slotUs);
    assert(rejects==0x1fe);
    check(revoked==1,"P1-A/full","Deliver reason 39 once on RX expiry even with all eight response slots full");
    s.access.handset={};
}

// Only software separates control and data backpressure. Hold revocation at TX BA expiry while fresh ACKs arrive.
// If a newly queued request supersedes revocation, the phone will never get DELBA.
template<class Backend> void withdrawBeforeRequest(Offer refusal) {
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    r.plan(full);
    uint8_t dialog=0;
    unsigned deletes=0,offered=0;
    bool blocked=true;
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        if (!r.phone.receive(timer/1000,rf,p,n)) return false;
        if (p[0]!=0xd0 || p[24]!=3) return true;
        if (!p[25]) dialog=p[26];
        if (p[25]==2) { assert(p[27]==8 && p[28]==39); ++deletes; }
        return true;
    };
    for (unsigned i=0;i<3;++i) r.send(r.start+29886+i*1450,i+1);
    r.at(r.start+37000);
    assert(dialog);
    auto reply=blockAction(r.a.other.bytes,r.a.mine.bytes,1,0,dialog,64,0,10);
    memcpy(reply.data()+16,r.phone.bssid,6);
    s.injectTimed(reply,149,timer/1000);
    s.earlyHint();
    r.at(r.start+42000);
    assert(s.directBaSize(true));
    s.admitAction=[&](uint8_t action) {
        if (action==2 && blocked) return Offer::Busy;
        if (!action) { ++offered; return refusal; }
        return Offer::Queued;
    };
    r.at(r.start+slotUs+5000);
    assert(!deletes && !s.directBaSize(true));
    for (unsigned i=0;i<2;++i) r.send(r.start+slotUs+10000+i*1450,i+4);
    r.at(r.start+slotUs+20000);
    assert(!deletes && r.phone.received.size()==5);
    blocked=false;
    s.earlyHint();
    r.at(r.start+slotUs+35000);
    check(deletes==1 && offered,refusal==Offer::Busy ? "P1-A/busy" : "P1-A/drop",
          "A local retry plan must not suppress an unsent TX DELBA");
    r.send(r.start+2*slotUs+21000,6);
    r.at(r.start+2*slotUs+36000);
    check(r.phone.received.size()==6,"P1-A/request","An unsubmitted request must not block data across windows");
    s.admitAction={};
    s.access.handset={};
}

// 77141a27cddd op245 -> 246. On both backends delay TX DELBA completion to 431 us past phone slot end, as measured past grant expiry.
// Check both receipts on the phone. Local teardown cannot prove peer notification.
enum class PendingDelete { Keep, Revoke, Renew, Scan, ScanReplace, ScanRevoke };
template<class Backend> void resetDeletes(PendingDelete mode) {
    Replay<Backend> r(9728);
    auto &s=r.s;
    s.volatileRadio();
    r.anchor();
    r.plan(full);
    const auto five=r.start+5*slotUs, social=r.start+8*slotUs;
    uint8_t dialog=0;
    std::vector<unsigned> deletes;
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        const bool accepted=r.phone.receive(timer/1000,rf,p,n);
        if (!accepted || n<30 || p[0]!=0xd0 || p[24]!=3) return accepted;
        if (!p[25]) dialog=p[26];
        if (p[25]==2) {
            assert(!(p[27]>>4));
            deletes.push_back(rf.primary*2u+((p[27]>>3)&1));
            if (deletes.size()==1) s.holdNext();
        }
        return true;
    };
    for (unsigned i=0;i<3;++i) r.send(five+29000+i*1200,i+1);
    r.at(five+37000);
    assert(dialog);
    for (unsigned action:{1u,0u}) {
        auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,action,0,action ? dialog : 247,64,0);
        memcpy(msg.data()+16,r.phone.bssid,6);
        s.injectTimed(msg,149,timer/1000);
        s.earlyHint();
        r.now();
    }
    r.at(five+44000);
    assert(s.directBaSize(true) && s.directBaSize(false));
    r.plan({0,0,0,0,0,0,0,0,6}); // Only 2.4 GHz remains. The shared schedule must switch.
    r.at(social+35000);
    r.plan(full);
    if (mode==PendingDelete::Revoke) assert(r.a.requestPeer(s,2));
    if (mode==PendingDelete::Renew) {
        // While the previous action is pending, set up and revoke a newer RX agreement. Never revive the old Delete.
        for (unsigned action:{0u,2u}) {
            auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,action,0,248,64,action ? 1 : 0);
            memcpy(msg.data()+16,r.phone.bssid,6);
            s.injectTimed(msg,6,timer/1000);
            s.earlyHint();
            r.now();
            assert(bool(s.directBaSize(false))==!action);
        }
    }
    // Combine 77141a27cddd cross-window completion with caecf6bd5683's first slice for a reproducible race.
    // The RX DELBA remains unsent. With cache preserved, deliver it to the same phone after rebinding.
    const bool scan=mode==PendingDelete::Scan || mode==PendingDelete::ScanReplace ||
                    mode==PendingDelete::ScanRevoke;
    const auto before=s.access.searches;
    const auto reports=s.scanStatus.size();
    if (scan) {
        r.plan({149,149,149,149,149,149,161,161,6});
        s.holdScan();
        s.requestScan({1});
    }
    r.at(social+slotUs+431);
    assert(deletes.size()==1);
    s.receipt(true);
    s.earlyHint();
    if (scan) {
        r.at(social+slotUs+26000);
        assert(s.access.searches==before+1 && s.scanStatus.size()==reports && deletes.size()==1);
        if (mode==PendingDelete::ScanReplace) assert(r.a.requestPeer(s,0,149));
        if (mode==PendingDelete::ScanRevoke) assert(r.a.requestPeer(s,2));
        r.at(timer/1000+191810);
        s.finishScan();
        s.earlyHint();
        r.at(r.start+18*slotUs);
        assert(s.scanStatus.size()==reports+1 && !s.scanStatus.back());
        if (mode==PendingDelete::Scan)
            check(deletes==std::vector<unsigned>{13,298},"P1-A/reset-scan","Send the pending RX DELBA exactly once in the first valid 149 window after scanning");
        else assert(deletes==std::vector<unsigned>{13});
        s.access.handset={};
        return;
    }
    r.at(social+3*slotUs);
    std::fprintf(stderr,"DELBA245 count=%zu first=%u last=%u\n",deletes.size(),deletes.front(),deletes.back());
    if (mode==PendingDelete::Keep)
        check(deletes==std::vector<unsigned>{13,298},"DELBA245","Both directions on the same TID must revoke in order, with only one RX retry on return to 149");
    else assert(deletes==std::vector<unsigned>{13});
    if (mode==PendingDelete::Revoke) assert(!r.a.cached);
#ifdef WA_EVENT_PROBE
    auto evidence=readEvidence(s);
    using E=wa::DirectEvidence;
    uint64_t old=0;
    unsigned sent=0,discarded=0;
    assert(evidence->events<128);
    for (unsigned i=0;i<evidence->events;++i) {
        const auto &e=evidence->action[i];
        if (e.tx || e.tid) continue;
        if (e.event==E::RxClose && e.code==1 && !old) {
            old=e.epoch;
            assert(old && !e.retry);
        }
        if (old && e.epoch==old && (e.code>>16)==wa::BaMessage::Delete) {
            if (e.event==E::Queued) ++sent;
            if (e.event==E::Discarded) {
                ++discarded;
                if (mode==PendingDelete::Renew) assert(e.retry>old);
            }
        }
    }
    assert(old && sent+discarded==1 && sent==unsigned(mode==PendingDelete::Keep));
#endif
    s.access.handset={};
}

// Replay scanPart 48..56 of caecf6bd5683 in us from issue to edge. Check disjoint gaps separately
// from the three recorded scans. Neither local removal nor scan completion clears the phone's agreements.
enum class ScanBa { Resume, Revoke, Replace, Preserve, Renew, Across, EndRenewed };
template<class Backend> void scanDelete(unsigned group,ScanBa mode=ScanBa::Resume) {
    constexpr unsigned delays[][3]={{191810,191970,193566},{193435,191475,191713},{192040,192386,191431}};
    Replay<Backend> r(9728);
    auto &s=r.s;
    r.anchor();
    const uint8_t first[16]={149,149,149,149,149,149};
    r.plan(first);
    const auto five=r.start+5*slotUs;
    uint8_t dialog=0;
    const bool renew=mode==ScanBa::Renew || mode==ScanBa::EndRenewed;
    const bool defer=renew || mode==ScanBa::Across;
    unsigned agreements=0;
    std::vector<unsigned> deletes;
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        const bool accepted=r.phone.receive(timer/1000,rf,p,n);
        if (!accepted || n<30 || p[0]!=0xd0 || p[24]!=3) return accepted;
        if (!p[25]) dialog=p[26];
        if (p[25]==1 && !p[27] && !p[28]) agreements|=2;
        if (p[25]==2) {
            assert(!(p[27]>>4));
            assert(rf.primary==149 && r.a.open);
            const unsigned direction=(p[27]&8) ? 1 : 2;
            assert(agreements&direction);
            agreements&=~direction;
            deletes.push_back(direction);
            if (defer && direction==1) s.holdNext();
        }
        return true;
    };
    for (unsigned i=0;i<3;++i) r.send(five+29000+i*1200,i+1);
    r.at(five+37000);
    assert(dialog);
    for (unsigned action:{1u,0u}) {
        if (!action && group) break;
        auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,action,0,action ? dialog : 247,64,0);
        memcpy(msg.data()+16,r.phone.bssid,6);
        s.injectTimed(msg,149,timer/1000);
        s.earlyHint();
        r.now();
        if (action) agreements|=1;
    }
    r.at(five+44000);
    assert(agreements==(group ? 1u : 3u));
    r.at(r.start+7*slotUs+41000);
    // For replacement, delay first contact until after slice three. Do not hold a completion into another slice.
    if (defer) r.plan({0,0,0,0,149,149});
    const auto reports=s.scanStatus.size();
    const auto before=s.access.searches;
    uint8_t realtime=1;
    s.request([&] { assert(!s.e.configureLink(436,&realtime,1)); });
    s.splitScan();
    s.holdScan();
    // The software region excludes 11. Replay slice three on legal same-band channel 10.
    s.requestScan({1,6,uint8_t(Backend::defaults().permits(11) ? 11 : 10)});
    for (unsigned i=0;i<3;++i) {
        const auto due=timer/1000+3*slotUs;
        while (s.access.searches==before+i && timer/1000<due) r.at(timer/1000+500);
        assert(s.access.searches==before+i+1 && s.scanStatus.size()==reports);
        r.at(timer/1000+delays[group][i]);
        if (i==0 && mode==ScanBa::Revoke) assert(r.a.requestPeer(s,2));
        if (i==0 && mode==ScanBa::Replace) assert(r.a.requestPeer(s,0,149));
        s.finishScan();
        s.earlyHint();
        if (i<2) { r.at(timer/1000+2000); s.holdScan(); }
    }
    r.at(timer/1000+50000);
    assert(s.scanStatus.size()==reports+1 && !s.scanStatus.back());
    if (renew) {
        r.at(r.start+20*slotUs+38000);
        auto msg=blockAction(r.a.other.bytes,r.a.mine.bytes,0,0,248,64,0);
        memcpy(msg.data()+16,r.phone.bssid,6);
        s.injectTimed(msg,149,timer/1000);
        s.earlyHint();
        r.now();
        assert(s.directBaSize(false));
        if (mode==ScanBa::EndRenewed) {
            // Peer closes new RX before old TX DELBA completes. No active replacement remains to suppress stale notification.
            msg=blockAction(r.a.other.bytes,r.a.mine.bytes,2,0,248,64,1);
            memcpy(msg.data()+16,r.phone.bssid,6);
            s.injectTimed(msg,149,timer/1000);
            s.earlyHint();
            r.now();
            agreements&=~2u;
            assert(!s.directBaSize(false));
        }
        if (!deletes.empty()) { s.receipt(true); s.earlyHint(); }
    }
    if (mode==ScanBa::Across) {
        r.at(r.start+21*slotUs+431);
        if (!deletes.empty()) {
            assert(deletes==std::vector<unsigned>{1});
            s.receipt(true);
            s.earlyHint();
        }
    }
    r.at(r.start+22*slotUs);
    std::fprintf(stderr,"SCDEL group=%u mode=%u received=%zu pending=%u\n",group,unsigned(mode),deletes.size(),agreements);
    if (mode==ScanBa::Resume || mode==ScanBa::Across)
        check(!agreements && deletes.front()==1,"SCDEL","After scanning with the same cache, the phone must receive one revocation per active direction");
    else if (mode==ScanBa::EndRenewed)
        check(deletes==std::vector<unsigned>{1} && !agreements,"SCDEL-end","An obsolete RX revocation must stay invalid");
    else if (mode==ScanBa::Renew)
        check(deletes==std::vector<unsigned>{1} && agreements==2 && s.directBaSize(false),
              "SCDEL-new","The new RX agreement supersedes the old revocation");
    else {
        assert(deletes.empty());
        if (mode==ScanBa::Preserve) assert(s.directBaSize(true) && s.directBaSize(false));
    }
    s.access.handset={};
}

template<class S> void join36(S &s) {
    s.continuousRadio();
    auto &ap=s.access;
    ap.channel=36;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    auto ht=he80(36,42);
    ht[68]=ht[69]=0; // Home 36/40 on 25G332.
    ap.advertisedHt=ap.acceptedHt=ht;
    s.connect();
}

#ifdef WA_EVENT_PROBE
// Only arrival and RXD channel are known for e59eee792037 #2466/2469/2470/2471.
// Inject MI and PSF from two anonymous sources to test distinction. Actual sources and subtypes remain unknown.
template<class Backend> void scanRejectedActions(bool shared) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    join36(s);
    auto &ap=s.access;
    Skywalk h(s.e);
    const auto epoch=timer/1000;
    h.setup(s,true,false,36);
    appleSlots(s,h,{36,36,36,36,36,36,36,36,36,36,36,36,36,36,36,36});
    h.expectedChannel=36;
    Handset sender(h.other,reinterpret_cast<const uint8_t *>(h.bssid)+4);
    sender.clock={epoch,0};
    auto push=[&](uint64_t t,uint8_t ch,uint8_t kind,bool second=false) {
        advance(s,t);
        auto packet=mi(sender.address,sender.root,sender.bssid,ch,sender.wire,sender.op);
        sender.clock.stamp(packet,t);
        if (second) packet[15]^=0x40;
        packet[30]=kind;
        s.injectTimed(packet,ch,t);
        s.earlyHint();
        advance(s,t+1500);
    };
    push(epoch+250000,36,3);
    assert(h.heard.size()==1 && !h.cached);
    // Between slices, observed 129 was 5+4 with 14/15 empty. Keep home sharing in the control and deliver gap RX.
    if (!shared) {
        advance(s,epoch+7*slotUs-886);
        appleSlots(s,h,{149,149,149,149,149,0,0,0,6,149,149,149,149,0,0,0});
    }
    const auto before=ap.searches,reports=unsigned(s.scanStatus.size());
    uint8_t realtime=1;
    s.request([&] { assert(!s.e.configureLink(436,&realtime,1)); });
    s.splitScan();
    s.holdScan();
    s.requestScan({1,6,uint8_t(Backend::defaults().permits(11) ? 11 : 10)});
    for (unsigned i=0;i<3;++i) {
        const auto due=timer/1000+3*slotUs;
        while (ap.searches==before+i && timer/1000<due) advance(s,timer/1000+500);
        assert(ap.searches==before+i+1 && s.scanStatus.size()==reports);
        const auto issue=timer/1000;
        if (!i) push(issue+54500,36,3);
        if (i==1) {
            push(issue+118325,36,0,true);
            push(issue+183101,6,3);
        }
        // Replay scanPart from issue to take plus the 45 ms gap specified by 441.
        constexpr unsigned takeUs[]={190174,192055,191638};
        advance(s,issue+takeUs[i]);
        s.finishScan();
        s.earlyHint();
        advance(s,timer/1000+2000);
        if (i<2) s.holdScan();
        if (i==1) push(timer/1000+23308,36,0);
        assert(h.heard.size()==1+unsigned(shared && i>=1) && linkUp);
    }
    advance(s,timer/1000+70000);
    assert(ap.searches==before+3 && s.scanStatus.size()==reports+1 && !s.scanStatus.back());
    if (!shared) appleSlots(s,h,{36,36,36,36,36,36,36,36,36,36,36,36,36,36,36,36});
    advance(s,timer/1000+slotUs);
    assert(s.listeningOn()==spec(36,116));
    push(timer/1000,36,3);
    assert(h.heard.size()==2+unsigned(shared) && !h.cached && !ap.asleep);
    s.transmit(arp(s.localMac,false));
    s.e.observe();
    const auto &raw=s.owner.evidenceReport;
    // Read only the published version and fixed-size ring. Never inspect internal scan IDs or address maps.
    constexpr unsigned base=144+64*384+128*64+64*56+64*32;
    struct Rejection { uint64_t at,scanOp; uint32_t boot,source; uint16_t subtype,channel; uint32_t why; };
    static_assert(sizeof(Rejection)==32);
    if (check(raw.size()==base+8+16*32 && raw.front()==4,"P1-C/v4","System can read anonymized scan announcement rejection reasons from the ring")) {
        Rejection v[4]{};
        uint64_t count=0;
        memcpy(&count,raw.data()+base,8);
        assert(count==4-unsigned(shared));
        memcpy(v,raw.data()+base+8,sizeof v);
        for (unsigned i=0;i<count;++i) {
            assert(v[i].boot && v[i].source && v[i].channel==(i==2 ? 6 : 36));
            assert(v[i].subtype==((i&1) ? 0 : 3) && v[i].why==(i==2 ? 5u : 6u));
            assert(v[i].at && (!i || v[i].at>v[i-1].at));
        }
        assert(v[0].scanOp && v[1].scanOp>v[0].scanOp && v[1].scanOp==v[2].scanOp && !v[3].scanOp);
        assert(v[0].source==v[2].source && (shared || v[2].source==v[3].source) && v[0].source!=v[1].source);
        std::fprintf(stderr,"SCAN-RX shared=%d blocked=%u delivered=%zu\n",int(shared),unsigned(count),h.heard.size());
    }
    h.activate(s,false);
    advance(s,timer/1000+10000);
    s.sleep();
}
#endif

// Start before 143. The phone listens per its own 129. Driver delivery of 41 cannot prove reception.
template<class Backend> void idleDiscovery(const char *name,const uint8_t (&plan)[16],
                                           uint32_t bitmap,unsigned offset,const Sample *otherTree=nullptr) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    join36(s);
    auto &ap=s.access;
    Skywalk h(s.e);
    assert(s.listeningOn()==spec(36,116));
    const auto epoch=timer/1000;
    h.setup(s,true,false,36);
    Handset listener(h.other,reinterpret_cast<const uint8_t *>(h.bssid)+4);
    listener.clock={epoch,0};
    for (unsigned i=0;i<16;++i) {
        listener.wire[i]=plan[i];
        listener.op[i]=plan[i]==36 ? 116 : plan[i]==149 ? 128 : plan[i]==6 ? 81 : 0;
    }
    const auto start=epoch+16*slotUs;
    // A second listener keeps the observed cross-tree phase. Matching slot numbers neither prove receipt nor suppress TX.
    Handset sparse(h.other,listener.bssid);
    const auto eighth=start+8*slotUs;
    if (otherTree) {
        const auto &v=*otherTree;
        const auto boundary=eighth+v.us-(64-v.down)*tu;
        sparse.clock={boundary-16*slotUs,uint16_t((v.counter&~3u)-64)};
        memcpy(sparse.wire,powerSave,16);
        for (unsigned i=0;i<16;++i) sparse.op[i]=sparse.wire[i] ? classes[i] : 0;
        assert(sparse.clock.counter(eighth+v.us)==v.counter && sparse.clock.down(eighth+v.us)==v.down);
    }
    ap.listener=[&](ChannelSpec rf,const uint8_t *p,unsigned n){
        listener.listen(timer/1000,rf,p,n);
        if (otherTree && timer/1000>=start) sparse.listen(timer/1000,rf,p,n);
    };
    appleSlots(s,h,plan);
    s.request([&]{ h.automatic(s.e,bitmap,offset); });
    // Use a complete cycle excluding the initial 36 window open at enable.
    if (otherTree) {
        const auto rx=eighth+otherTree->us;
        advance(s,rx);
        // Sending PSF on 6 leaves the peer's advertised TLV 18 unchanged.
        auto psf=mi(sparse.address,sparse.root,sparse.bssid,6,sparse.wire,sparse.op);
        psf[30]=0;
        sparse.clock.stamp(psf,rx);
        h.expectedChannel=6;
        assert(s.listeningOn()==ChannelSpec(6));
        s.injectTimed(psf,6,rx);
        s.earlyHint();
    }
    advance(s,start+16*slotUs-1);
    unsigned open=0,heard=0;
    for (const auto &w:h.windows)
        if (64<=w.number && w.number<128) open|=1u<<(w.number/4-16);
    for (const auto &v:listener.announcements) {
        if (v.at<start || v.packet[30]!=3) continue;
        const auto i=listener.clock.index(v.at);
        assert(v.at>=listener.clock.slotStart(v.at)+offset && (bitmap&(1u<<i)));
        assert(!memcmp(v.packet.data()+10,h.mine.bytes,6) && !(heard&(1u<<i)));
        heard|=1u<<i;
    }
    std::fprintf(stderr,"IDLE %s 41=%04x MI=%04x\n",name,open,heard);
    check((open&0x500)==0x500,name,"Off-channel discovery in slots 8 and 10 must deliver 41 to the system");
    check((heard&0x500)==0x500,name,"The phone must receive MI on channels 6 and 149 in slots 8 and 10");
    unsigned expected=0;
    for (unsigned i=0;i<16;++i) if (plan[i] && (bitmap&(1u<<i))) expected|=1u<<i;
    check((open&expected)==expected && heard==expected,name,"Receive one broadcast per slot selected by 225, both on home channel 36 and off channel");
    if (otherTree)
        assert(h.heard.size()==1 && !h.heard.front()[30] && sparse.announcements.empty());
    // Change destination alone. Another peer's unicast must not count as broadcast even with identical RF, clock and body.
    if (!listener.announcements.empty()) {
        const auto &sample=listener.announcements.back();
        auto directed=sample.packet;
        memcpy(directed.data()+4,listener.address.bytes,6);
        directed[9]^=0x20;
        const auto count=listener.announcements.size();
        listener.listen(sample.at,listener.channel(sample.at),directed.data(),unsigned(directed.size()));
        check(listener.announcements.size()==count,name,"Announcements to other addresses must not count as broadcast reception");
    }
    assert(!h.asking && !h.logged && !h.cached && linkUp);
    ap.listener={};
    h.activate(s,false);
    advance(s,timer/1000+10000);
    assert(!h.open && h.windows.size()==h.ends.size() && ap.dozeFrames==ap.wakeFrames);
    s.sleep();
}

template<class Backend> void run() {
    // 225 offsets measured in the same receive slot, afTx #2444 and #2509 respectively.
    idleDiscovery<Backend>("P0-2/#332",sparse717,UINT32_MAX,25700,&drift332);
    idleDiscovery<Backend>("P0-2/#344",sparse36,UINT32_MAX,29300,&drift344);
    idleDiscovery<Backend>("P0-1/gap",gaps36,UINT32_MAX,17700);
    idleDiscovery<Backend>("P0-1/idle",idle36,UINT32_MAX,36800);
    idleDiscovery<Backend>("P0-1/passive",idle36,0x500,36800);
    fullResponses<Backend>();
    for (auto mode:{PendingDelete::Scan,PendingDelete::ScanReplace,PendingDelete::ScanRevoke})
        resetDeletes<Backend>(mode);
    for (unsigned group=0;group<3;++group) scanDelete<Backend>(group);
    scanDelete<Backend>(0,ScanBa::Revoke);
    scanDelete<Backend>(0,ScanBa::Replace);
    scanDelete<Backend>(0,ScanBa::Renew);
    scanDelete<Backend>(0,ScanBa::Across);
    scanDelete<Backend>(0,ScanBa::EndRenewed);
#ifdef WA_EVENT_PROBE
    scanRejectedActions<Backend>(false);
    scanRejectedActions<Backend>(true);
    electionEvidence<Backend>();
    airEvidence<Backend>();
#endif
    for (auto how:{Answer::Lost,Answer::Silent,Answer::NextContact,Answer::Late,Answer::No37,Answer::No38,Answer::Rebuild})
        handshake<Backend>(how);
    for (auto mode:{PendingDelete::Keep,PendingDelete::Revoke,PendingDelete::Renew}) resetDeletes<Backend>(mode);
    incoming<Backend>(false);
    incoming<Backend>(true);
    receiverDecides<Backend>();
    scanGap<Backend>(false);
    scanGap<Backend>(true);
    six<Backend>();
    landing<Backend>(false,true);
    landing<Backend>(false);
    landing<Backend>(true);
    for (const auto &v:changes) alreadyOpen<Backend>(v);
    differentTrees<Backend>();
    replan<Backend>();
    for (const auto v:{Cut::Here,Cut::Width,Cut::Next,Cut::Narrow,Cut::Gone,Cut::Refused,Cut::NoGrant})
        cutoff<Backend>(v);
    realShift<Backend>();
    std::fprintf(stderr,"OK No stray TX on channel or width change, refusal, expired grant or true phase shift\n");
    outlier<Backend>();
    lateSocial<Backend>(false);
    lateSocial<Backend>(true);
    lateSocial<Backend>(true,true);
    coherentSamples<Backend>();
    wrap<Backend>(false);
    wrap<Backend>(true);
}
}
