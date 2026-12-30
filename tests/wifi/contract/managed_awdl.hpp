#pragma once

// Managed-only regressions. The manager sees 41/43/237 and queues. Firmware selects grants and slices independently.
namespace managed_awdl {
using namespace discovery_tests;
using field::until;

// Even home channel and width may require a grant. Omit unsupported 20 MHz slots from both announcements.
inline void sameChannelNeedsGrant() {
    struct Booked : SoftwareRadio<> {
        bool permits(ChannelSpec c,bool shared) const override { return !shared && c==ChannelSpec(161); }
    };
    auto host=networkHost<Booked>();
    auto &s=*host;
    s.connect();
    DataManager h;
    h.install(s,true,161);
    s.e.direct.sink.input=DataManager::input;
    s.e.direct.sink.complete=DataManager::finish;
    s.e.direct.sink.running=DataManager::running;
    for (unsigned i=0;i<16;++i) h.slot(i,i==2 ? 6 : i==3 ? 149 : 161);
    s.request([&]{
        assert(!s.e.directRequest(true,129,h.sequence));
        h.automatic(s.e,UINT32_MAX);
    });
    s.denyVisit=true;
    h.activate(s);
    s.tick(300);
    assert(h.windows.empty() && s.access.broadcasts.empty() && !s.awayTunes);
    const auto psf=h.neighbour();
    s.injectAt(psf,161);
    s.tick(2);
    assert(h.heard.empty());
    s.denyVisit=false;
    s.grantDelayUs=5000;
    for (unsigned i=0;!s.awayTunes;++i) { assert(i<1600); s.tick(); }
    assert(h.windows.empty());
    for (unsigned i=0;s.access.broadcasts.empty();++i) { assert(i<1300); s.tick(); }
    assert(h.windows.size()==1 && h.windows.front().channel==161 && h.received41.front()>=s.grantedStart);
    const auto &p=s.access.broadcasts.front().bytes;
    assert(p.size()>157 && p[125]==161);
    for (unsigned slot:{2u,3u})
        assert(!p[82+2*slot] && !p[83+2*slot] && !p[125+2*slot] && !p[126+2*slot]);
    s.injectAt(psf,161);
    s.tick(2);
    assert(h.heard.size()==1);
    s.denyVisit=true;
    until(s,[&]{ return !h.open && !s.access.asleep; });
    // Interface identity persists. Home link alone cannot deliver direct announcements after an on-channel visit ends.
    s.tick(80);
    s.injectAt(h.neighbour(20),161);
    s.tick(2);
    assert(h.heard.size()==1);
    assert(h.ends.size()==1 && linkUp);
    s.sleep();
}

// Same adjacent pair. Only periodic announcements in the first, a configured peer in the second.
// System checks actual 41/237. Firmware separately checks prediction and request arrival times.
enum class Margin { Tight, Enough, Unknown, ExpireWhileWaiting, MoreScan, LessScan, Shared };
inline void competingWindows(Margin margin) {
    struct Firmware : SoftwareRadio<> {
        uint64_t remaining=UINT64_MAX;
        uint64_t remainingScan(const ScanPlan &,const ScanSchedule &,uint32_t cursor) const override {
            assert(cursor==0xb500);
            return remaining;
        }
    };
    auto host=networkHost<Firmware>();
    auto &s=*host;
    Skywalk h(s.e);
    s.firmwarePm=true;
    s.connect();
    const auto epoch=timer;
    h.setup(s,true,false);
    constexpr uint8_t low[16]={6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6};
    field::cache(s,h,low);
    appleSlots(s,h,{});
    const auto scans=s.access.searches;
    const auto results=s.scanStatus.size();
    const auto timeout=timer+20000000000ull;
    s.holdScan();
    s.requestScan({1,161});
    until(s,[&]{ return s.access.searches>scans; });
    assert(!h.open && s.access.searches==scans+1);
    const auto openings=h.windows.size();
    const auto departures=s.departures();
    constexpr uint64_t slotNs=65536000;
    const unsigned position=unsigned((timer-epoch)/slotNs)+2;
    uint8_t plan[16]{};
    plan[position%16]=margin==Margin::Shared ? 161 : 149;
    plan[(position+1)%16]=6;
    appleSlots(s,h,plan);
    s.request([&]{ h.automatic(s.e,1u<<(position%16),1000); });
    // Both windows precede 441 expiry. With scan resume reserved, 60 ms fits only this one and 400 ms allows waiting.
    const auto at=epoch+position*slotNs+1000000;
    // Borrow the shared home window for only 30 ms.
    const auto allowance=margin==Margin::Shared ? 30000 : margin==Margin::Tight ? 60000 :
                         margin==Margin::LessScan ? 95000 : 400000;
    s.remaining=margin==Margin::Unknown ? 0 : (timeout-at)/1000-allowance;
    s.finishScan();
    s.tick();
    timer=at;
    s.tick(3);
    if (margin==Margin::Unknown) {
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(h.windows.size()==openings && s.access.searches==scans+2 && !s.scanStatus.back());
    } else if (margin==Margin::LessScan) {
        // Commit to returning in 95 ms. Lower scan demand while waiting cannot extend the selected window.
        assert(!h.open && s.access.searches==scans+1);
        const auto latest=timeout/1000-s.remaining;
        s.remaining-=60000;
        // Wake the worker 5 ms late next window. Base both prediction and request on actual wake time.
        const auto woke=epoch+(position+1)*slotNs+5000000;
        timer=woke;
        until(s,[&]{ return h.open; });
        assert(s.requestedStart==s.checkedStart && s.requestedStart>=woke/1000);
        assert(h.windows.back().channel==6 && s.grantedEnd==latest-s.returnDelay);
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(h.windows.size()==openings+1 && s.access.searches==scans+2 && !s.scanStatus.back());
    } else if (margin==Margin::MoreScan) {
        // The selected next window no longer fits after remaining scan time increases.
        assert(!h.open && s.access.searches==scans+1 && s.scanStatus.size()==results);
        s.remaining+=360000;
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(h.windows.size()==openings && s.access.searches==scans+2 && !s.scanStatus.back());
    } else if (margin==Margin::ExpireWhileWaiting) {
        assert(!h.open && s.access.searches==scans+1 && s.scanStatus.size()==results);
        timer=timeout;
        s.announce();
        s.tick(3);
        assert(s.scanStatus.size()==results+1 && s.scanStatus.back()==0xe00002d6u);
        assert(h.windows.size()==openings && s.access.searches==scans+1);
    } else {
        until(s,[&]{ return h.open || s.access.searches>scans+1; });
        const unsigned expected=margin==Margin::Shared ? 161 : margin==Margin::Tight ? 149 : 6;
        assert(h.open && h.windows.back().channel==expected);
        if (margin==Margin::Shared) assert(s.departures()==departures);
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(h.windows.size()==openings+1 && s.access.searches==scans+2 && !s.scanStatus.back());
    }
    assert(!h.wrongState && linkUp);
    s.sleep();
}

// Unassociated firmware can require fresh grants, return early or refuse a window.
inline void standaloneLimits() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.singleSolo=true;
    s.soloStart=1000;
    s.soloReturn=4000;
    Skywalk h(s.e);
    h.setup(s,false,false);
    assert(h.windows.size()==1 && h.windows.front().number==0);
    const auto first=s.grantedEnd;
    const auto next=first+4000;
    assert(first>timer/1000 && next-timer/1000<=65536);
    timer=first*1000;
    until(s,[&]{ return !h.open; });
    assert(h.ends.size()==1 && h.ends.front()==uint32_t(first));
    // Window two lacks entry and drain time. Firmware rejects three. Drain consumes all remaining time in four.
    s.soloStart=62000;
    timer=(next+1000)*1000;
    s.tick(2);
    assert(!h.open && s.grantedEnd==first);
#ifdef WA_EVENT_PROBE
    // Check the driver's stated reason too. A session guard might mask a missing estimate by rejecting an invalid request.
    bool tooShort=false;
    for (const auto &r:s.e.port->radio.proximity.data.step.log.decision) {
        if (r.event!=wa::StepTrace::Arbitration || r.at<next) continue;
        assert(r.flags==wa::RadioDecision::Home && r.limit==wa::RadioDecision::TooShort);
        tooShort=true;
    }
    assert(tooShort);
#endif
    s.soloStart=0;
    s.denyVisit=true;
    timer=(next+65536+1000)*1000;
    s.tick(2);
    assert(!h.open && s.grantedEnd==first);
    s.denyVisit=false;
    s.soloReturn=65536;
    timer=(next+2*65536+1000)*1000;
    s.tick(2);
    assert(!h.open && s.grantedEnd==first);
    s.soloReturn=4000;
    timer=(next+3*65536+1000)*1000;
    until(s,[&]{ return h.open; });
    assert(h.windows.size()==2 && h.windows.back().number==16 && s.grantedEnd==first+4*65536);
    assert(!h.wrongState && !s.access.dozeFrames && !s.access.wakeFrames);
    s.sleep();
}

// Firmware changes only TX queue occupancy. Return pending frames and deliver the next after recovery within this grant.
inline void directPressure() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.directCapacity=3;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    Skywalk::Packet first{h.ethernet(true)},second{h.ethernet(true)};
    auto submit=[&](Skywalk::Packet *p) { s.request([&]{ assert(h.offer(&p,1)==1); }); };
    s.holdDirect();
    submit(&first);
    until(s,[&]{ return s.heldDirectCount()==1; });
    const auto opened=h.windows.size();
    assert(h.open && !first.disposed && s.access.directFrames.size()==1);
    s.directCapacity=0;
    submit(&second);
    s.tick(3);
    assert(h.open && s.heldDirectCount()==1 && s.access.directFrames.size()==1);
    s.releaseDirect();
    s.tick(3);
    assert(first.disposed && first.success && !second.disposed && s.access.directFrames.size()==1);
    s.directCapacity=1;
    s.tick(4);
    assert(h.open && h.windows.size()==opened && h.returned==2 && second.disposed && second.success);
    assert(s.access.directFrames.size()==2);
    s.sleep();
}

// Pause only the first destination and refill one per completion. The other must finish promptly.
inline void peerPressure() {
    Pair a;
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    auto &b=a.second;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && b.requestPeer(s,0));
    until(s,[&]{ return a.cached && b.cached; });
    s.directCapacity=1;
    s.pausedPeer=a.other;
    assert(a.offer(s,1) && a.offer(s,2) && b.offer(s,3));
    s.tick(4);
    const auto &frames=s.access.directFrames;
    assert(a.open && a.done==std::vector<uint64_t>{3} && frames.size()==1);
    b.check(frames[0].bytes);
    s.pausedPeer={};
    s.holdDirect();
    assert(b.offer(s,4));
    until(s,[&]{ return s.heldDirectCount()==1; });
    for (unsigned i=1;i<=3;++i) {
        assert(frames.size()==i+1);
        if (i==2) b.check(frames[i].bytes);
        else a.check(frames[i].bytes);
        s.completeDirect();
        s.tick(2);
    }
    assert(a.open && (a.done==std::vector<uint64_t>{3,1,4,2}));
    s.releaseDirect();
    s.sleep();
}

// Either frame fits alone. Together they exceed the window. Only the backend knows remaining airtime for the first.
inline void queuedFrameDeadline() {
    struct Tight : SoftwareRadio<> {
        unsigned serviceTime(Kind kind,unsigned) const override {
            return kind==Kind::Network ? 3000 : 100;
        }
    };
    auto host=networkHost<Tight>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    s.holdDirect();
    s.grantLimitUs=5000;
    Skywalk::Packet first{h.ethernet(true)},second{h.ethernet(true)};
    Skywalk::Packet *list[]={&first,&second};
    s.request([&]{ assert(h.offer(list,2)==2); });
    until(s,[&]{ return !s.access.directFrames.empty(); });
    assert(h.open && s.heldDirectCount()==1 && s.frameDeadline==s.grantedEnd);
    const auto windows=h.windows.size();
    s.tick(2);
    assert(s.heldDirectCount()==1 && !first.disposed && !second.disposed);
    s.releaseDirect();
    s.grantLimitUs=0;
    until(s,[&]{ return h.returned==2; });
    assert(first.success && second.success && h.windows.size()>windows && s.access.directFrames.size()==2);
    s.sleep();
}

// Device refusal after admission implies no departure, return or rest.
inline void refusedVisit() {
    struct Refusing : SoftwareRadio<> {
        uint64_t refusedId=0;
        Submission begin(const VisitRequest &v) override {
            assert(v.home.primary==161);
            refusedId=v.id;
            return Submission::Refused;
        }
    };
    auto host=networkHost<Refusing>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    const auto posted=h.received41.size();
    s.request([&]{ h.automatic(s.e,0xffff,1000); });
    until(s,[&]{ return s.refusedId!=0; });
    assert(h.received41.size()==posted && !h.open && linkUp);
    assert(!s.access.dozeFrames && !s.access.wakeFrames && s.io.runtime->available());
#ifdef WA_EVENT_PROBE
    auto &io=s.e.port->radio.proximity;
    assert(io.trace.slots);
    const auto &row=io.trace.latest();
    assert(row.operation==s.refusedId && (row.flags&ClockTrace::Submitted));
    assert(!(row.flags&(ClockTrace::Granted|ClockTrace::Restored)) && !row.restored);
    assert(!io.data.counters[DirectChannel::AwayHome] && !io.data.step.home.since);
#endif
    s.sleep();
}

// Distinguish actual grant, early firmware termination and host recall via delivered windows and packet returns.
enum class FirmwareEnd { NoGrant, EmptyGrant, Delayed, Preempted };
inline void firmwareVisits(FirmwareEnd mode) {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.startDelay=10000;
    s.returnDelay=15000;
    s.stayLimit=20000;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    const auto n=h.received41.size();
    assert(n==h.received43.size());
    s.interruptVisit=mode==FirmwareEnd::NoGrant;
    s.rejectInterval=mode==FirmwareEnd::EmptyGrant;
    if (mode==FirmwareEnd::Delayed) s.grantDelayUs=5000;
    Skywalk::Packet tx{h.ethernet(true)};
    auto *p=&tx;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    if (mode==FirmwareEnd::Delayed) {
        until(s,[&]{ return s.grantedStart!=0; });
        assert(!h.open && !tx.disposed && s.access.directFrames.empty());
        assert(task.deadline<=s.grantedStart*1000+1000000);
    }
    const bool granted=mode==FirmwareEnd::Delayed || mode==FirmwareEnd::Preempted;
    if (granted) {
        until(s,[&]{ return h.open; });
        assert(h.received41.back()>=s.grantedStart && s.grantedEnd==s.requestedStart+20000);
        until(s,[&]{ return tx.disposed; });
        assert(tx.success && h.returned==1);
        if (mode==FirmwareEnd::Preempted) s.interruptVisit=true;
    }
    until(s,[&]{ return s.access.wakeFrames>0; });
    assert(!s.access.asleep && !h.open && linkUp);
    assert(h.received41.size()==n+granted && h.received43.size()==n+granted);
    if (mode==FirmwareEnd::Preempted) assert(h.received43.back()<s.grantedEnd);
    if (mode!=FirmwareEnd::Delayed) assert(s.visitRecalls==unsigned(mode==FirmwareEnd::EmptyGrant));
    if (!granted) {
        assert(!tx.disposed && s.access.directFrames.empty());
        s.rejectInterval=false;
        until(s,[&]{ return tx.disposed; });
        assert(tx.success && h.returned==1 && h.received41.size()==n+1);
    }
    s.sleep();
}

// Deliver within a short async grant, then challenge the observer with a forged full-window end.
inline void lateShortGrant() {
    phone::Replay<SoftwareRadio<>> r(9728);
    auto &s=r.s;
    auto &a=r.a;
    r.anchor();
    s.delayTune(10841);
    s.grantLimitUs=13500;
    r.plan(phone::full);
    r.send(r.start+18000,1);
    r.at(r.start+31000);
    assert(s.landedUs>r.start && s.grantedEnd==s.landedUs+s.grantLimitUs && !a.open);
    assert(a.windows.back().number==r.base && a.ends.back()==uint32_t(s.grantedEnd));
    phone::Receipt trace{{{r.base,a.windows.back().flags,a.received41.back()}},
                         {{a.ends.back(),a.received43.back()}},r.phone.received};
    assert(trace.pairs() && trace.delivered(r.tx) && trace.inWindow() && trace.within(s.grantedEnd));
    trace.closes[0].until=uint32_t(r.start+phone::slotUs);
    assert(!trace.within(s.grantedEnd));
}

inline void shortGrant() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    Skywalk h(s.e);
    prepareLinked(s,h,149);
    Skywalk::Packet tx{h.ethernet(true)};
    auto *p=&tx;
    // Accept a long request but grant only 80 us asynchronously. Listening fits, one data frame cannot.
    s.grantLimitUs=80;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    until(s,[&]{ return h.open; });
    const auto end=s.grantedEnd;
    assert(h.windows.back().channel==149 && end>timer/1000 && end-timer/1000<=80);
    assert(task.deadline<=timer+1000000 && s.access.directFrames.empty());
    s.tick();
    assert(s.access.directFrames.empty() && !tx.disposed);
    until(s,[&]{ return !h.open; });
    assert(h.ends.back()==uint32_t(end) && s.access.directFrames.empty());
    s.grantLimitUs=0;
    until(s,[&]{ return tx.disposed; });
    assert(tx.success && h.returned==1 && s.access.directFrames.size()==1);
    s.sleep();
}

// Two HE80 models. The second requires short unmerged slices and longer service between slices.
inline void scanSettings() {
    struct Short : SoftwareRadio<> {
        static constexpr ScanSchedule stationScans() {
            return {74000,83000,0};
        }
    };
    auto host=networkHost<Short>();
    auto &s=*host;
    s.firmwarePm=true;
    s.connect();
    const auto linked=timer;
    const auto count=s.access.searches;
    const auto done=s.scanStatus.size();
    s.holdScan();
    s.requestScan({1,161});
    until(s,[&]{ return s.access.searches==count+1; });
    assert(timer-linked<74000000);
    s.finishScan();
    const auto restored=timer;
    until(s,[&]{ return s.access.searches==count+2; });
    assert(timer-restored>=83000000);
    until(s,[&]{ return s.scanStatus.size()==done+1; });
    assert(!s.scanStatus.back());
    s.holdScan();
    s.requestScan({1});
    until(s,[&]{ return s.access.searches==count+3; });
    timer+=76000000;
    s.tick(3);
    assert(s.scanStatus.size()==done+2 && s.scanStatus.back()==0xe00002d6u);
    s.finishScan();
    s.tick(10);
    assert(s.scanStatus.size()==done+2 && linkUp);
    s.sleep();
}

// Distinguish unspecified threshold, explicit zero and Tahoe's initial connection value.
inline void linkDefaults() {
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    d.radio.defaultRts=960;
    associatedBudget(d);
    d.worker.linkPolicy.owner=d.link;
    d.step();
    assert(d.radio.radioRts()==960);
    d.worker.linkPolicy.rts=0;
    d.step();
    assert(!d.radio.radioRts());
    wa::tahoe::LinkRequests tahoe{};
    tahoe.changed(d.link);
    d.worker.linkPolicy=tahoe.snapshot();
    d.step();
    assert(d.radio.radioRts()==2347);
}

// Whole-request firmware. Check protection via first scan, 237, AP notifications and later windows
// without reading the coordinator's scan cursor, state or deadline.
inline void wholeScan(bool notify) {
    struct Whole : SoftwareRadio<> {
        static constexpr ScanSchedule stationScans() {
            return {0,0,200000};
        }
    };
    auto host=networkHost<Whole>();
    auto &s=*host;
    s.firmwarePm=!notify;
    // The backend selects scan RTS independently of firmware ownership of power notices.
    s.departureRts=768;
    s.connect();
    const auto linked=timer;
    Skywalk h(s.e);
    h.setup(s,true,false);
    appleSlots(s,h,{});
    until(s,[&]{ return !h.open; });
    const auto first=s.access.searches, wakes=s.access.wakeFrames;
    const auto reports=s.scanStatus.size();
    s.holdScan();
    s.requestScan({1,161});
    s.tick();
    assert(timer<linked+200000000 && s.access.searches==first && !s.access.dozeFrames);
    until(s,[&]{ return s.access.searches>first; });
    assert(timer-linked>=200000000 && s.access.searches==first+1 && !s.access.dozeFrames);
    assert(s.radioRts()==768);
    // 441 specifies 45 ms rest. Distinguish scan completion, physical return and PM0 completion.
    s.holdReturn();
    s.finishScan();
    until(s,[&]{ return s.scanStatus.size()>reports; });
    assert(s.scanStatus.size()==reports+1 && !s.scanStatus.back() && s.access.wakeFrames==wakes);
    if (notify) s.holdNext();
    s.finishReturn();
    auto recovered=timer;
    s.tick(3);
    assert(s.access.wakeFrames==wakes+unsigned(notify));
    constexpr uint8_t plan[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    s.request([&]{ h.automatic(s.e,0xffff,1000); });
    appleSlots(s,h,plan);
    if (notify) {
        s.tick(55);
        assert(!s.departures() && !h.open);
        recovered=timer;
        s.receipt(true);
    }
    until(s,[&]{ return s.departures()!=0; });
    assert(timer-recovered>=45000000 && s.access.searches==first+1);
    until(s,[&]{ return h.open; });
    assert(h.windows.back().channel==149 && s.scanStatus.size()==reports+1 && linkUp);
    s.sleep();
}

// Initial scan protection cannot block direct traffic after joining.
inline void independentHome() {
    struct Independent : SoftwareRadio<> {
        ScanSchedule scanSchedule(ScanSchedule) override {
            return {0,0,300000u};
        }
    };
    auto host=networkHost<Independent>();
    auto &s=*host;
    s.connect();
    const auto linked=timer;
    Skywalk h(s.e);
    h.setup(s,true,false);
    s.request([&]{ h.automatic(s.e,0xffff,1000); });
    appleSlots(s,h,{149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149});
    until(s,[&]{ return s.departures()>0; });
    const auto elapsed=timer-linked;
    assert(elapsed<150000000);
    until(s,[&]{ return h.open && h.windows.back().channel==149; });
    s.sleep();
}

// Whole-scan delegation can change at runtime. Keep the accepted cursor's contract and refresh next round.
inline void scanModeChange() {
    struct Switching : SoftwareRadio<> {
        bool whole=false;
        ScanSchedule scanSchedule(ScanSchedule def) override {
            return whole ? ScanSchedule{} : def;
        }
    };
    auto host=networkHost<Switching>();
    auto &s=*host;
    s.firmwarePm=true;
    s.connect();
    const auto searches=s.access.searches;
    const auto reports=s.scanStatus.size();
    s.holdScan();
    s.requestScan({1,161});
    until(s,[&]{ return s.access.searches>searches; });
    s.whole=true;
    s.finishScan();
    until(s,[&]{ return s.scanStatus.size()>reports; });
    assert(s.access.searches==searches+2 && !s.scanStatus.back());
    s.requestScan({1,161});
    until(s,[&]{ return s.scanStatus.size()>reports+1; });
    assert(s.access.searches==searches+3 && !s.scanStatus.back() && linkUp);
    s.sleep();
}

inline void unlinkedSlices() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.returnBands=true;
    const auto searches=s.access.searches;
    const auto reports=s.scanStatus.size();
    s.requestScan({1,161});
    until(s,[&]{ return s.scanStatus.size()>reports; });
    assert(s.access.searches==searches+2 && !s.scanStatus.back() && !s.access.dozeFrames && !s.access.wakeFrames);
    s.sleep();
}

inline void bandSlices() {
    struct Bands : SoftwareRadio<> {
        static constexpr ScanSchedule stationScans() {
            return {900000,40000,200000};
        }
        static const Region &defaults() {
            static const Region region=[] {
                auto r=testBand;
                for (unsigned ch:{1,2,3,4,5,6,7,8,9,10,11,12,13,36,40,44,48,52,56,60,64,149,153,157,161,165})
                    if (!r.find(ch)) r.rules[r.count++]={uint8_t(ch),0,ch<52 || ch>64,true,ch>=52 && ch<=64};
                return r;
            }();
            return region;
        }
        Bands() : SoftwareRadio<>(defaults()) {}
    };
    auto host=networkHost<Bands>();
    auto &s=*host;
    s.paired=true;
    s.stayLimit=1000000;
    Skywalk h(s.e);
    s.preserveScanPeers=s.manageSettings=s.firmwarePm=true;
    s.protectIp=true;
    s.connect();
    h.setup(s,true,false);
    constexpr uint8_t high[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    field::cache(s,h,high);
    assert(s.radioRts()==32);
    const auto writes=s.commandsFor(false);
    appleSlots(s,h,high);
    // Charging 25 remaining channels exceeds 20 s. One actual slice leaves room for a 149 visit.
    const auto searches=s.access.searches;
    const auto results=s.scanStatus.size();
    s.requestScan({1,2,3,4,5,6,7,8,9,10,11,12,13,36,40,44,48,52,56,60,64,149,153,157,161,165});
    until(s,[&]{ return s.access.searches>searches; });
    until(s,[&]{ return h.open || s.access.searches>searches+1; });
    assert(h.open && h.windows.back().channel==149 && s.access.searches==searches+1);
    assert(s.grantedEnd>s.requestedStart && s.grantedEnd-s.requestedStart<=65536);
    until(s,[&]{ return s.scanStatus.size()>results; });
    assert(s.access.searches==searches+2 && s.scanStatus.size()==results+1 && !s.scanStatus.back());
    assert(s.scansWithPeers==2 && s.detachAttempts()==0);
    assert(s.commandsFor(false)==writes && s.radioRts()==32);
    assert(linkUp && !h.wrongState);
    h.activate(s,false);
    until(s,[&]{ return s.detachAttempts()==1; });
    s.sleep();
}

// Firmware may retain peers across bands or prepare asynchronously. Both deliver 41 independently of individual peers.
enum class Binding { Resident, Delayed, Cancel };
inline void peerLifecycle(Binding mode) {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.stablePeers=mode==Binding::Resident;
    if (!s.stablePeers) s.preparationReply=PeerResult::Pending;
    Skywalk a(s.e);
    prepareLinked(s,a,6);
    Skywalk::Packet tx{a.ethernet(true)};
    auto *packet=&tx;
    s.request([&]{ assert(a.offer(&packet,1)==1); });
    until(s,[&]{ return a.cached; });
    assert(a.notifications==std::vector<unsigned>{1});
    until(s,[&]{ return a.open; });
    assert(a.windows.back().channel==6 && !s.preparations && s.access.directFrames.empty());
    s.tick(4);
    if (!s.stablePeers) {
        assert(s.preparations && a.open && !tx.disposed && s.access.directFrames.empty());
        if (mode==Binding::Cancel) {
            assert(a.requestPeer(s,2));
            until(s,[&]{ return !a.cached && tx.disposed; });
            assert(!tx.success && s.access.directFrames.empty() && s.detachAttempts()==1);
            assert(a.notifications.back()==3);
            s.sleep();
            return;
        }
        s.preparationReply=PeerResult::Applied;
    }
    until(s,[&]{ return tx.disposed; });
    assert(a.open && tx.success && s.access.directFrames.size()==1);
    assert(s.access.directFrames.back().channel==6 && a.notifications.size()==1);
    if (s.stablePeers) assert(!s.preparations);
    s.sleep();
}

// Identity registered. Reject or delay resource grants. Observe firmware calls and 51 only.
#ifdef WA_HT20
inline void pendingPhyUpdate() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    DataManager a;
    a.start(s);
    s.preparationReply=PeerResult::Pending;
    const auto request=[&](uint8_t op,uint8_t mcs) {
        uint8_t req[464]{1};
        req[4]=op;
        memcpy(req+8,a.heard.front().data()+10,6);
        memcpy(req+14,a.echo,2);
        const uint8_t ht[]={45,26,0xce,0x11,0x1b,mcs};
        memcpy(req+16,ht,sizeof ht);
        req[68]=1; req[69]=16; req[70]=req[71]=3;
        for (unsigned i=0;i<16;++i) { req[76+12*i]=1; req[80+12*i]=6; req[84+12*i]=8; }
        s.request([&]{ assert(!s.e.directRequest(true,143,req)); });
    };
    a.waiting=true;
    request(0,0xff);
    until(s,[&]{ return s.preparations>0; });
    // Same channel, width and 143 generation, changed MCS only. Withdraw old async work first.
    request(6,0x0f);
    s.tick(4);
    assert(!a.cached && s.detachAttempts()==1 && s.bindings==2);
    s.preparationReply=PeerResult::Applied;
    until(s,[&]{ return a.cached; });
    assert(a.notifications.size()==1 && s.directPeerPhy().htMcs[0]==0x0f);
    s.sleep();
}
#endif

enum class PrepareCase { Add, Update, Retry, PendingHome, PendingAway, PendingAdd };
inline void preparationFailure(PrepareCase mode) {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.connect();
    s.preserveScanPeers=true;
    DataManager a;
    a.start(s,true);
    const auto plan=[&](uint8_t ch) {
        for (unsigned i=0;i<16;++i) a.slot(i,ch);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    };
    plan(0);
    until(s,[&]{ return !a.open; });
    const uint8_t target=mode==PrepareCase::PendingAway || mode==PrepareCase::Retry ? 6 : 161;
    const bool add=mode==PrepareCase::Add || mode==PrepareCase::PendingAdd;
    const bool fresh=add || mode==PrepareCase::Update;
    if (!add) {
        assert(a.requestPeer(s,0,target));
        until(s,[&]{ return a.cached; });
    }
    const auto notices=a.notifications.size();
    if (fresh) {
        plan(target);
        until(s,[&]{ return a.open; });
        assert(a.requestPeer(s,add ? 0 : 6,target));
    }
    s.preparationReply=mode==PrepareCase::Add || mode==PrepareCase::Update || mode==PrepareCase::Retry ?
                       PeerResult::Refused : PeerResult::Pending;
    if (mode==PrepareCase::PendingAway) s.grantLimitUs=12000;
    if (!fresh) plan(target);
    until(s,[&]{ return s.preparations>0; });
    // On home, honor the device's 4 ms absent an earlier protocol event. Query the same identity again this window.
    if (mode==PrepareCase::PendingHome) assert(task.deadline==timer+4000000);
    s.tick(5);
    assert(a.open && a.notifications.size()==notices && s.access.directFrames.empty());
    const auto attempts=s.preparations;
    if (mode==PrepareCase::PendingAway) until(s,[&]{ return !a.open; }); // Grant expired, schedule still valid.
    plan(0);
    until(s,[&]{ return !a.open && !s.access.asleep; });
    s.tick(8);
    assert(a.notifications.size()==notices && !a.wrongState);
    if (s.preparationReply==PeerResult::Refused) assert(attempts==1);
    if (s.preparationReply==PeerResult::Pending)
        assert(s.detachAttempts()==1 && !s.servesPeer(161));
    if (mode==PrepareCase::Retry) assert(!s.detachAttempts());
    s.preparationReply=PeerResult::Applied;
    if (mode==PrepareCase::PendingAdd) {
        // Preparation cancelled. Confirm the original request only in a new overlap.
        plan(target);
        until(s,[&]{ return a.cached; });
        assert(a.open);
    } else if (fresh) {
        // Fresh 143 can retry without reusing a rejected completion.
        assert(a.requestPeer(s,6,target));
        until(s,[&]{ return a.notifications.size()==notices+1; });
    }
    assert(a.cached && a.offer(s,92));
    plan(target);
    until(s,[&]{ return !a.done.empty(); });
    assert(a.done==std::vector<uint64_t>{92} && a.notifications.size()==notices+fresh);
    assert(s.access.directFrames.size()==1 && s.access.directFrames.back().channel==target);
    assert(!a.wrongState && linkUp);
    s.sleep();
}

// This synthetic grant covers at most two adjacent windows. No real device limits are implied.
enum class SpanMode { Single, Both, Short, Replan, NoPeer, RefuseSecond, NewPeerSchedule, Pending };
inline void adjacentWindows(SpanMode mode) {
    struct Paired : SoftwareRadio<> {
        unsigned frameUs=0;
        unsigned serviceTime(Kind kind,unsigned) const override {
            return kind==Kind::Network ? frameUs : 200;
        }
    };
    auto host=networkHost<Paired>();
    auto &s=*host;
    s.paired=mode!=SpanMode::Single;
    s.singleSolo=true;
    s.startDelay=2000;
    s.returnDelay=5000;
    s.stayLimit=90000; // About 33 ms remain in the first slot. Revoke the grant within the second.
    s.firmwarePm=true;
    s.stablePeers=mode!=SpanMode::Pending;
    if (mode==SpanMode::Short) s.grantLimitUs=5000;
    Skywalk a(s.e);
    s.connect();
    a.setup(s,true,false);
    uint8_t high[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    field::cache(s,a,high);
    s.request([&]{ a.automatic(s.e,0); });
    appleSlots(s,a,high);
    until(s,[&]{ return a.open && a.windows.back().channel==149; });
    const auto first=a.windows.back().number;
    const auto starts=a.received41.size(),ends=a.received43.size();
    const auto limit=s.grantedEnd;
    assert(s.departures()==1 && s.access.asleep);
    if (mode==SpanMode::Pending) s.preparationReply=PeerResult::Pending;
    if (mode==SpanMode::Replan) {
        // Schedule generation changed with both channel assignments intact.
        high[(field::slot(a)+4)%16]=6;
        appleSlots(s,a,high);
    }
    if (mode==SpanMode::NoPeer) assert(a.requestPeer(s,6,6));
    if (mode==SpanMode::RefuseSecond) a.refuse=true;
    Skywalk::Packet packet{a.ethernet(true)};
    auto *pending=&packet;
    phone::Handset receiver(a.other,reinterpret_cast<const uint8_t *>(a.bssid)+4);
    receiver.clock=a.localTree;
    memset(receiver.wire,149,16);
    memset(receiver.op,128,16);
    s.access.handset=[&](ChannelSpec rf,const uint8_t *p,unsigned n) {
        return receiver.receive(timer/1000,rf,p,n);
    };
    // Even on availability failure, verify existing 43s, returns and ownership individually.
    const auto finish=[&](unsigned extra) {
        assert(!a.open && a.received41.size()==starts+extra && a.received43.size()==ends+extra+1);
        assert(a.lost==unsigned(mode==SpanMode::RefuseSecond));
        assert(s.departures()==1 && s.access.dozeFrames==1 && s.access.wakeFrames==1);
        assert((mode==SpanMode::Pending)==bool(s.preparations) && !s.detachAttempts());
        assert(!a.wrongState && linkUp);
        s.access.handset={};
    };
    const bool second=mode==SpanMode::Both || mode==SpanMode::Replan ||
                      mode==SpanMode::NewPeerSchedule || mode==SpanMode::Pending;
    if (second) {
        s.request([&]{ assert(a.offer(&pending,1)==1); });
        // Submit neither unknown nor oversized airtime. Recheck next window without needing new data.
        s.tick(3);
        assert(!packet.disposed && s.access.directFrames.empty());
        if (mode==SpanMode::Both) assert(s.frameDeadline>timer/1000 && s.frameDeadline<limit);
        s.frameUs=70000;
        s.tick(3);
        assert(!packet.disposed && s.access.directFrames.empty());
        if (mode==SpanMode::NewPeerSchedule) {
            // An announcement still needs window two. Reject the stale destination even if hardware stays ready.
            s.request([&]{ a.automatic(s.e,1u<<((field::slot(a)+1)%16)); });
            assert(a.requestPeer(s,6,6));
        }
        until(s,[&]{ return a.received41.size()>starts || !s.access.asleep; });
        if (mode==SpanMode::Replan && !phone::check(s.access.asleep && a.received41.size()==starts+1,
                          "adjacentWindows","An unrelated slot update must allow a second window under the original grant")) {
            assert(!s.access.asleep && !packet.success && receiver.received.empty());
            std::fprintf(stderr,"DETAIL adjacentWindows 41=%zu/2 delivered=%zu\n",
                         a.windows.size()-starts+1,receiver.received.size());
            finish(0);
            s.sleep();
            return;
        }
        assert(s.access.asleep && a.received41.size()==starts+1 && s.grantedEnd==limit && s.departures()==1);
        assert(a.open && a.windows.back().number==uint16_t(first+4));
        assert(a.received43.size()==ends+1 && a.received43.back()<=a.received41.back());
        if (mode==SpanMode::Pending) {
            // A logical 43 does not release peers under the same physical grant.
            assert(s.preparations && !s.detachAttempts());
            s.preparationReply=PeerResult::Applied;
        }
        s.frameUs=100;
        s.tick(4);
        if (mode==SpanMode::NewPeerSchedule) {
            assert(!packet.disposed && s.access.directFrames.empty());
            assert(a.requestPeer(s,6,149));
        }
        until(s,[&]{ return packet.disposed; });
        assert(packet.success && s.access.directFrames.size()==1 && a.windows.back().number==uint16_t(first+4));
        assert(!receiver.missed && receiver.received.size()==1 && receiver.received.front().packet==packet.bytes);
    }
    until(s,[&]{ return !s.access.asleep; });
    finish(second);
    s.sleep();
}

// System rejection, scan takeover, grant clipping and absence cut visits short. Same-master sub-TU adjustments preserve them.
enum class Segment { Full, Refused, Scan, Short, Hole, Narrow, Drift, Yield };
inline void continuousVisits(Segment mode) {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.paired=s.firmwarePm=true;
    s.startDelay=2000;
    s.returnDelay=5000;
    s.stayLimit=1500000;
    if (mode==Segment::Short) s.grantLimitUs=145000;
    Skywalk a(s.e);
    s.connect();
    a.setup(s,true,false);
    uint8_t local[16]{},peer[16]{};
    const unsigned base=mode==Segment::Yield ? 0 : 8;
    for (unsigned i=base;i<base+6;++i) local[i]=peer[i]=149;
    if (mode==Segment::Hole) peer[base+3]=0;
    if (mode==Segment::Yield) {
        peer[0]=0;
        for (unsigned i=2;i<6;++i) local[i]=peer[i]=0;
    }
    // First cache MI has AW16, down=60. Phone uses its own TX clock.
    const phone::Clock source{timer/1000-4*phone::tu,16};
    field::cache(s,a,peer);
    if (mode==Segment::Drift) a.elect(s,1,a.current.fw);
    s.request([&]{ a.automatic(s.e,mode==Segment::Yield ? 1 : 0); });
    if (mode==Segment::Narrow) {
        for (unsigned i=0;i<16;++i) a.slot(i,local[i]);
        a.sequence[5+3*(base+3)]|=0x10000u|2u; // Same primary, explicit 20 MHz in window four.
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    } else appleSlots(s,a,local);
    until(s,[&]{ return a.open && a.windows.back().channel==149; });
    if (mode==Segment::Narrow) assert(a.windows.back().flags&0x400u);
    assert(field::slot(a)==base+unsigned(mode==Segment::Yield));
    const auto first=a.windows.size()-1;
    const auto limit=s.grantedEnd;
    const auto expected=mode==Segment::Full || mode==Segment::Drift ? 6u : mode==Segment::Yield ? 1u :
                        mode==Segment::Scan || mode==Segment::Refused ? 2u : 3u;
    const auto reports=s.scanStatus.size();
    if (mode==Segment::Scan || mode==Segment::Refused) {
        until(s,[&]{ return a.received41.size()==first+2; });
        if (mode==Segment::Scan) s.requestScan({1});
        else a.refuse=true;
    }
    if (mode==Segment::Drift) {
        const auto at=source.epoch+6*phone::slotUs+29*phone::tu+161;
        phone::advance(s,at);
        assert(a.received41.size()==first+3 && s.listeningOn().primary==149);
        a.expectedChannel=149;
        uint8_t op[16]{};
        for (unsigned i=0;i<16;++i) if (peer[i]) op[i]=128;
        auto frame=phone::mi(a.other,a.other,reinterpret_cast<const uint8_t *>(a.bssid)+4,149,peer,op);
        source.stamp(frame,at);
        frame[22]=0xb0;
        s.injectTimed(frame,149,at);
    }
    until(s,[&]{ return s.access.wakeFrames==1; });
    assert(!a.open && !a.wrongState && a.lost==unsigned(mode==Segment::Refused));
    const auto count=a.received41.size()-first;
    assert(count && a.received43.size()==first+count);
    if (mode==Segment::Drift) {
        if (!phone::check(count==expected,"continuousVisits","Sub-TU clock corrections must preserve all six windows"))
            std::fprintf(stderr,"DETAIL continuousVisits 41=%zu 43=%zu expected=%u\n",
                         count,a.received43.size()-first,expected);
    } else assert(count==expected);
    assert(s.departures()==1 && s.grantedEnd==limit);
    for (unsigned i=1;i<count;++i) {
        assert(a.windows[first+i].number==uint16_t(a.windows[first].number+4*i));
        assert(a.received43[first+i-1]<=a.received41[first+i]);
    }
    if (mode==Segment::Short || mode==Segment::Hole || mode==Segment::Full || mode==Segment::Narrow)
        assert(a.ends.back()==uint32_t(limit));
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.discovery.at(2+wa::tahoe::DiscoveryProbe::ContinuedWindows)==count-1);
#endif
    if (mode==Segment::Scan) {
        until(s,[&]{ return s.scanStatus.size()>reports; });
        assert(!s.scanStatus.back() && s.scanStatus.size()==reports+1);
    }
    s.sleep();
}

// All four outcomes return the packet. Update peer activity only from reports. Reclamation alone cannot count as ACK.
inline void directResults() {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    Skywalk a(s.e);
    prepareLinked(s,a,149);
    s.holdDirect();
    unsigned count=0;
    for (auto result:{TxResult::Reclaimed,TxResult::Sent,TxResult::Failed,TxResult::Confirmed}) {
        Skywalk::Packet tx{a.ethernet(true)};
        auto *packet=&tx;
        const auto before=a.lastCompletion;
        s.request([&]{ assert(a.offer(&packet,1)==1); });
        until(s,[&]{ return s.heldDirectCount()==1; });
        assert(!tx.disposed && !tx.completed);
        s.completeDirect(result);
        until(s,[&]{ return tx.disposed; });
        ++count;
        assert(a.returned==count && s.access.directFrames.size()==count);
        if (count<=2) assert(!tx.completed && a.reports.empty() && a.lastCompletion==before);
        else assert(tx.completed && tx.success==(count==4) && a.lastCompletion>before);
    }
    s.releaseDirect();
    assert((a.reports==std::vector<unsigned>{0,1}) && !a.wrongState);
    s.sleep();
}

inline void stationResults() {
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d);
    const auto bytes=echo(d.localMac,false);
    d.radio.holdData();
    d.radio.observe();
    const auto base=d.radio.metrics.station;
    unsigned count=0;
    for (auto result:{TxResult::Reclaimed,TxResult::Sent,TxResult::Failed,TxResult::Confirmed}) {
        assert(d.packets.put(d.link,bytes.data(),unsigned(bytes.size())));
        d.step();
        ++count;
        assert(d.access.outbound==count);
        d.radio.completeOne(result);
        d.run(2);
        d.radio.observe();
        const auto &v=d.radio.metrics.station;
        assert(v.send==base.send+count && v.good==base.good+(count==4) && v.failed==base.failed+(count>=3));
    }
    d.radio.resumeData();
}

// Use the software TX path. Unconfirmed PM1 blocks scan but still requires PM0 recovery.
inline void unconfirmedDoze(TxResult result) {
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d,true);
    const auto before=d.access.searches;
    d.radio.holdNext();
    assert(d.scan()==Admission::Yes);
    d.run(2);
    assert(d.access.asleep && d.access.searches==before);
    d.radio.receipt(result);
    d.run(7);
    assert(d.access.searches==before && d.ui.trace.scanFailures==1 && d.access.wakeFrames==1 &&
           !d.access.asleep && d.machine->available());
}

// Managed scan departs asynchronously. Release RF only after a confirmed PM0 on return.
inline void unconfirmedWake(TxResult result) {
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d);
    auto &r=*d.machine;
    d.radio.bookScan=true;
    d.radio.holdScan();
    assert(d.scan()==Admission::Yes);
    d.run(2);
    assert(!d.access.wakeFrames && r.pull({d.link},false)==Pull::All);
    assert(d.radio.beginReservedScan());
    d.radio.holdNext();
    d.radio.finishScan();
    d.run(2);
    assert(d.access.wakeFrames==1 && r.pull({d.link},false)==Pull::Stop);
    d.radio.receipt(result);
    assert(!r.update(d.now+=1000));
    assert(!r.available() && r.pull({d.link},false)==Pull::Stop);
    d.stop(Cause::Hardware);
    assert(d.ui.trace.scanAcks==1);
}

// Hold home completion before departure request. Distinguish old returns, reservation start and physical return.
inline void reservedStation(bool scanning,bool reserve,bool isolated) {
    VirtualVisit hw;
    hw.managed=true;
    hw.tuned=161;
    hw.defer=!isolated;
    if (reserve && isolated) hw.answer=Submission::Reserved;
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d);
    auto &r=*d.machine;
    r.background={};
    d.radio.firmwarePm=true;
    d.radio.canIsolate=isolated;
    d.radio.bookScan=reserve;
    const Flow sta{d.link},peer{33,{Interface::Direct,1,0}};
    const auto packet=echo(d.localMac,false);
    auto send=[&]{ assert(d.packets.put(d.link,packet.data(),unsigned(packet.size()))); };
    d.radio.holdData();
    send();
    d.step();
    assert(d.access.outbound==1);
    const auto before=d.access.searches;
    uint64_t visit=0;
    if (scanning) {
        d.radio.holdScan();
        assert(d.scan()==Admission::Yes);
    } else {
        assert(r.attach(peer,161,hw));
        visit=r.requestVisit(visiting(peer,d.now),hw);
        assert(visit);
    }
    auto submitted=[&]{ return scanning ? d.access.searches!=before : hw.submitted!=0; };
    d.run(2);
    if (!isolated) {
        assert(!submitted() && r.pull(sta,scanning)==Pull::Stop);
        d.radio.completeOne();
        d.run(2);
        if (!scanning) hw.drained();
    }
    assert(submitted() && !d.access.dozeFrames);
    if (reserve && isolated) {
        assert(r.pull(sta,false)==Pull::All);
        send();
        d.step();
        assert(d.access.outbound==2);
        if (scanning) assert(d.radio.beginReservedScan());
    }
    if (!scanning) {
        assert(hw.work.id==visit && r.pull(peer,false,visit)==Pull::Stop);
        hw.tuned=149;
        assert(r.readyVisit(visit,149,d.now,d.now+40000));
    }
    assert(r.pull(sta,false)==Pull::Stop && r.send(sta,d.now,packet.data(),unsigned(packet.size()))==Offer::Busy);
    d.radio.resumeData();
    d.step();
    assert(r.pull(sta,false)==Pull::Stop);
    if (scanning) {
        d.radio.holdReturn();
        d.radio.finishScan();
        d.run(2);
        assert(d.ui.trace.completed && r.pull(sta,false)==Pull::Stop);
        d.radio.finishReturn();
    } else assert(hw.home(r));
    d.run(3);
    assert(!d.access.wakeFrames && r.pull(sta,false)==Pull::All);
}

// Stop submissions on firmware acceptance and tune asynchronously. Accept AP downlink tagged home while awaiting grant.
inline void pendingVisitDownlink() {
    VirtualVisit hw;
    hw.managed=true;
    hw.tuned=161;
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d);
    auto &r=*d.machine;
    const Flow sta{d.link},peer{33,{Interface::Direct,1,0}};
    const auto reply=echo(d.localMac,true);
    auto down=data(d.access.address,d.localMac,false,false);
    down.resize(30);
    down.insert(down.end(),reply.begin()+12,reply.end());
    const auto sent=d.access.outbound,received=d.incoming;
    assert(r.attach(peer,161,hw));
    const auto id=r.requestVisit(visiting(peer,d.now),hw);
    d.run(2);
    assert(id && hw.submitted==1 && hw.work.id==id && hw.tuned==161);
    auto checkBlocked=[&] {
        const auto packet=echo(d.localMac,false);
        assert(!r.available() && r.pull(sta,false)==Pull::Stop);
        assert(r.send(sta,d.now,packet.data(),unsigned(packet.size()))==Offer::Busy);
        assert(d.access.outbound==sent);
    };
    checkBlocked();
    auto foreign=down;
    foreign[10]^=2;
    d.radio.injectAt(foreign,161);
    d.radio.injectAt(down,149);
    d.step();
    assert(d.incoming==received);
    d.radio.injectAt(down,161);
    d.step();
    assert(d.incoming==received+1 && d.payload==reply);
    checkBlocked();
    assert(r.pull(peer,false,id)==Pull::Stop);
    hw.tuned=149;
    assert(r.readyVisit(id,149,d.now,d.now+40000));
    d.radio.injectAt(down,161);
    d.step();
    assert(d.incoming==received+1);
    assert(r.cancelVisit(id));
    d.step();
    assert(hw.recalls==1);
    d.radio.injectAt(down,161);
    d.step();
    assert(d.incoming==received+1);
    checkBlocked();
    assert(hw.home(r));
    d.radio.injectAt(down,161);
    d.step();
    assert(d.incoming==received+2 && d.payload==reply && r.pull(sta,false)==Pull::All);
}

// This device can queue address maintenance for the same home link in firmware.
// Reservation permits normal traffic. Independent home RX remains available after scan starts.
inline void reservedAddress() {
    auto host=std::make_unique<Desktop<SoftwareRadio<>>>();
    auto &d=*host;
    associatedBudget(d);
    d.radio.canIsolate=d.radio.bookScan=d.radio.firmwarePm=true;
    d.machine->background={};
    d.radio.holdScan();
    d.radio.holdNext();
    const auto packet=arp(d.localMac,false);
    assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
    d.step();
    assert(d.access.outbound==1);
    const auto searches=d.access.searches;
    assert(d.scan()==Admission::Yes);
    d.run(2);
    assert(d.access.searches==searches+1 && d.machine->pull({d.link},false)==Pull::All);
    assert(d.radio.beginReservedScan());
    assert(d.machine->pull({d.link},false)==Pull::Stop);
    d.radio.receipt(true);
    const auto reply=gatewayReply(d.access);
    assert(reply.size()>=14);
    auto down=data(d.access.address,reply.data(),false,false);
    down.resize(30);
    down.insert(down.end(),reply.begin()+12,reply.end());
    d.injectFrame(down);
    d.step();
    assert(d.incoming && d.payload==arp(d.localMac,true) && !d.machine->available());
    d.radio.finishScan();
    d.run(4);
    assert(d.ui.trace.completed==1 && d.machine->available() && !d.access.wakeFrames);
}

// Keep Apple's cache. Vary the link, need for a supplemental scan and backend retention across scans.
inline void stationChange(bool independent,bool preserve,bool otherAp) {
    auto host=networkHost<SoftwareRadio<>>();
    auto &s=*host;
    s.independentPeers=independent;
    s.preserveScanPeers=preserve;
    s.connect();
    Skywalk a(s.e);
    a.setup(s,true,false);
    appleSlots(s,a,{});
    constexpr uint8_t slots[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    field::cache(s,a,slots);
    assert(a.cached && s.bindings==1 && !s.detachAttempts());
    s.request([&]{ assert(!s.e.leave(false)); });
    s.tick(10);
    assert(!linkUp && a.cached && s.detachAttempts()==unsigned(!independent));
    const auto searches=s.access.searches;
    if (otherAp) {
        s.access.address=router;
        s.access.channel=1;
    }
    s.connect();
    assert((s.access.searches>searches)==otherAp);
    const unsigned removed=!independent || (otherAp && !preserve);
    assert(s.detachAttempts()==removed && a.cached && a.notifications.size()==1);
    assert(s.access.directFrames.empty());
    appleSlots(s,a,slots);
    Skywalk::Packet tx{a.ethernet(true)};
    auto *packet=&tx;
    s.request([&]{ assert(a.offer(&packet,1)==1); });
    until(s,[&]{ return tx.disposed; });
    assert(tx.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==149);
    assert(s.bindings==1+removed && !a.wrongState);
    assert(a.requestPeer(s,2));
    until(s,[&]{ return !a.cached; });
    assert(s.detachAttempts()==removed+1 && a.notifications.back()==3);
    s.sleep();
}

inline void scenarios() {
    for (auto mode:{Segment::Full,Segment::Refused,Segment::Scan,Segment::Short,
                   Segment::Hole,Segment::Drift,Segment::Yield}) continuousVisits(mode);
#ifdef WA_VHT80
    continuousVisits(Segment::Narrow);
#endif
    sameChannelNeedsGrant();
    linkDefaults();
    struct Independent : SoftwareRadio<> {
        Independent() { independentPeers=preserveScanPeers=true; }
    };
    phone::scanDelete<Independent>(0,phone::ScanBa::Preserve);
    directWhileLeaving<Independent>();
    directResults();
    stationResults();
    pendingVisitDownlink();
    reservedAddress();
    for (auto missing:{TxResult::Reclaimed,TxResult::Sent}) {
        unconfirmedDoze(missing);
        unconfirmedWake(missing);
    }
    stationChange(false,true,false);
    stationChange(true,false,false);
    stationChange(true,false,true);
    stationChange(true,true,true);
    for (bool scan:{false,true})
        for (bool reserve:{false,true})
            for (bool isolated:{false,true}) reservedStation(scan,reserve,isolated);
#ifdef WA_HT20
    pendingPhyUpdate();
#endif
    for (auto mode:{PrepareCase::Add,PrepareCase::Update,PrepareCase::Retry,
                   PrepareCase::PendingHome,PrepareCase::PendingAway,PrepareCase::PendingAdd}) preparationFailure(mode);
    for (auto mode:{SpanMode::Single,SpanMode::Both,SpanMode::Short,SpanMode::Replan,
                   SpanMode::NoPeer,SpanMode::RefuseSecond,SpanMode::NewPeerSchedule,SpanMode::Pending})
        adjacentWindows(mode);
    for (auto b:{Binding::Resident,Binding::Delayed,Binding::Cancel}) peerLifecycle(b);
    standaloneLimits();
    directPressure();
    peerPressure();
    queuedFrameDeadline();
    refusedVisit();
    for (auto mode:{FirmwareEnd::NoGrant,FirmwareEnd::EmptyGrant,FirmwareEnd::Delayed,FirmwareEnd::Preempted})
        firmwareVisits(mode);
    shortGrant();
    lateShortGrant();
    scanSettings();
    wholeScan(true);
    wholeScan(false);
    independentHome();
    scanModeChange();
    unlinkedSlices();
    bandSlices();
    for (auto margin:{Margin::Tight,Margin::Enough,Margin::Unknown,Margin::ExpireWhileWaiting,
                      Margin::MoreScan,Margin::LessScan,Margin::Shared})
        competingWindows(margin);
}
}
