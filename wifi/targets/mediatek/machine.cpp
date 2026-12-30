#include "machine.hpp"
#include "description.hpp"

namespace wa::mt7922 {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
using V=mt792x::VisitTrace;
#endif
bool Machine::configure(const LinkPolicy &p,bool home) {
    // Disable only the rejected option. Escalate fallback failures to device recovery. Preserve actual
    // command replies across cache hits.
    constexpr uint16_t normal=2347;
    const uint16_t threshold=home ? p.rtsOr(normal) : normal;
    const bool save=home && p.dynamicPower && !p.realtime && !session.station().needsHome();
#ifdef WA_EVENT_PROBE
    auto &seen=session.linkObservation;
    const auto record=[](auto &reply,SettingResult r,uint32_t requested) {
        // Preserve the firmware's original reply across cache hits and fallback.
        if (!r.hasStatus) return;
        if (reply.count!=UINT32_MAX) ++reply.count;
        reply.status=r.status;
        reply.target=requested;
    };
#endif
    auto &refused=session.linkRefusals;
    if (!refused.rts) {
        const auto r=table.setRts(threshold);
#ifdef WA_EVENT_PROBE
        record(seen.rtsReply,r,threshold);
#endif
        if (r.state==Setting::Fault) return false;
        refused.rts=r.state==Setting::Refused;
        if (refused.rts && table.setRts(normal).state!=Setting::Applied) return false;
    }
    if (!refused.power) {
        const auto r=table.setPowerSave(save);
#ifdef WA_EVENT_PROBE
        record(seen.powerReply,r,save);
#endif
        if (r.state==Setting::Fault) return false;
        refused.power=r.state==Setting::Refused;
        if (refused.power && table.setPowerSave(false).state!=Setting::Applied) return false;
    }
#ifdef WA_EVENT_PROBE
    const auto rts=refused.rts ? normal : threshold;
    const bool saving=!refused.power && save;
    if (seen.owner!=p.owner) { seen.rts=normal; seen.power=false; }
    if (seen.rts!=rts || seen.power!=saving) ++seen.changes;
    if (seen.rts!=rts && seen.watchTight!=seen.watchNormal) {
        if (rts==seen.watchTight) ++seen.tight;
        if (rts==seen.watchNormal) ++seen.normal;
    }
    if (seen.power!=saving) ++(saving ? seen.enabled : seen.disabled);
    seen.owner=p.owner; seen.rts=rts; seen.power=saving;
#endif
    return true;
}

#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
void Machine::guard(Cost::GuardEvent event,uint32_t value) {
    auto *log=pipe.visit.cost;
    if (!log) return;
    const auto scan=session.observedScan();
    const auto tree=uint32_t(airLog.plan.session);
    const auto boot=pipe.visit.boot;
    if (log->guards) {
        const auto &p=log->guard[(log->guards-1)%Cost::guardCount];
        if (p.boot==boot && p.operation==direct.id && p.scan==scan && p.session==tree &&
            p.event==event && p.state==value) return;
    }
    const auto flags=unsigned(direct.id!=0) | unsigned(session.policy.dynamicPower)<<1 |
        unsigned(session.policy.realtime)<<2 | unsigned(session.linkObservation.power)<<3 |
        unsigned(session.linkRefusals.power)<<4 | unsigned(session.linkRefusals.rts)<<5;
    const auto at=event==Cost::Served ? dataProbe.step.home.since : watch.observed(polledUs);
    log->guard[log->guards++%Cost::guardCount]={at,direct.id,scan,boot,tree,event,value,flags,restMinUs};
}
#endif

bool Machine::depart(uint32_t scanRestUs) {
    if (power!=Power::Idle || scanReturn) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    restMinUs=scanRestUs;
    pipe.visit.homeCh=session.station().home().primary;
    guard(Cost::SyncStart);
#else
    (void)scanRestUs;
#endif
    const bool ok=configure(session.policy,false);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    guard(Cost::SyncEnd,ok);
    guard(Cost::Draining);
    if (tx.empty()) guard(Cost::Drained);
#endif
    return ok;
}

// Share STA management sequences. Send descriptors, basic rates, WCID and results through the original TX
// ring.
bool Machine::notifyAp(bool doze,uint64_t now) {
    const auto &sta=session.station();
    if (!sta.id() || !sta.home().primary || !tx.empty()) return false;
    uint8_t frame[24];
    const auto n=wa_wifi_manage_wide(&sta.current(),session.stationAddress().bytes,
        doze ? Action::Doze : Action::Awake,session.stationSequence(),&card.description().phy,0,0,false,false,frame,sizeof frame);
    if (n!=sizeof frame) return false;
    if (!++powerSerial) ++powerSerial;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    guard(doze ? Cost::Doze : Cost::Wake);
    if (direct.id) pipe.visit.record(doze ? V::Prepare : V::Wake);
#endif
    const auto result=send({sta.id(),powerSerial,Kind::Power},now,sta.home(),frame,sizeof frame);
    if (result==Offer::Busy) return true;
    if (result!=Offer::Queued) return false;
    power=doze ? Power::WaitDoze : Power::WaitWake;
#ifdef WA_AWDL
    // Defer RX2 only after switching home and queuing PM0. Preserve prior rights before scans and visits.
    pipe.holdNetwork=!doze && direct.id && restored;
#ifdef WA_EVENT_PROBE
    if (pipe.holdNetwork) pipe.visit.wakeSample(device.queues().networkPrefix(),false,wakeRetried);
#endif
#endif
#ifdef WA_RADIO_PROBE
    if (!doze) observation.wake(sta.id(),powerSerial);
#endif
#ifdef WA_EVENT_PROBE
    if (scanReturn) session.meter.submitted();
#endif
    return true;
}

// Send PM0 after reaching home. Return the operation ID only on matching successful acknowledgment.
bool Machine::restore(uint64_t now) {
#ifdef WA_AWDL
    // Process packets queued at the first failure with admission closed. Subsequent PM0 cannot authorize
    // them retroactively.
    if (power==Power::NeedWake && pipe.beforeRetry) return true;
#endif
    if (power==Power::NeedWake) return notifyAp(false,now);
    if (power==Power::WaitWake) return true;
    if (power!=Power::Confirmed) return false;
    power=Power::Idle;
    const auto scan=scanReturn;
    scanReturn=0;
    if (scan) return reportHome(scan,scanner.homeChannel());
#ifdef WA_AWDL
    return reportHome(0,direct.home);
#else
    return false;
#endif
}

bool Machine::reportHome(uint64_t scan,ChannelSpec home,ChannelSpec listening) {
#ifdef WA_AWDL
    const bool ok=scan ? session.returned(scan,home) : session.returnedVisit(direct.id,home,listening);
#ifdef WA_EVENT_PROBE
    if (ok && scan && home.primary && restMinUs) guard(Cost::Served,1);
    if (scan && pipe.visit.slice && pipe.visit.slice->id==scan) {
        if (ok) pipe.visit.slice->returned=restMinUs ? dataProbe.step.home.since : pipe.visit.now();
        pipe.visit.slice=nullptr;
    }
#endif
    return ok;
#else
    (void)listening;
    return session.returned(scan,home);
#endif
}

bool Machine::updateRegion(const Region &next) {
    // CE has no separate reply. Success requires MCU DMA descriptor return for domain and all power
    // fragments.
    return pipe.applyDomain(next);
}

bool Machine::start(mt792x::Origin origin,BlockAckPolicy owners,BlockAckPolicy directOwners) {
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
    rxClock={};
    pipe.rxNow=watch.readUs;
#endif
    if (!device.start(origin)) return false;
    // Freeze effective channels for system queries and traffic before submitting domain and power tables.
    if (!card.identify(description(device.boot,true,owners,directOwners))) {
        device.boot.step="capabilities";
        device.boot.result="radio-description";
        return false;
    }
    device.boot.step="radio-setup";
    device.boot.result="setup-incomplete";
    if (!pipe.start(card.region)) return false;
    device.boot.step="online";
    device.boot.result="ok";
    session.initialAddress(device.address.bytes);
    return true;
}

bool Machine::changeAddress(const MacAddress &previous,const MacAddress &next) {
    return device.live() && !table.active() &&
           pipe.interface(previous.bytes,false) && pipe.interface(next.bytes,true);
}

bool Machine::shutdown(Cause reason) {
    const bool disabled=interrupts.stop();
    const bool stopping=session.stop(reason);
    const bool safe=device.stop(disabled && pipe.healthy() && reason!=Cause::Hardware);
    return stopping && safe && session.quiet();
}

void Machine::frame(const mt792x::Rx &rx,const uint8_t *p) {
    // Trust entry matches and PN only on confirmed hardware decryption. Never expose descriptor key fields
    // on misses.
    const bool opened=rx.ccmp128();
#ifdef WA_RADIO_PROBE
    const auto &ap=session.station().current();
    auto *sample=rx.band==ChannelSpec(ap.channel).band ?
        observation.frame(p,rx.size,rx.channel,rx.signal,ap.bssid) : nullptr;
    const auto &link=session.station().stats;
    const auto delivered=link.receive, dropped=link.drops;
#endif
    // Group frames may use AP or associated group entries. Only the AP entry carries the unicast PTK.
    const auto peer=mappings.find({session.station().id()});
    if (!rx.rawGroup && rx.cipher &&
        (!opened || !peer.has(rx.wcid) || (!(p[4]&1) && rx.wcid!=peer.unicast))) {
        ++session.ignored;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (mt792x::DirectRxProbe::matches(p,rx.size)) ++pipe.directProbe.cipherDrops;
        const auto &facts=pipe.facts;
        pipe.visit.received(pipe.visit.now(),facts.tick,facts.hasTick,rx.channel,rx.wcid,facts.bss,facts.addressType,
                            7,rx.size>=2 && (p[1]&8),false,false);
#endif
#ifdef WA_BA_PROBE
        if (*p==0xd0) ++pipe.baProbe.cipherDrops;
#endif
#ifdef WA_RADIO_PROBE
        observation.deliver(sample,rx.size,false,true,false);
#endif
        return;
    }
    Reception frame{p,rx.size,{rx.band,rx.channel},rx.signal,
                    scanner.accepts(rx.channel) ? scanner.owner() : 0};
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
    frame.moment=rxClock.observe(pipe.takenUs ? pipe.takenUs : watch.observed(checked),
                                 pipe.facts.tick,pipe.facts.hasTick);
#endif
#ifdef WA_EVENT_PROBE
    frame.instant={pipe.facts.tick,pipe.facts.hasTick,pipe.takenLane};
#endif
    frame.format={rx.aggregation==2 ? RxFormat::Aggregate : rx.aggregation==1 ? RxFormat::Single :
                  RxFormat::Unknown,rx.isHt20(),rx.phyMode(),rx.widthMHz(),rx.rxStreams()};
    if (rx.rawGroup) frame.ciphertext=true;
    else if (opened) frame.security={rx.pn,1,rx.key,rx.hasPn,rx.split,{}};
    else frame.security={0,0,0,0,rx.split,{}};
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    using Air=mt792x::AirProbe;
    const auto raw=pipe.facts;
    const bool local=mt792x::DirectRxProbe::matches(p,rx.size) && secondary.valid() &&
                     !__builtin_memcmp(secondary.bytes,p+4,6);
    const auto arrival=local ? watch.observed(checked) : 0;
    const auto duplicates=dataProbe.counters[DirectChannel::DataRetry];
    const auto accepted=dataProbe.counters[DirectChannel::DataRx];
    const auto previous=airLog.count;
    const auto echoes=homeProbe.echo.total;
#endif
    [[maybe_unused]] const auto result=session.receive(frame);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Annotate only synchronous marked echoes or downlink rejected in this check. Deferred drains cannot
    // borrow a newer RXD.
    const auto &receipt=homeProbe.reception;
    if (result!=Dispatch::Ignored && pipe.visit.cost && rx.size>=24 && (*p&12)==8 && (p[1]&3)==2 &&
        (receipt.reject || echoes!=homeProbe.echo.total) && rx.channel==session.station().home().primary &&
        !__builtin_memcmp(p+10,session.station().current().bssid,6)) {
        auto &v=pipe.visit;
        auto &h=v.cost->home;
        const auto tag=receipt.reject ? receipt.rejectedTag :
            homeProbe.echo.events[echoes%EchoTrace::capacity].tag;
        const auto flags=uint8_t(unsigned(raw.hasTick) | ((p[1]&0x28u)>>2) | ((p[4]&1u)<<2) | (unsigned(power)<<4));
        const auto i=h.rxs++%mt792x::HomeTrace::rxCount;
        h.context[i]=v.network;
        h.context[i].signal=rx.signal;
        h.rx[i]={tag,v.operation,v.slice ? v.slice->id : 0,
            v.emptyUs,v.edgeUs,v.pollUs,v.taken,v.boot,raw.tick,uint16_t((p[23]<<4)|(p[22]>>4)),
            receipt.head,rx.wcid,rx.size,v.ring,rx.channel,raw.bss,
            uint8_t(*p==0x88 && rx.size>=26 ? p[24]&15 : 255),flags,receipt.reject,rx.phy,rx.aggregation};
    }
    // Store only time and TID for the preceding AP unicast on this connection. Omit addresses and payload.
    if (rx.size>=24 && (*p==8 || *p==0x88) && (p[1]&3)==2 && !(p[4]&1) &&
        rx.channel==session.station().home().primary && session.station().id() &&
        !__builtin_memcmp(p+4,session.stationAddress().bytes,6) &&
        !__builtin_memcmp(p+10,session.station().current().bssid,6)) {
        auto &n=pipe.visit.network;
        n.previousData=pipe.visit.taken;
        n.hasTick=raw.hasTick;
        n.previousTick=raw.tick;
        n.previousTid=*p==0x88 && rx.size>=26 ? p[24]&15 : 255;
    }
    if (pipe.visit.operation || pipe.visit.cmd || local || *p==0xd0 || (rx.size>=24 && (p[4]&1))) {
        const auto handled=pipe.visit.now();
        const bool data=mt792x::DirectRxProbe::matches(p,rx.size);
        const bool action=rx.size>=30 && p[0]==0xd0 && p[24]==127 && !p[25] && p[26]==23 && p[27]==242 && p[28]==8;
        const bool ap=rx.size>=24 && session.station().id() &&
                      !__builtin_memcmp(p+10,session.station().current().bssid,6);
        // 0 other, 1 local, 2 direct multicast, 3 announcement, 4 AP downlink, 5 AP beacon, 6 other direct,
        // 7 security rejection.
        const uint8_t type=data ? (local ? 1 : (p[4]&1) ? 2 : 6) : action ? 3 :
                           ap && (*p&12)==8 && (p[1]&3)==2 ? 4 : ap && *p==0x80 ? 5 : 0;
        const bool queued=(data && accepted!=dataProbe.counters[DirectChannel::DataRx]) ||
                          (action && previous!=airLog.count);
        V::RxFormat format{};
        if (local) {
            format.number=uint16_t((uint16_t(p[23])<<4)|(p[22]>>4));
            format.length=rx.size;
            format.phy=rx.phy;
            format.aggregation=rx.aggregation;
            if (*p==0x88 && rx.size>=26) format.tid=p[24]&15;
        } else if (type==5) format.tim=uint8_t(table.beaconHint(p,rx.size,rx.channel));
        pipe.visit.received(handled,raw.tick,raw.hasTick,rx.channel,rx.wcid,raw.bss,raw.addressType,
                            type,rx.size>=2 && (p[1]&8),queued,duplicates!=dataProbe.counters[DirectChannel::DataRetry],
                            format);
    }
    if (local) {
        const auto phase=scanner.running() ? Air::Scan : !direct.id ? Air::Home : restored ? Air::Restored :
            returning ? Air::Returning : tuning.primary ? Air::Tuning : tuned.primary ? Air::Tuned : Air::Before;
        pipe.airProbe.record(raw,rx,arrival,phase,p[1]&8,duplicates!=dataProbe.counters[DirectChannel::DataRetry],
                             accepted!=dataProbe.counters[DirectChannel::DataRx]);
    }
#endif
#ifdef WA_RADIO_PROBE
    // Aggregated delivery may release other buffered frames. Compare only the current hardware-decrypted
    // legacy unicast.
    const bool comparable=opened && !rx.key && rx.hasPn && !rx.split && !ap.ht.active();
    observation.deliver(sample,rx.size,link.receive!=delivered,false,link.drops!=dropped,p,comparable ? rx.pn : 0);
#endif
}

void Machine::txDone(mt792x::TxFree receipt) {
    const auto token=receipt.token(),wcid=receipt.wcid;
    const bool ok=!receipt.status();
    Ticket task;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    const bool released=tx.release(token,ok,wcid,task);
    pipe.visit.returned(token,wcid,released);
    if (!released) return;
    if (task.kind==Kind::Power || task.kind==Kind::Announcement)
        pipe.visit.homeReturned(token,wcid,task.serial,ok);
#else
    if (!tx.release(token,ok,wcid,task)) return;
#endif
#ifdef WA_RADIO_PROBE
    if (ok) observation.sent();
    if (task.kind==Kind::Power) observation.receipt(task.owner,task.serial,ok,uint16_t(receipt.word&0x7fff),wcid!=0);
#endif
    if (task.kind==Kind::Power) {
#ifdef WA_AWDL
        const auto queued=pipe.holdNetwork ? device.queues().networkPrefix() : 0;
#ifdef WA_EVENT_PROBE
        if (pipe.holdNetwork) pipe.visit.wakeSample(queued,true);
#endif
        pipe.holdNetwork=false;
#endif
        // release checked token and WCID. Interrupt callbacks record results without issuing commands or
        // returning the radio.
        if (task.owner!=session.station().id() || task.serial!=powerSerial) power=Power::Fault;
        else if (power==Power::WaitDoze) power=ok ? Power::Protected : Power::NeedWake;
#ifdef WA_AWDL
        // Retry once only on visit return when this PM0 completion matches the observed failure. Retain the
        // visit until the device task submits a new sequence and token. Recover normally on second failure.
        else if (power==Power::WaitWake && direct.id && restored && !wakeRetried && wcid &&
                 receipt.status()==1 && receipt.count()==mt792x::Transmitter::defaultAttempts) {
            wakeRetried=true;
            pipe.beforeRetry=queued;
            power=Power::NeedWake;
        }
#endif
        else if (power==Power::WaitWake) power=ok ? Power::Confirmed : Power::Fault;
        else power=Power::Fault;
#ifdef WA_EVENT_PROBE
        if (scanReturn) session.meter.result(power==Power::Confirmed,session.station().stats,watch.observed(polledUs));
#ifdef WA_AWDL
        if (!ok && direct.id) dataProbe.note(DirectChannel::AwayPmFailed);
#endif
#endif
        return;
    }
    // Use this target's TX_FREE rules. Multicast success confirms transmission only.
    const bool group=task.kind==Kind::DirectGroup || task.kind==Kind::Announcement;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    const auto before=homeProbe.echo.total;
#endif
    session.completed(task,!ok ? TxResult::Failed : group ? TxResult::Sent : TxResult::Confirmed);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Add hardware echo results only after matching the original ticket. Time submission at backend
    // handoff.
    auto &v=pipe.visit;
    if (v.cost && task.kind==Kind::Network && task.path.interface==Interface::Station &&
        homeProbe.echo.total==before+1) {
        const auto &event=homeProbe.echo.events[before%EchoTrace::capacity];
        if (event.stage!=EchoTrace::Complete || event.owner!=task.owner || event.firstUs!=task.submittedUs) return;
        const auto page=v.stationTx[token%128];
        auto &e=v.newTx(uint16_t(token),page.wcid,task.serial,page.tries);
        e.kind=mt792x::HomeTrace::Echo;
        e.channel=session.station().home().primary;
        e.id=event.tag;
        e.submitted=event.firstUs;
        v.homeResult(e,wcid,ok,event.atUs);
    }
#endif
}

bool Machine::prepare(Flow flow,const Profile &p,ChannelSpec target) {
    if (target!=p.channel) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Carry RX2 page order across links only within one boot. Avoid attributing stale pages to the next
    // return.
    auto &context=pipe.visit.network;
    context.previousData=context.stationSubmit=context.emptyCheck=0;
    context.previousTick=context.hasTick=context.previousTid=0;
#endif
    mt792x::Network network{};
    network.flow=flow;
    __builtin_memcpy(network.bssid,p.bssid,6);
    network.channel = p.channel;
    network.dtim = p.dtim;
    network.interval = p.interval;
    network.rates = p.rates;
    network.basicRates = p.basicRates;
    network.shortSlot = p.capability & 0x400;
    return table.prepare(network);
}

#ifdef WA_AWDL
uint64_t Machine::latestScanResumeUs(const ScanPlan &plan,const ScanSchedule &schedule,uint32_t cursor) const {
    const auto scan=mt792x::remainingScanUs(plan,cursor,schedule.sliceUs,schedule.minHomeUs);
    return scan && scan<plan.deadlineUs ? plan.deadlineUs-scan : 0;
}
#endif

Submission Machine::startScan(const ScanWork &work) {
    if (work.home.primary && !card.region.permits(work.home)) return Submission::Refused;
    if (work.home.primary && !depart(work.schedule.minHomeUs)) return Submission::Fault;
    // Merge only online continuation slices after a fully idle scan so far with no real-time demand.
    // Preserve first-slice timing.
    uint32_t batchUs=0;
#if defined(WA_SCAN_SLICES) && defined(WA_HT20)
    const auto &sta=session.station();
    if (work.home.primary && work.cursor && !(session.policy.owner==sta.id() && session.policy.realtime) &&
        sta.stats.send==scanTx && sta.stats.receive==scanRx) batchUs=work.schedule.sliceUs;
#endif
    const bool shortSlot=session.station().current().capability & 0x400;
    return scanner.start(work.plan,work.id,work.now,work.home,shortSlot,
                         work.schedule.sliceUs || work.otherTraffic,work.cursor,
                         batchUs,!tx.empty())
        ? Submission::Accepted : Submission::Fault;
}

bool Machine::poll(uint64_t now) {
    polledUs=now;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    pipe.visit.edgeUs=homeProbe.edgeUs;
    pipe.visit.pollUs=watch.observed(now);
#endif
#ifdef WA_RADIO_PROBE
    observation.poll();
    const auto edges=interrupts.trace.edges, budget=interrupts.trace.budget;
#endif
    // Check firmware readiness and DMA even when idle between commands.
    if (now-checked>=1000000) {
        if (!pipe.ready()) return false;
        checked=now;
    }
    const auto work=[&] { return pipe.trace.received+pipe.trace.returned+pipe.trace.acks; };
    const auto before=work();
    bool drained;
    if (!interrupts.begin() || !pipe.poll(drained,interrupts.trace.active ? 32 : 64) ||
        !tx.current(now)) return false;
#ifdef WA_AWDL
    // Stopped this batch at PM0. Inspect only the next DDONE. Rearm interrupts if empty or resume
    // immediately on pending frames. Use frontend RX capacity for backpressure.
    if (visitWakeConfirmed()) {
        drained=!device.queues().pendingRx();
#ifdef WA_EVENT_PROBE
        pipe.visit.wakeRx2=(!drained && device.queues().networkPrefix()) ? 2 : 1;
#endif
    }
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Keep the start of the last confirmed empty poll. Its end cannot bound hardware writes.
    if (drained && !pipe.holdNetwork) pipe.visit.emptyUs=pipe.visit.pollUs;
#endif
    const bool ok=interrupts.end(!drained,work()!=before,
                                 !drained && !pipe.holdNetwork && !session.receiveReady(),!pipe.holdNetwork);
#ifdef WA_RADIO_PROBE
    // end increments budget only when pending and unblocked. Avoid extra diagnostic RX drains.
    const bool full=interrupts.trace.budget!=budget;
    observation.service(interrupts.trace.edges!=edges,full,interrupts.trace.active && !drained && !full);
#endif
    return ok;
}

#ifdef WA_AWDL
SettingResult Machine::identity(const MacAddress &mac,bool on) {
    if (!mac.valid() || direct.id || scanner.running() || !directTable.empty() ||
        (on ? secondary.valid() : !(mac==secondary))) return {Setting::Refused};
    const auto answer=pipe.secondary(mac.bytes,on);
    if (answer.state==Setting::Applied) secondary=on ? mac : MacAddress{};
    return answer;
}

// Reserve physical return time within this grant.
static uint64_t stopAt(ChannelSpec home,const VisitPlan &p) {
    if (!p.channel.valid() || p.channel.widthMHz>80 || p.until()<=p.start) return 0;
    if (!home.primary) return p.until();
    // Two channel 161 HE80 runs measured worst idle close-to-return P99 of 16.11/20.60 ms including wake.
    // Revoke early but still drain and await PM0.
    const auto recovery=home.band==p.channel.band ? 17000u : 21000u;
    if (p.returnBy<=p.start || p.returnBy-p.start<=recovery) return 0;
    const auto back=p.returnBy-recovery;
    return back<p.end ? back : p.end;
}

bool Machine::canTune(ChannelSpec home,ChannelSpec target,uint64_t now,uint64_t stop,bool retain) const {
    if (stop<=now) return false;
    if (!home.primary) return true;
    // Switching takes about 10-14 ms. Cross-band direct table rebuild adds about 20 ms. Recalculate after
    // suspension to avoid double-counting completed removal.
    if (!retain && directTable.needsRebuild(target))
        return stop-now>(directTable.programmedChannel() ? 35000u : 26000u);
    return stop-now>(home.band==target.band ? 14000u : 26000u);
}

bool Machine::acceptsVisit(ChannelSpec home,const VisitPlan &p,bool) const {
    return canTune(home,p.channel,p.start,stopAt(home,p),retainFor(p));
}

Submission Machine::begin(const VisitRequest &request) {
    const bool linked=request.home.primary!=0;
    const auto stop=stopAt(request.home,request.plan);
    const bool retain=retainFor(request.plan);
    if (direct.id || !request.id || !request.plan.scope.valid() || !secondary.valid() ||
        linked!=table.active() || request.home!=session.station().home() ||
        scanner.running() || !permits(request.plan.channel) ||
        !canTune(request.home,request.plan.channel,watch.observed(polledUs),stop,retain) ||
        (linked && (!session.online() || !permits(request.home) || request.plan.channel.primary==request.home.primary)))
        return Submission::Refused;
    direct=request;
    retainFive=retain;
    stopUs=stop;
#ifdef WA_EVENT_PROBE
    pipe.visit.accept(direct.id);
#endif
    if (linked) {
        if (!depart()) return Submission::Fault;
        const auto now=watch.observed(polledUs);
        if (tx.empty() && canTune(direct.home,direct.plan.channel,now,stopUs,retainFive) &&
            !session.station().needsHome() && !notifyAp(true,now)) return Submission::Fault;
    }
    return Submission::Accepted;
}

bool Machine::recall(uint64_t id) {
    if (!id || id!=direct.id) return false;
    if (returning || restored) return true;
#ifdef WA_EVENT_PROBE
    pipe.visit.record(V::Recall,tx.trace.pending);
#endif
    returning=true;
    return true;
}

void Machine::closed(uint64_t id) {
#ifdef WA_EVENT_PROBE
    pipe.visit.close(id);
#endif
    if (id!=direct.id) return;
    direct={};
    stopUs=0;
    tuned=tuning={};
    retainFive=returning=restored=wakeRetried=false;
}

bool Machine::finishVisit(uint64_t now) {
    // Wait for final TX_FREE while firmware may retry. Restore full home width before PM0.
#ifdef WA_EVENT_PROBE
    // The device task can enforce the deadline without recall. Distinguish first drain wait from actual
    // completion.
    if (tuned.primary==6 && !pipe.visit.draining)
        pipe.visit.drainingSix(tx.oldestDirectSince(),tx.pendingDirect);
    pipe.visit.drain(tx.trace.pending,returning);
#endif
    if (!tx.empty()) return true;
#ifdef WA_EVENT_PROBE
    if (tuned.primary==6) pipe.visit.drainedSix();
    pipe.visit.record(V::Empty);
    pipe.visit.back=true;
    pipe.visit.from=tuned.primary;
    pipe.visit.to=direct.home.primary;
#endif
    const auto home=direct.home;
    const auto listening=home.primary ? ChannelSpec{} : tuned;
    if (home.primary && tuned.primary) {
        // Drain RX2 on both sides of the switch before clearing tuned. Deliver buffered target frames
        // passively before returnedVisit to avoid false rxWrongChannel.
        bool drained=false;
        if (!pipe.poll(drained,64)) return false;
#ifdef WA_EVENT_PROBE
        pipe.visit.record(V::BeforeBack,drained);
#endif
        if (!pipe.home(home,bool(session.station().current().capability&0x400),tuned)) return false;
#ifdef WA_EVENT_PROBE
        pipe.visit.record(V::AfterBack);
#endif
        if (!pipe.poll(drained,64)) return false;
    }
    tuned=tuning={};
    restored=true;
#ifdef WA_EVENT_PROBE
    pipe.visit.record(V::Restored);
#endif
    // Unconfirmed PM1 may still affect the AP. Follow every transmitted PM1 with PM0.
    if (power==Power::Idle) return reportHome(0,home,listening);
    if (power!=Power::Protected && power!=Power::NeedWake) return false;
    power=Power::NeedWake;
    return restore(watch.observed(now));
}

bool Machine::progressVisit(uint64_t now) {
    if (restored) return restore(now);
    if (power==Power::WaitDoze) return true;
    const auto stamp=watch.observed(now);
    if (returning || stamp>=stopUs || power==Power::NeedWake || session.station().needsHome())
        return finishVisit(now);
    if (tuned.primary) return true;
    const auto target=direct.plan.channel;
    if (!canTune(direct.home,target,stamp,stopUs,retainFive)) return finishVisit(now);
    if (!tx.empty()) return true;
    if (direct.home.primary && power==Power::Idle) {
#ifdef WA_EVENT_PROBE
        guard(Cost::Drained);
#endif
        return notifyAp(true,stamp);
    }
    if (direct.home.primary && power!=Power::Protected) return false;
#ifdef WA_EVENT_PROBE
    pipe.visit.start(direct.home.primary,target.primary,
                     directTable.observedChannel(),directTable.programmedChannel());
#endif
    // Reuse confirmed standalone tuning only for matching primary, center and width. Always reprogram
    // linked excursions.
    if (direct.home.primary || direct.retained!=target) {
        if (direct.home.primary) {
            bool drained=false;
            if (!pipe.poll(drained,64)) return false;
            if (session.station().needsHome() || !tx.empty() ||
                !canTune(direct.home,target,watch.observed(now),stopUs,retainFive)) return finishVisit(now);
            // On channels 36/161, deleting home-programmed BSS 1 after switching to 2.4 GHz restored home
            // traffic. Remove it between PM1 acknowledgment and retuning. Check firmware-confirmed RLM
            // since same-band reuse may change logical channel.
            if (!retainFive && direct.home.band==5 && target.band==2 &&
                directTable.programmedChannel()==direct.home.primary) {
                const auto result=directTable.suspend(pipe,mappings,secondary.bytes);
                if (result.state==Setting::Fault) return false;
                if (result.state!=Setting::Applied || session.station().needsHome() || !tx.empty() ||
                    !canTune(direct.home,target,watch.observed(now),stopUs,retainFive))
                    return finishVisit(now);
            }
        }
#ifdef WA_EVENT_PROBE
        pipe.visit.record(V::Enter);
#endif
        tuning=target;
        const bool ok=pipe.home(target,true,direct.home);
        tuning={};
        if (!ok) return false;
    }
    tuned=target;
#ifdef WA_EVENT_PROBE
    // Pair low 32 bits with the marker's monotonic time. Distinguish planned close, actual revocation and
    // early return between slices.
    pipe.visit.record(V::Tuned,uint32_t(stopUs),1);
#endif
    const auto applied=watch.observed(now);
    if (applied>=stopUs || !session.readyVisit(direct.id,tuned,applied,stopUs))
        return finishVisit(now);
#ifdef WA_EVENT_PROBE
    pipe.visit.record(V::Listening,uint32_t(direct.plan.returnBy),1);
#endif
    return true;
}

bool Machine::peerReady(const PeerIdentity &p,ChannelSpec window,const LinkPhy &phy) const {
    const auto actual=direct.id ? tuned : session.station().home();
    return !returning && !scanner.running() && actual.primary && actual==window &&
           directTable.ready(p.flow,window,phy,p.remote.bytes,p.network.bytes) &&
           mappings.matches(p.flow,uint8_t(15-p.flow.path.peer));
}

PeerReply Machine::applyPeer(mt792x::PeerChange change,const PeerIdentity &peer,
                             ChannelSpec actual,const LinkPhy &phy) {
    using mt792x::PeerChange;
    const auto &[flow,remote,network]=peer;
#ifdef WA_EVENT_PROBE
    pipe.visit.context(directTable.observedChannel(),actual.primary,uint8_t(change),flow.path.peer,
                       change==PeerChange::Remove);
#endif
    if (!secondary.valid() || !remote.valid() || remote==secondary || !network.valid() ||
        scanner.running()) {
#ifdef WA_EVENT_PROBE
        pipe.visit.record(V::Declined,directTable.observedChannel(),0xfe);
#endif
        return PeerResult::Refused;
    }
    // Broadcast-only visit. Return before adding or deleting peers to avoid removing a 5 GHz BSS on 2.4
    // GHz.
    if (direct.id && tuned.band==2 && directTable.programmed().band==5) {
        if (retainFive && change==PeerChange::Update) return PeerResult::Refused;
        if (change==PeerChange::Remove || retainFive) {
            returning=true;
            return PeerResult::Pending;
        }
    }
    const auto resolved=phy.channel ? phy : LinkPhy::legacy(actual);
    const auto &desc=card.description();
    if (change!=PeerChange::Remove) {
        const auto op=resolved.operating();
        const auto enabled=desc.enabled;
        if (!actual.valid() || !permits(actual) || !op.valid() ||
            op.primary!=actual.primary || op.band!=actual.band || op.widthMHz>actual.widthMHz ||
            !resolved.validFor(resolved.active() ? ChannelSpec(actual.primary) : op,
                               permits(op),true,enabled.streams)) {
#ifdef WA_EVENT_PROBE
            pipe.visit.record(V::Declined,directTable.observedChannel(),0xff);
#endif
            return PeerResult::Refused;
        }
        if ((direct.id ? tuned : session.station().home())!=actual || returning ||
            (directTable.needsDrain(actual,flow,resolved) && !tx.empty())) {
#ifdef WA_EVENT_PROBE
            pipe.visit.record(V::Pending,tx.trace.pending);
#endif
            return PeerResult::Pending;
        }
    }
    const bool allowHt=desc.phy.htEnabled!=0;
    const bool allowVht=allowHt && desc.phy.vht();
    const auto answer=directTable.update(pipe,mappings,flow,secondary.bytes,remote.bytes,network.bytes,
                                         actual,resolved,allowHt,allowVht,change);
    const bool reset=answer.state==Setting::Applied && change!=PeerChange::Remove &&
                     directTable.consumeContextReset(flow);
#ifdef WA_EVENT_PROBE
    if (reset) pipe.visit.contextLost(actual.primary,15u-flow.path.peer);
    pipe.visit.observedProgrammed=directTable.programmedChannel();
    pipe.visit.record(answer.state==Setting::Applied ? V::Applied : V::Declined,
                      directTable.observedChannel(),uint8_t(answer.state));
#endif
    return {answer.state==Setting::Fault ? PeerResult::Fault :
            answer.state==Setting::Applied ? PeerResult::Applied : PeerResult::Refused,
            answer.hasStatus,answer.status,ScanRetention::Detach,PeerScope::Station,reset};
}

// Budget legacy, announcement, BA Action and pre-BA traffic at 6 Mbps. With TX BA, amortize A-MPDU airtime
// by width and raise queue depth. Apply the same three-attempt limit and 15 ms queue cutoff at home and
// away to protect later windows and return.
Offer Machine::transmitDirect(Ticket task,uint64_t deadline,ChannelSpec where,const uint8_t *p,unsigned n) {
    if (retainFive && task.kind!=Kind::Announcement) return Offer::Busy;
    const auto current=direct.id ? tuned : session.station().home();
    const auto use=(task.kind==Kind::Network || task.kind==Kind::Action) ? VisitScope::data :
                   task.kind==Kind::Announcement ? VisitScope::announce :
                   task.kind==Kind::UnicastMI ? VisitScope::indication : VisitScope::group;
    if (!n || n>65535 || !secondary.valid() || scanner.running() || returning || current!=where ||
        (direct.id ? !direct.plan.scope.allows(use) ||
                     (task.kind!=Kind::Network && task.kind!=Kind::Action &&
                      task.owner!=direct.plan.scope.session) :
                     !table.active())) return Offer::Drop;
    const bool linked=session.station().active();
    const auto peerPhy=task.kind==Kind::Network ? directTable.peerPhy(task.flow()) : LinkPhy{};
    const bool txBa=task.kind==Kind::Network && p && *p==0x88 && mappings.aggregate(task.flow());
    const unsigned txWindow=txBa ? directTable.txBaWindow(task.flow()) : 0;
    const unsigned depth=tx.directDepth(linked,peerPhy,txBa,txWindow,aggregateLimit);
    if (task.kind!=Kind::Announcement && task.kind!=Kind::Action && tx.pendingDirect>=depth)
        return Offer::Busy;
    const auto now=watch.observed(polledUs);
    if (direct.id && deadline>stopUs) deadline=stopUs;
    const bool unicast=task.kind==Kind::Network || task.kind==Kind::UnicastMI || task.kind==Kind::Action;
    uint32_t duration=0;
    if (txBa && peerPhy.active()) {
        // Estimated TX BA airtime per MPDU at 80/40/20 MHz is 200/350/700 us.
        const auto w=peerPhy.operating().widthMHz;
        duration=w>=80 ? 200u : w>=40 ? 350u : 700u;
    } else {
        const unsigned bits=16+(n+4)*8+6;
        duration=20+4*((bits+23)/24)+(unicast ? 60u : 0u);
    }
    if (task.kind!=Kind::Announcement && task.kind!=Kind::Action) {
        const auto oldest=tx.oldestDirectSince();
        // Stop queuing after 15 ms of pending direct traffic from peer absence or congestion.
        if (oldest && now>oldest+15000) return Offer::Busy;
    }
    const uint32_t reserve=duration+(linked && unicast ? duration*2u : 0u);
    if (now>=deadline || uint64_t(tx.pendingDirectAirUs)+reserve>deadline-now) return Offer::Busy;
#ifdef WA_EVENT_PROBE
    if (task.kind==Kind::Announcement) {
        if (!direct.id) pipe.visit.homeCh=where.primary;
        pipe.visit.record(V::Broadcast,where.primary);
    }
#endif
    return task.kind==Kind::Announcement ? tx.announce(task,now,where.primary,secondary.bytes,p,n,reserve) :
           tx.direct(task,now,where.primary,secondary.bytes,directTable,p,n,3,reserve,depth);
}
#endif

bool Machine::progress(uint64_t now) {
    if (power==Power::Fault) return false;
    if (scanReturn) return restore(now);
#ifdef WA_AWDL
    if (direct.id) return progressVisit(now);
#endif
    if (!scanner.running()) return true;
    const auto id=scanner.owner();
    const bool waiting=scanner.waiting();
    if (waiting && scanner.result()==mt792x::Finish::Pending) {
        if (!tx.empty()) return true;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (scanner.homeChannel().primary) guard(Cost::Drained);
#endif
    }
    if (!scanner.tick(now)) {
        if (scanner.timeouts) device.boot.result="scan-timeout";
        session.finished(id,scanner.result()==mt792x::Finish::TimedOut ? Result::TimedOut : Result::Failed);
        return false;
    }
    if (scanner.running()) return true;
    // Final drain and return are confirmed here. Other backends may report separately.
    const auto result=scanner.result()==mt792x::Finish::Complete ? Result::Complete :
                      scanner.result()==mt792x::Finish::Cancelled ? Result::Cancelled : Result::Failed;
    if (!session.finished(id,result,scanner.continuation())) return false;
    const auto home=scanner.homeChannel();
    if (!home.primary || waiting) return reportHome(id,home);
    // Hardware protects scans. Time switching home separately from actual PM0 acknowledgment.
    scanReturn=id;
    power=Power::NeedWake;
#ifdef WA_EVENT_PROBE
    session.meter.restored(true,session.station().stats,watch.observed(now));
#endif
    return restore(watch.observed(now));
}
}
