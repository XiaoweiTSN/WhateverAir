#include "coordinator.hpp"

namespace wa {
Pull Coordinator::pull(Flow f,bool scanQueued,uint64_t permit) const {
    if (permit) return permitted(f,permit,time) && peers.ready(f) ? Pull::All : Pull::Stop;
    if (visit.busy(time) && !stationDuringVisit(f)) return Pull::Stop;
    if (scanQueued && f.path.interface==Interface::Direct) return Pull::Stop;
    if (!f.valid() ||
        !online() ||
        !client.canPull() || client.needsHome() ||
        !control.apply(Step::Data,client.id(),0,client.home())) return Pull::Stop;
    if (f.path.interface==Interface::Direct)
        return !external && peers.bound(f,client.id(),client.home()) && peers.ready(f) ? Pull::All : Pull::Stop;
    if (client.changingQueues() || !client.route(f)) return Pull::Stop;
    return !client.blocked(f) && backend.canAcceptData(f) ? Pull::All : Pull::Priority;
}

Offer Coordinator::send(Flow f,uint64_t now,const uint8_t *p,unsigned n,uint64_t permit) {
    if (!f.valid()) return Offer::Drop;
    if (permit) {
        if (now<time) return Offer::Drop;
        now=front.clock.observed(now);
        if (!permitted(f,permit,now)) return Offer::Drop;
        time=now;
        return peers.send(f,now,p,n,visit.request.plan.channel,visit.grantedEnd);
    }
    if (visit.busy(now) && !stationDuringVisit(f)) {
        const bool bound=f.path.interface==Interface::Direct ?
            peers.bound(f,client.id(),client.home()) : client.route(f);
        return bound ? Offer::Busy : Offer::Drop;
    }
    if (f.path.interface==Interface::Direct) {
        if (!online() || !peers.bound(f,client.id(),client.home())) return Offer::Drop;
        if (pull(f,false)!=Pull::All) return Offer::Busy;
        return peers.send(f,now,p,n,client.home(),UINT64_MAX);
    }
    // client.send checks the current home TX grant. The system length threshold selects long retries
    // independently of RTS support.
    return client.send(f,now,p,n,policy);
}

BeforeScan Coordinator::prepareAddress(const MacAddress &next,uint64_t generation) {
    if (!next.valid()) return BeforeScan::Refused;
    if (local==next) {
        // Reverting to the current hardware address cancels pending or failed requests so delayed failures
        // cannot affect later changes.
        address={};
        return (idle() && backend.empty()) ? BeforeScan::Compatible : BeforeScan::Refused;
    }
    if (!idle() || !backend.empty()) return BeforeScan::Refused;
    if (!peers.hasAttached()) {
        address={};
#ifdef WA_AWDL
        // After releasing the final entry, wait for firmware to release the conflicting secondary address.
        if (next==direct.active)
            return direct.refused==direct.session ? BeforeScan::Refused : BeforeScan::Releasing;
#endif
        return BeforeScan::Compatible;
    }
    if (address.failed && address.target==next && address.generation==generation) {
        address={};
        return BeforeScan::Refused;
    }
    address={};
    // Changing the station address requires removing independent peers even when they can survive scans.
    const auto action=peers.beforeScan(time,0,{},ReleaseReason::Address);
    if (action==BeforeScan::Releasing) {
        address.target=next;
        address.generation=generation;
        address.release=peers.pendingRequest();
    }
    return action;
}

bool Coordinator::localAddress(const MacAddress &next) {
    if (!next.valid() || !idle() || !backend.empty()) return false;
    if (local==next) return true;
#ifdef WA_AWDL
    if (next==direct.active) return false;
    direct.listening={};
#endif
    // Wait for direct peer removal (e.g. a second AWDL BSS) before changing addresses or clearing bindings.
    if (peers.hasAttached()) return false;
    if (!backend.changeAddress(local,next)) return false;
    if (visit.active()) visit.close();
    address={};
    local=next;
    return true;
}

bool Coordinator::stop(Cause reason) {
    peers.disconnect();
    const bool ok=control.apply(Step::Stop);
    visit.close();
#ifdef WA_AWDL
    direct.reset();
#endif
    notify(reason==Cause::Hardware ? Result::Failed : Result::Cancelled);
    scanLinked=false;
    operation=0;
    joiningPeers=false;
    address={};
    if (wanted) resolve(reason);
    roamTo=original={};
    client.reset(reason);
    erase(&aps,sizeof aps);
    erase(&profile,sizeof profile);
    erase(&search,sizeof search);
    return ok;
}

Dispatch Coordinator::receive(const Reception &rx) {
    const auto *p=rx.bytes;
    const auto ch=rx.channel.primary;
    const auto &sec=rx.security;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Record arrivals before general filtering. Inspect no-DS headers for the current system BSSID without
    // storing addresses.
    using D=DirectChannel;
    auto &trace=direct.io.data;
    using Reject=DirectEvidence::Reject;
    // Use the same public header as RXD announcement detection. Sample actual rejections without rerunning
    // admission.
    const auto scanReject=[&](Reject reason) {
        if (!(rx.scan || operation || external) || !p || rx.size<30 || p[0]!=0xd0 ||
            p[24]!=127 || p[25] || p[26]!=23 || p[27]!=242 || p[28]!=8) return;
        auto &ev=trace.step.evidence;
        const auto now=front.clock.observed(time);
        const auto at=rx.moment.source && rx.moment.us<=now ? rx.moment.us : now;
        ev.afReject[ev.afRejects++%16]={at,rx.scan ? rx.scan : operation,trace.step.log.boot,
            direct.observer.identify(p+10).id,uint16_t(rx.size>30 ? p[30] : 255),ch,reason};
    };
    const bool candidate=p && rx.size>=24 && (*p==8 || *p==0x88) && !(p[1]&3) &&
                         !__builtin_memcmp(p+16,direct.io.plan.air.bssid,6);
    if (candidate) {
        trace.note(D::RxCandidate);
        trace.counters[D::RxLastChannel]=ch;
        trace.note((p[4]&1) ? D::RxGroup :
                   !__builtin_memcmp(p+4,direct.active.bytes,6) ? D::RxLocal : D::RxOther);
        if (rx.size<40 || sec.split || sec.decrypted || sec.validPn || sec.key || sec.pn || rx.ciphertext)
            trace.note(D::RxMetadata);
        else if (!ch || ch>=sizeof search.channels || rx.channel.band!=ChannelSpec(ch).band || rx.scan) {
            trace.note(D::RxRadio);
            trace.note(rx.scan ? D::RxTransition : D::RxWrongChannel);
        }
    }
#endif
    if (!p || (rx.size<24 && !(rx.size==20 && *p==0x84 && !rx.ciphertext)) ||
        !ch || ch>=sizeof search.channels || sec.split || sec.decrypted>1) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        scanReject(Reject::Metadata);
#endif
        ++invalid;
        return Dispatch::Ignored;
    }
    // Scan cache and association support 2.4/5 GHz only. Select the band before looking up the primary
    // channel.
    if (rx.channel.band!=ChannelSpec(ch).band) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        scanReject(Reject::Metadata);
#endif
        return Dispatch::Ignored;
    }
    // Late managed scan results cannot refresh a new connection's beacon. Real home downlink needs no scan
    // ID.
    if (rx.scan && (rx.scan!=operation || !control.apply(Step::AcceptResult,rx.scan))) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        scanReject(Reject::StaleScan);
#endif
        return Dispatch::Ignored;
    }
#ifdef WA_EVENT_PROBE
    // Host-decrypted group frames also use regular RX. Reset the rejection reason on each descriptor.
    front.probes().timing.reception={rx.moment.us,rx.instant.tick,rx.moment.source,rx.instant.lane,rx.instant.present};
#endif
    if (rx.ciphertext) {
        if (!sec.decrypted && !sec.validPn && !sec.pn && !sec.key &&
            client.encryptedGroup(p,rx.size,ch)) return Dispatch::Opened;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        scanReject(Reject::Protected);
#endif
        ++ignored;
        return Dispatch::Ignored;
    }
#ifdef WA_AWDL
    // At residence boundaries, accept frames only on a backend-confirmed channel. This grants no TX rights.
    const auto visitSpec=direct.operation && visit.matches(direct.operation) ?
        visit.request.plan.channel : ChannelSpec{};
    const bool onVisit=visitSpec.primary==ch && visitSpec.band==rx.channel.band;
    const auto listening=[&](uint8_t use) {
        const auto &plan=visit.request.plan;
        return !front.stopping() && onVisit &&
               (visit.phase==TemporaryVisit::Submitted || visit.phase==TemporaryVisit::Recalling) &&
               !operation && !wanted && visit.port==&awdl && plan.scope.session==direct.session &&
               plan.scope.allows(use) && awdl.stillListening(direct.operation,plan.channel);
    };
    const auto directRadioValid=[&](uint64_t observed,bool group,bool &inSlot,bool &retained) {
        const auto &window=direct.io.window;
        inSlot=window.channel==ch && window.session==direct.session &&
               window.start<=observed && observed<window.end;
        const bool granted=onVisit && canUse(direct.operation,direct.session,observed,
                                             visitSpec,group ? Step::DirectGroup : Step::Direct);
        retained=false;
        if (!front.stopping() && !inSlot && !__builtin_memcmp(direct.active.bytes,direct.io.plan.air.local,6)) {
            if (!direct.operation)
                retained=!client.active() && !visit.active() &&
                         direct.listening.primary==ch && direct.listening.band==rx.channel.band && idle();
            else retained=granted || listening(group ? VisitScope::group : VisitScope::data);
        }
        return retained || (direct.operation ? inSlot && granted : discoveryHome(ch));
    };
    if (rx.size>=40 && (*p==8 || *p==0x88) && !(p[1]&3)) {
        if (rx.scan || sec.decrypted || sec.validPn || sec.key || sec.pn) return Dispatch::Ignored;
        if (!direct.active.valid() || !direct.fresh() || !direct.io.plan.enabled ||
            direct.session!=direct.io.plan.session) {
#ifdef WA_EVENT_PROBE
            if (candidate) trace.note(D::RxInactive);
#endif
            return Dispatch::Ignored;
        }
        const auto observed=front.clock.observed(time);
        const auto &window=direct.io.window;
        bool inSlot=false,retained=false;
        const auto rxAt=rx.moment.source && rx.moment.us<=observed ? rx.moment.us : observed;
        const bool rxCalibrated=rx.moment.source>=RxMoment::Mapped && rx.moment.us<=observed;
        const bool heardInSlot=window.channel==ch && window.session==direct.session &&
                               window.start<=rxAt && rxAt<window.end;
        // A confirmed target channel can persist across transitions, expiry, cancellation or pending TX
        // completions. Allow passive RX only, without authorizing TX or counting attendance.
        if (!directRadioValid(observed,bool(p[4]&1),inSlot,retained)) {
#ifdef WA_EVENT_PROBE
            if (candidate) {
                trace.note(D::RxRadio);
                const auto primary=direct.operation ? window.channel :
                    online() ? client.home().primary : direct.listening.primary;
                const bool moving=visit.active() || external || operation || wanted || !idle();
                trace.note(primary && primary!=ch ? D::RxWrongChannel : moving ? D::RxTransition : D::RxUnproven);
            }
#endif
            return Dispatch::Ignored;
        }
        if (!direct.data.receive(p,rx.size,direct.active,direct.io.plan.air.bssid,
                                 direct.session,observed,inSlot,retained,heardInSlot,rxAt,rxCalibrated))
            return Dispatch::Ignored;
        if (direct.operation && online()) direct.io.data.note(DirectChannel::RxAway);
        return Dispatch::Routed;
    }
    const unsigned baHdr=(*p==0xd0 && (p[1]&0x80)) ? 28u : 24u;
    const bool isBaAction=*p==0xd0 && rx.size>=baHdr+6 && p[baHdr]==3;
    const bool isBaBar=rx.size==20 && *p==0x84;
    if (direct.active.valid() && !__builtin_memcmp(p+4,direct.active.bytes,6) && (isBaAction || isBaBar)) {
        const bool hostTx=device.directBlockAck.tx==BlockAckPolicy::Host;
        const bool hostRx=device.directBlockAck.rx==BlockAckPolicy::Host;
        if ((isBaBar && !hostRx) || (isBaAction && !hostTx && !hostRx)) return Dispatch::Ignored;
        if (rx.scan || sec.decrypted || sec.validPn || sec.key || sec.pn || (p[1]&0x40) ||
            !direct.fresh() || !direct.io.plan.enabled || direct.session!=direct.io.plan.session)
            return Dispatch::Ignored;
        const auto observed=front.clock.observed(time);
        const auto rxAt=rx.moment.source && rx.moment.us<=observed ? rx.moment.us : observed;
        const bool rxCalibrated=rx.moment.source>=RxMoment::Mapped && rx.moment.us<=observed;
        bool inSlot=false,retained=false;
        if (!directRadioValid(observed,false,inSlot,retained)) return Dispatch::Ignored;
        const bool ok=isBaBar ?
            direct.data.ba.receiveBar(direct.data,p,rx.size,direct.active,direct.session,observed,rxAt,rxCalibrated,hostRx) :
            direct.data.ba.receiveAction(direct.data,p,rx.size,direct.active,direct.io.plan.air.bssid,
                                         direct.session,rxAt,rxCalibrated,hostTx,hostRx);
        return ok ? Dispatch::Routed : Dispatch::Ignored;
    }
    if (rx.size>=25 && *p==0xd0 && p[24]==127) {
        if (!direct.active.valid() || rx.scan || sec.decrypted || sec.validPn ||
            sec.pn || sec.key || (p[1]&0x40)) {
#ifdef WA_EVENT_PROBE
            scanReject(!direct.active.valid() ? Reject::Inactive : rx.scan ? Reject::ScanTagged : Reject::Protected);
#endif
            return Dispatch::Ignored;
        }
        const auto observed=front.clock.observed(time);
#ifdef WA_EVENT_PROBE
        auto reason=Reject::NoGrant;
#endif
        if (discoveryHome(ch) || listening(VisitScope::announce) || (onVisit && canAnnounce(direct.operation,
                direct.io.plan.session,observed,visitSpec))) {
#ifdef WA_EVENT_PROBE
            reason=Reject::Session;
#endif
            if (direct.receive(p,rx.size,ch,rx.signal,observed,rx.moment
#ifdef WA_EVENT_PROBE
                               ,rx.instant,&reason
#endif
                              )) return Dispatch::Routed;
        }
#ifdef WA_EVENT_PROBE
        scanReject(reason);
#endif
        return Dispatch::Ignored;
    }
#endif
    if (*p==0x80 || *p==0x50) {
        const bool scan=rx.scan && search.channels[ch];
        const bool beacon=*p==0x80 && client.home().primary==ch && client.home().band==rx.channel.band;
        if (!scan && !beacon) return Dispatch::Ignored;
        if (sec.decrypted || !wa_wifi_profile(p,rx.size,ch,rx.signal,&profile)) {
            ++invalid;
            return Dispatch::Ignored;
        }
        if (scan) {
            aps.record(time,profile);
            ++(ch<=14 ? foundLow : foundHigh);
#ifdef WA_EVENT_PROBE
            ++(*p==0x50 ? front.probes().timing.scan.probeResponses : front.probes().timing.scan.beacons);
#endif
            if (external) front.found(external,profile,p,rx.size);
        }
        if (beacon) client.beacon(time,profile,p,rx.size);
    } else {
        if (!client.active()) return Dispatch::Ignored;
        client.receive(p,rx.size,ch,sec,time,rx.format);
    }
    return Dispatch::Routed;
}

bool Coordinator::advance(uint64_t now) {
    const auto event=control.advance(now,operation);
    if (event==Tick::Invalid) return false;
    time=now;
    if (event!=Tick::Expired) {
        // A slice reported results but has yet to return. In Draining, preserve the system deadline and
        // avoid canceling twice. A direct visit between standalone slices may still await completion.
        // Finish only the scan request.
        if (cursor && (operation || visit.active()) && time>=search.deadlineUs) {
            notify(Result::TimedOut);
            if (!operation) erase(&search,sizeof search);
            if (wanted) return resolve(Cause::NoMatch);
        }
        return true;
    }
    // The core awaits return. Deliver final status without calling finish_scan again.
#ifdef WA_EVENT_PROBE
    meter.terminal(Result::TimedOut);
#endif
    notify(Result::TimedOut);
    if (wanted) resolve(Cause::NoMatch);
    return backend.cancelScan(operation);
}

bool Coordinator::begin() {
    soloScanSession=0;
#ifdef WA_AWDL
    intermission={};
    direct.listening={};
    if (external && !client.active() && direct.activeTraffic(time)) soloScanSession=direct.session;
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    requestedScanUs=search.deadlineUs;
#endif
    // Supply a missing deadline once at admission. All slices and the device share this absolute time.
    if (!search.deadlineUs) {
        constexpr uint64_t limit=30000000;
        if (time>UINT64_MAX-limit) return false;
        search.deadlineUs=time+limit;
    }
    scanLinked=external && client.online();
    schedule=scanLinked ? backend.scanSchedule(background) : ScanSchedule{};
    if (scanLinked) {
        if (search.restMs>UINT32_MAX/1000) return false;
        const auto homeUs=search.restMs*1000u;
        if (homeUs>schedule.minHomeUs) schedule.minHomeUs=homeUs;
    }
    cursor=0;
    // For independent peers like AWDL bound while unassociated, confirm compatibility or detach before
    // external or internal join scans.
    preparing=scanLinked || peers.hasAttached();
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    recordStep(StepTrace::ScanQueued,time);
#endif
#ifdef WA_EVENT_PROBE
    front.probes().timing.admission={time,initialHome(schedule)};
#endif
    return preparing ? serviceScan() : submitScan();
}

bool Coordinator::startDirectedJoin() {
    // Clear the device plan in place to avoid putting a temporary probe IE copy on the kernel stack.
    erase(&search,sizeof search);
    search.probe=request.extras.probe;
    __builtin_memcpy(search.probeAddress,request.probeAddress,6);
    search.method=ScanMethod::Active;
    search.count=1;
    search.targets[0][0]=request.length;
    __builtin_memcpy(search.targets[0]+1,request.name,request.length);
    __builtin_memcpy(search.bssid,request.bssid,6);
    search.select(region);
    bool any=false;
    for (auto &v:search.channels) {
        if (v!=2) v=0;
        else any=true;
    }
    return any ? begin() : resolve(Cause::NoMatch);
}

bool Coordinator::serviceJoinPeers() {
    if (!wanted) { joiningPeers=false; return true; }
    if (!backend.empty() || !peers.empty()) return true;
    // Independent roles can persist across joins. Remove bindings compatible only with external scans.
    switch (peers.beforeScan(time,0,{},ReleaseReason::Join)) {
    case BeforeScan::Releasing: return true;
    case BeforeScan::Refused:
        joiningPeers=false;
        return resolve(Cause::NoMatch);
    case BeforeScan::Compatible:
        joiningPeers=false;
        // Recheck candidate freshness after asynchronous peer release. Fall back to a directed internal
        // scan on cache expiry.
        return aps.choose(time,request,region,target)==Cause::None ? resolve(Cause::None) : startDirectedJoin();
    }
    return false;
}

bool Coordinator::submitScan() {
    if (operation) return false;
    // Recheck the overall deadline before handoff. A physical slice can only shorten it.
    const auto issued=front.clock.observed(time);
    const auto deadline=search.deadlineUs;
    if (issued>=deadline) {
        notify(Result::TimedOut);
        erase(&search,sizeof search);
        return !wanted || resolve(Cause::NoMatch);
    }
    const auto slice=schedule.sliceUs;
    const auto until=slice && deadline-issued>slice ? issued+slice : deadline;
    if (!control.apply(Step::Scan,++ids.scan,until)) return false;
    operation=ids.scan;
#ifdef WA_AWDL
    intermission={};
    direct.listening={};
#endif
    const ScanWork work{search,operation,issued,client.home(),schedule,cursor,soloScanSession!=0};
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    recordStep(StepTrace::ScanSubmitted,issued,unsigned(work.otherTraffic)<<1);
#endif
    cursor=0;
    switch (backend.startScan(work)) {
    case Submission::Reserved:
        if (!control.apply(Step::KeepScanHome,work.id)) return false;
        [[fallthrough]];
    case Submission::Accepted:
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (work.otherTraffic) direct.io.data.note(DirectChannel::InterleavedScans);
#endif
#ifdef WA_EVENT_PROBE
        if (scanLinked) meter.begin(issued,work.cursor!=0,client.stats);
#endif
        return true;
    case Submission::Refused:
        // Report failure once. The device never took the radio, so retire only the original ticket.
        if (!finished(work.id,Result::Failed) || !control.apply(Step::Return,work.id,0,work.home)) return false;
        operation=0;
        scanLinked=false;
        erase(&search,sizeof search);
        return true;
    case Submission::Fault: return false;
    }
    return false;
}

// A system scan spans hardware slices with separate IDs and deadlines but one request and cache. Avoid
// retuning in callbacks. Drain RX pages and completions before rekey, cancellation or admission.
bool Coordinator::serviceScan() {
    if ((preparing || external) && front.clock.observed(time)>=search.deadlineUs) {
        notify(Result::TimedOut);
        erase(&search,sizeof search);
        return !wanted || resolve(Cause::NoMatch);
    }
    if ((external || preparing) && (preparing || control.away()==AwayPhase::Free)) {
        if (scanLinked) {
            if (!client.online() || !client.canPull() || client.needsHome()) return withdraw();
            // Respond to AP Block Ack requests at home before leaving. Keep the scan and deadline while
            // awaiting completion.
            if (!client.canScan()) return true;
        } else if (client.active()) return withdraw();
    }
    if (preparing) {
        // Share home during its service interval without starting another excursion.
        if (cursor && scanLinked && control.away()!=AwayPhase::Free) return true;
#ifdef WA_AWDL
        if (cursor && external && betweenSlices(front.clock.observed(time))) return true;
#endif
        // Keep networking through port cleanup. Recheck link, channel, cancellation and queues after
        // callback. The request clock runs throughout, but the off-channel budget starts on departure.
        if (initialHome(schedule)) return true;
        if (!peers.empty()) return true;
        // A join scan needs both cross-link and cross-scan compatibility.
        const bool joinScan=!external && wanted;
        switch (peers.beforeScan(time,client.id(),client.home(),
                                 joinScan ? ReleaseReason::Join : ReleaseReason::Scan,joinScan)) {
        case BeforeScan::Releasing: return true;
        case BeforeScan::Refused:
            if (external) { notify(Result::Failed); return true; }
            preparing=false;
            scanLinked=false;
            erase(&search,sizeof search);
            return wanted ? resolve(Cause::NoMatch) : true;
        case BeforeScan::Compatible: preparing=false; break;
        }
        return submitScan();
    }
    return true;
}

bool Coordinator::released(const ScanRelease &ticket,bool removed) {
    if (!peers.released(ticket,removed)) return false;
    const bool forAddress=ticket.reason==ReleaseReason::Address &&
                          address.release && address.release==ticket.request;
    if (forAddress) address.release=0;
    if (!removed) {
        if (preparing) {
            if (external) notify(Result::Failed);
            else if (wanted) {
                preparing=false;
                scanLinked=false;
                erase(&search,sizeof search);
                resolve(Cause::NoMatch);
            }
        } else if (joiningPeers) {
            joiningPeers=false;
            if (wanted) resolve(Cause::NoMatch);
        } else if (ticket.reason==ReleaseReason::Join && roamTo.channel) {
            roamTo={};
        } else if (forAddress) {
            address.failed=true;
        }
    } else if (forAddress && !peers.hasAttached()) {
        address={};
    }
    return true;
}

void Coordinator::completed(Ticket task,TxResult result) {
#ifdef WA_AWDL
    if (task.kind==Kind::DirectGroup || task.kind==Kind::UnicastMI) {
#ifdef WA_EVENT_PROBE
        if (task.kind==Kind::UnicastMI) direct.io.data.step.completion=front.clock.observed(time);
#endif
        direct.data.completed(task,result);
        return;
    }
    if (task.path.interface==Interface::Direct && task.kind==Kind::Action) {
        auto &ba=direct.data.ba;
#ifdef WA_EVENT_PROBE
        const auto serial=ba.flight.serial;
#endif
        ba.completedAction(task,result);
#ifdef WA_EVENT_PROBE
        if (serial && !ba.flight.owner) {
            const auto &entry=ba.sentAction;
            const auto &m=entry.message;
            const auto &peer=ba.peers[entry.peer];
            const auto tx=m.byInitiator();
            auto &step=direct.io.data.step;
            step.evidence.ba(front.clock.observed(time),direct.operation,step.log.boot,entry.peer,tx,m.tid,
                m.dialog,entry.agreementEpoch,DirectEvidence::Done,
                tx ? unsigned(peer.tx.state) : unsigned(peer.rx[m.tid].state),
                unsigned(result)|(unsigned(m.op)<<16),tx ? peer.tx.retryAt : 0);
        }
#endif
        return;
    }
    if (task.path.interface==Interface::Direct && task.kind==Kind::Network) {
#ifdef WA_EVENT_PROBE
        direct.io.data.step.completion=front.clock.observed(time);
#endif
        // Retire the ticket after disconnect. Suppress callbacks to unbound ports.
        const bool active=peers.bound(task.flow(),client.id(),client.home());
        if (peers.finish(task,result) && !active) direct.data.completed(task,TxResult::Reclaimed);
        return;
    }
    if (task.kind==Kind::Announcement) {
        if (direct.pendingTx && task.owner==direct.pendingTx && task.serial==direct.serial && task.path==Path{}) {
#ifdef WA_EVENT_PROBE
            direct.io.data.step.evidence.complete(task.serial,false,front.clock.observed(time),unsigned(result));
#endif
            direct.pendingTx=0;
            const bool sent=result==TxResult::Sent || result==TxResult::Confirmed;
            if (sent) direct.io.note(DiscoveryChannel::Sent);
            if (result==TxResult::Failed) direct.io.note(DiscoveryChannel::Failed);
        }
        return;
    }
#endif
    client.complete(task,result);
}

bool Coordinator::scan(uint64_t id,const ScanPlan &plan,uint64_t now) {
    if (!id || (!plan.probes() && plan.method!=ScanMethod::Passive) || !available() || !advance(now)) return false;
    if (visit.active()) visit.close(); // Scheduled visits yield to system scans until protection starts.
    if (!address.release) address={};
    external=id;
    search=plan;
    // Revalidate against the current channel set before submission. The region may have changed.
    if (!search.select(region)) {
        notify(Result::Complete);
        erase(&search,sizeof search);
        return true;
    }
    return begin();
}

void Coordinator::notify(Result r) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (external || operation || preparing) recordStep(StepTrace::ScanEnd,time,uint32_t(r));
#endif
    soloScanSession=0;
#ifdef WA_AWDL
    intermission={};
#endif
    preparing=false;
    // Final status may precede return. Keep scanLinked with the original operation until home service ends.
    cursor=0;
    if (external) front.scanned(external,r);
    external=0;
}

bool Coordinator::finished(uint64_t id,Result result,uint32_t next) {
    if (!id || id!=operation || !control.apply(Step::OwnsScan,id)) return true;
    const Step terminal=result==Result::Complete ? Step::Complete :
                        result==Result::Cancelled ? Step::Cancel :
                        result==Result::TimedOut ? Step::TimedOut : Step::FailScan;
    if (!control.apply(terminal,id)) return false;
#ifdef WA_EVENT_PROBE
    meter.terminal(result);
#endif
    if (next && result==Result::Complete) {
        cursor=next;
        return true;
    }
    notify(result);
    // Internal scans omit system completion. Wait for actual return before selecting and joining.
    if (wanted && result!=Result::Complete) return resolve(Cause::NoMatch);
    return true;
}

bool Coordinator::returned(uint64_t id,ChannelSpec actual) {
    if (!id || id!=operation) return true;
    const auto observed=front.clock.observed(time);
    if (!control.scanReturned(id,actual,observed,schedule.minHomeUs)) return false;
#ifdef WA_EVENT_PROBE
    meter.restored(false,client.stats,observed);
#ifdef WA_AWDL
    if (control.away()==AwayPhase::Home)
        direct.io.data.step.home={observed,schedule.minHomeUs};
#endif
#endif
    operation=0;
    if (!cursor) erase(&search,sizeof search);
    else preparing=true;
#ifdef WA_AWDL
    if (cursor && (scanLinked || soloScanSession)) {
        intermission={};
        intermission.state=ScanGap::Pending;
    }
#endif
    return true;
}

bool Coordinator::withdraw() {
    if (!operation || !control.apply(Step::OwnsScan,operation)) {
        if (!external) return true;
        notify(Result::Cancelled);
        if (operation) return true;
        erase(&search,sizeof search);
        return true;
    }
    const auto id=operation;
    return finished(id,Result::Cancelled) && backend.cancelScan(id);
}

bool Coordinator::cancel(uint64_t id) {
    return !id || id!=external || withdraw();
}

bool Coordinator::resolve(Cause why) {
    const auto id=wanted;
    wanted=0;
    bool ok=true;
    if (why!=Cause::None) front.ended(id,why,0);
    else ok=client.start(id,target,request,mode,reorder);
    erase(&request,sizeof request);
    erase(&target,sizeof target);
    return ok;
}

bool Coordinator::join(uint64_t id,const Join &j,uint64_t now) {
    if (!idle() || !id || !j.length || j.length>sizeof j.name || !advance(now)) return false;
#ifdef WA_AWDL
    direct.listening={};
#endif
    if (visit.active()) visit.close();
    if (!address.release) address={};
    wanted=id;
    request=j;
    if (aps.choose(now,j,region,target)==Cause::None) {
        if (!peers.hasAttached()) return resolve(Cause::None);
        joiningPeers=true;
        return serviceJoinPeers();
    }
    return startDirectedJoin();
}

bool Coordinator::leave(Cause why) {
    if (visit.active()) visit.cancel=true;
    joiningPeers=false;
    address={};
    if (!external && !operation && preparing) {
        preparing=false;
        scanLinked=false;
        erase(&search,sizeof search);
    }
    if (wanted) {
        cursor=0;
        resolve(why);
    }
    // Clear only peers owned by this STA connection. Keep independent peers pending release so join
    // cancellation cannot skip later removals.
    peers.forgetLinked();
    roamTo=original={};
    client.abandonTrial();
    client.close(why);
    return withdraw();
}

bool Coordinator::update(uint64_t now) {
    // STA negotiation limits apply regardless of optional power or RTS command results. Direct peers are
    // unaffected.
    if (client.online()) client.limitAggregation(policy.owner==client.id() ? policy.aggregation : AggregationPolicy{});
    if (!advance(now) || !backend.poll(now) || !peers.current(now)) return false;
    return serviceRadio(now);
}

bool Coordinator::serviceRadio(uint64_t now) {
    client.flushRx(now);
#ifdef WA_AWDL
    direct.data.ba.flushRx(direct.data,now);
#endif
    if (!online()) peers.forgetLinked();
    // Events drained and RX pages returned. Handle rekey and departure before resuming scans.
    if (external && client.needsHome() && !withdraw()) return false;
    // This batch may revoke the plan. Notify the backend first and wait for the original operation to
    // return.
    if (visit.phase==TemporaryVisit::Submitted && (visit.cancel || client.needsHome()) &&
        !serviceVisit()) return false;
#ifdef WA_AWDL
    // A new plan may coincide with device events before readiness. Let discovery recheck the window first.
    // Recall expired or revoked visits immediately without waiting for configuration.
    if (visit.phase==TemporaryVisit::Submitted && !visit.grantedEnd && visit.matches(direct.operation) &&
        (!direct.fresh() || direct.generation!=direct.io.plan.generation) &&
        !control.apply(Step::Returning,visit.request.id)) return true;
#endif
    if (!backend.progress(now)) return false;
    if (operation) return true;
    if (visit.scheduled(now)) {
        if (visit.cancel || client.needsHome()) visit.close();
    } else if (visit.active()) {
        if (!serviceVisit()) return false;
        if (visit.active()) return true;
    }
    if (joiningPeers) {
        if (!serviceJoinPeers()) return false;
        if (joiningPeers || operation) return true;
    }
    if (scanLinked || preparing) {
        if (!serviceScan()) return false;
        if (operation) return true;
        const auto phase=control.away();
        if (phase!=AwayPhase::Free && phase!=AwayPhase::Home) return true;
        if (!external && phase==AwayPhase::Free) {
            scanLinked=false;
            schedule={};
        }
    }
    if (wanted && !preparing) {
        const auto match=aps.choose(now,request,region,target);
        if (match==Cause::None && peers.hasAttached()) {
            joiningPeers=true;
            if (!serviceJoinPeers()) return false;
            if (joiningPeers) return true;
        } else if (!resolve(match)) return false;
    }
    const bool home=!external && !visit.active() && control.away()==AwayPhase::Free;
    if (roamTo.channel && !region.permits(roamTo.channel)) roamTo={};
    if (home && (client.retryOriginal() || (roamTo.channel && online() && client.canScan() &&
                                               !client.needsHome() && !client.rxPending()))) {
        if (!backend.empty() || !peers.empty()) return true;
        if (peers.hasAttached()) {
            const auto result=peers.beforeScan(time,client.id(),client.home(),ReleaseReason::Join);
            if (result==BeforeScan::Releasing) return true;
            if (result==BeforeScan::Refused) {
                roamTo={};
                return client.tick(now,true);
            }
        }
        const bool back=client.retryOriginal();
        if (!back) original=client.current();
        if (!client.switchAp(back ? original : roamTo,mode,reorder,back)) return false;
        roamTo={};
    }
    if (home && online() && client.id()==policy.owner && !backend.applyLink(policy)) return false;
    const bool ok=client.tick(now,home);
    if (original.channel && !client.changingAp()) original={};
    if (roamTo.channel && !client.active()) roamTo={};
    if (!online()) peers.forgetLinked();
    return ok;
}
}
