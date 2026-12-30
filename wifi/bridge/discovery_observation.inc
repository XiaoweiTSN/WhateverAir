// Diagnostic builds sample decisions and transitions on the device task. Use branch flags since window-wide
// accumulated flags cannot identify individual rejections.
void Coordinator::recordStep(StepTrace::Event event,uint64_t at,uint32_t flags,uint32_t limit) {
    auto &io=direct.io;
    auto &step=io.data.step;
    StepTrace::Decision r{};
    r.at=at;
    r.event=event;
    r.flags=flags;
    r.operation=direct.operation;
    r.session=uint32_t(io.plan.session);
    r.plan=uint32_t(io.plan.generation);
    r.away=uint32_t(control.away());
    r.phase=visit.active() ? 1u+uint32_t(visit.phase) : 0;
    r.scan=external;
    r.scanOp=operation;
    r.limit=limit;
    if (operation) r.blockers|=StepTrace::ScanActive;
    if (scanGap(at,io.plan.session)) r.blockers|=StepTrace::Gap;
    if (client.needsHome()) r.blockers|=StepTrace::NeedsHome;
    if (peers.waiting() || wanted) r.blockers|=StepTrace::Pending;
    if (control.away()==AwayPhase::Home) {
        r.blockers|=StepTrace::Protected;
        if (!step.home.since || at<step.home.since) r.blockers|=StepTrace::HostGuardUnknown;
        else if (at-step.home.since<step.home.minUs) r.homeLeftUs=step.home.minUs-uint32_t(at-step.home.since);
    }
    if (event==StepTrace::Closing && (flags&16)) r.blockers|=StepTrace::SingleSlot;
    if (event==StepTrace::Stop || event==StepTrace::Busy)
        r.blockers|=StepTrace::TxBlocked;
    if (external || operation || preparing || event==StepTrace::ScanQueued) {
        r.deadline=search.deadlineUs;
        r.requested=requestedScanUs;
        r.caller=search.caller;
        r.restMs=search.restMs;
        r.awayMs=search.awayMs;
        r.cursor=cursor;
        r.scanFlags=unsigned(preparing) | unsigned(scanLinked)<<1 | unsigned(search.directed())<<2 |
                    unsigned(!external)<<3 | unsigned(operation!=0)<<4;
    }
    if (io.trace.slots && io.trace.latest().session==r.session && at<direct.observer.slotEnd) {
        const auto &row=io.trace.latest();
        r.slot=io.trace.slots;
        r.slotEnd=direct.observer.slotEnd;
        r.channel=row.channel;
        r.index=row.index;
        for (unsigned i=0;r.channel && i<Counters::peers;++i) {
            const auto &p=io.data.wanted[i];
            if (!p.key || !p.admitted || p.removing) continue;
            const auto &wire=step.wire[i];
            if (p.shares(r.index,uint8_t(r.channel))) r.cached|=1u<<i;
            if (wire.covers(p.lifetime,p.key,r.session,r.index) && wire.ordered && wire.synced &&
                wire.scheduleGeneration==io.plan.scheduleGeneration) {
                r.known|=1u<<i;
                if (wire.channel[r.index]==r.channel) r.wire|=1u<<i;
            }
        }
    }
    r.inflight=direct.data.inflight;
    if (r.known&r.cached&~r.wire) r.blockers|=StepTrace::OldOnly;
    if (r.wire&~r.cached) r.blockers|=StepTrace::WireOnly;
    for (const auto &v:io.data.outgoing.items) {
        if (v.state()!=DirectState::Queued || v.kind!=DirectKind::Data) continue;
        ++r.queued;
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto &p=io.data.wanted[i];
            if (p.key && p.lifetime==v.lifetime && p.destination==v.destination) r.queuedPeers|=1u<<i;
        }
    }
    step.record(r);
}

void Coordinator::recordPhase(const DiscoveryPhase &phase,uint64_t now,bool scheduled,bool gap,bool suspended) {
    using T=ClockTrace;
    auto &w=direct;
    auto &trace=w.io.trace;
    const auto &p=w.io.plan;
    // Project expected windows during pauses and scans on a local copy without changing schedule time.
    auto seen=phase;
    if (scheduled || wa_awdl_phase(&w.reference,now,&seen)) {
        uint32_t flags=0;
        if (w.io.locked) flags|=T::Synced;
        if (client.active()) flags|=T::Linked;
        if ((external && !gap) || operation) flags|=T::Scan;
        if (suspended) flags|=T::Suspended;
        if (client.needsHome()) flags|=T::NeedHome;
        if (wanted || peers.waiting() || (!w.operation && visit.active())) flags|=T::Waiting;
        if (scheduled) flags|=T::Admission;
        w.observer.phase(trace,p,seen,now,flags,w.io.data,w.io.counters[DiscoveryChannel::Rx]);
        recordStep(flags&T::Scan ? StepTrace::ScanConflict : StepTrace::Window,now,flags);
    }
}

void Coordinator::recordDemand(const Choice &choice,uint64_t now,bool leaving) {
    using T=ClockTrace;
    auto &row=direct.io.trace.latest();
    const auto demand=choice.demand;
    const bool considered=choice.considered;
    const uint32_t reason=control.away()==AwayPhase::Home ? T::HomeGuard :
        !considered ? T::Deferred : demand==DiscoveryWork::Demand::None ? T::NoDemand :
        !leaving ? T::Short : 0u;
    row.flags|=reason;
    recordStep(StepTrace::Demand,now,reason,uint32_t(demand));
    if (demand!=DiscoveryWork::Demand::None) row.demand=uint32_t(demand);
}

void Coordinator::recordSubmission(DirectPacket &v,uint64_t stamp,ChannelSpec actual,const DiscoveryPhase &phase) {
    auto &w=direct;
    auto &d=w.data;
    const auto &p=w.io.plan;
    auto &f=v.probe;
    f.submit=stamp;
    f.operation=w.operation;
    f.boot=d.io.step.log.boot;
    f.lifetime=v.lifetime;
    auto &clock=w.io.trace;
    f.sendSlot=clock.slots;
    if (clock.slots && (clock.latest().flags&ClockTrace::Posted)) f.flags|=StepTrace::After41;
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=d.io.wanted[i];
        if (q.lifetime!=v.lifetime || !(q.destination==v.destination)) continue;
        f.key=uint32_t(q.key);
        if (q.shares(phase.index,actual.primary)) f.flags|=StepTrace::Cached;
        const auto &wire=d.io.step.wire[i];
        if (wire.covers(v.lifetime,q.key,p.session,phase.index)) {
            f.sample=wire.sample;
            f.flags|=StepTrace::Known;
            if (wire.channel[phase.index]==actual.primary) f.flags|=StepTrace::Wire;
            if (wire.ordered) f.flags|=StepTrace::Ordered;
            if (wire.synced && wire.scheduleGeneration==p.scheduleGeneration) f.flags|=StepTrace::Synced;
        }
        break;
    }
}

void Coordinator::recordVisit(DiscoveryWork::Demand demand,uint8_t ch,uint8_t home) {
    auto &w=direct;
    auto &trace=w.io.trace;
    auto &row=trace.latest();
    row.operation=uint32_t(w.operation);
    row.flags|=ClockTrace::Requested;
    w.observer.operationRow=trace.slots;
    const auto &prior=w.observer.home;
    if (home && prior.channel==home) {
        row.homeAt=uint32_t(prior.at);
        row.homeHi=uint32_t(prior.at>>32);
        row.homeDone=uint32_t(prior.done);
        row.homeChannel=prior.channel;
    }
    w.observer.home={};
    if (home) {
        w.submittedAt=0;
        w.awayGranted=false;
        w.io.data.note(DirectChannel::AwayRequests);
        w.io.data.note(demand==DiscoveryWork::Demand::Transmit ? DirectChannel::AwayTx :
                       demand==DiscoveryWork::Demand::Peer ? DirectChannel::AwayPeer :
                       DirectChannel::AwayAnnounce);
        w.io.data.counters[DirectChannel::AwayLastChannel]=ch;
    }
}
