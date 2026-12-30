// The device task gathers inputs and applies decisions. Choose once per scan gap and revalidate pending
// windows without reranking.
void Coordinator::ScanGap::remember(uint64_t owner,uint16_t slot,ChannelSpec spec,
                                    const RadioDecision &decision,bool shared) {
    using D=RadioDecision;
    if (decision.action!=D::Share && decision.action!=D::Request && decision.action!=D::Wait) {
        // Home service is still active. Reevaluate when it ends.
        if (decision.reason!=D::Protected) *this={};
        return;
    }
    state=shared ? HomeShared : Selected;
    if (shared) homeShared=true;
    session=owner;
    number=slot;
    channel=spec;
    choice=decision;
    // Wait selected a single target. Remember the action for later session authorization.
    if (choice.action==D::Wait) choice.action=shared ? D::Share : D::Request;
}

bool Coordinator::ScanGap::revalidate(uint16_t slot,ChannelSpec spec,
                                      const RadioDecision &available) {
    if (number!=slot || channel!=spec || available.action!=choice.action)
        return false;
    // project already bounded both deadlines by the original grant. Use that same interval even on late
    // wakeup.
    choice=available;
    return true;
}

bool Coordinator::betweenSlices(uint64_t now) {
    auto &gap=intermission;
    const auto &w=direct;
    if (gap.state==ScanGap::Closed) return false;
    if (!front.stopping() && scanLinked==client.active() && (scanLinked || soloScanSession==w.session)) {
        if (!w.fresh() && w.io.plan.generation) return true; // Await the control snapshot.
        if (gap.state==ScanGap::Pending && w.activeTraffic(now)) return true;
        if (gap.matches(w.io.plan) && now<gap.choice.returnBy) return true;
        // After sharing home at no switching cost, allow one off-channel evaluation in this gap without
        // sharing again.
        if (gap.state==ScanGap::HomeShared && w.activeTraffic(now)) {
            gap={};
            gap.state=ScanGap::Pending;
            gap.homeShared=true;
            return true;
        }
    }
    gap={};
    // Deliver event 43 first. Resubmit the physical scan on the next device task pass.
    return w.io.window.channel!=0;
}

DiscoveryWork::Demand Coordinator::project(const DiscoveryPhase &s,uint64_t now,
                                           RadioRequest::Opportunity &out,ChannelSpec &actual,bool between) const {
    using O=RadioRequest::Opportunity;
    using D=DiscoveryWork::Demand;
    const auto home=client.home();
    const auto &w=direct;
    out.start=s.start;
    out.end=s.end;
    const auto ch=w.io.plan.air.slots[s.index].channel;
    out.channel=ch;
    if (!ch) return D::None;
    const auto first=now>s.start ? now : s.start;
    actual=directSlotSpec(w.io.plan.air.slots[s.index]);
    if (!actual.primary) return D::None;
    out.shared=actual==home && awdl.permits(home,true);
    // A previously opened 41 may only continue sharing in place. Never retune for a reused slot number.
    if ((!out.shared || w.io.window.channel!=ch) && w.alreadyOpened(s,now)) return D::None;
    const auto need=w.demandsVisit(ch,s,first);
    if (!out.shared && home.primary && need==D::None) return D::None;
    if (between && intermission.committed() && out.end>intermission.choice.end)
        out.end=intermission.choice.end;
    out.returnBy=out.end;
    if (between) {
        auto resume=backend.latestScanResumeUs(search,schedule,cursor);
        if (resume>search.deadlineUs) resume=search.deadlineUs;
        if (resume<out.returnBy) out.returnBy=resume;
        if (intermission.committed() && intermission.choice.returnBy<out.returnBy)
            out.returnBy=intermission.choice.returnBy;
    }
    // Sharing determines switching cost. Empty listening slots and periodic announcements cannot preempt
    // discovery.
    const bool once=need==D::Announcement && w.io.plan.once.size && w.io.plan.message!=w.usedMessage;
    out.need=need==D::Transmit ? O::Data : need==D::Peer || once ? O::Listen : O::Announce;
    return need;
}

// Combine accepted scans, actual returns, link constraints and adjacent windows here. Use the Rust deadline
// for the request. Preserve the scan deadline and fixed end while waiting.
Coordinator::Choice Coordinator::chooseRadio(uint64_t now,const DiscoveryPhase &phase,
                                             bool mandatory,const ScanPlan *pending) {
    using R=RadioRequest;
    using D=RadioDecision;
    const auto &w=direct;
    const auto &p=w.io.plan;
    auto &gap=intermission;
    const bool between=external && cursor && preparing && !operation && scanLinked==client.active();
    const auto away=control.away();
    const bool busy=visit.active() || operation;
    Choice choice{};
    RadioRequest r{};
    r.now=now;
    if (mandatory) r.flags|=R::Mandatory;
    if (busy) r.flags|=R::InUse;
    if (client.active() && away!=AwayPhase::Free) r.flags|=R::HomeOnly;
    DiscoveryPhase next{};
    ChannelSpec currentSpec{},nextSpec{};
    bool rechecking=false;
    if (!mandatory && !pending) {
        if (busy || wanted || peers.waiting() || client.needsHome()) return choice;
        if (external && (!between || gap.state==ScanGap::Closed ||
            (away!=AwayPhase::Free && away!=AwayPhase::Home))) return choice;
        if (!phase.end || (client.active() && !online()) ||
            (between && gap.state==ScanGap::Pending && (!w.activeTraffic(now) ||
             (!scanLinked && soloScanSession!=w.session)))) {
            if (between) gap={};
            return choice;
        }
        if (client.active() && !control.apply(Step::Data,client.id(),0,client.home())) return choice;
        if (between && gap.matches(p) && now<gap.choice.start) {
            w.io.schedule(gap.choice.start);
            return choice;
        }
        choice.considered=true;
        rechecking=between && gap.committed();
        if (rechecking && !scanGap(now,p.session)) {
            if (gap.state==ScanGap::HomeShared && w.activeTraffic(now)) {
                gap={};
                gap.state=ScanGap::Pending;
                gap.homeShared=true;
            } else gap={};
            return choice;
        }
        auto &current=r.current;
        choice.demand=project(phase,now,current,currentSpec,between);
        if (!rechecking && (client.active() || !current.need) &&
            wa_awdl_phase(&w.reference,phase.end,&next) && next.start==phase.end)
            project(next,now,r.next,nextSpec,between);

        // Ask whether the whole request fits. Switching costs and firmware time units stay in the backend.
        const auto home=client.home();
        const VisitScope scope{p.session,w.io.data.enabled ? VisitScope::all : VisitScope::announce};
        auto fits=[&](const R::Opportunity &o,ChannelSpec spec,uint64_t end,uint64_t by,bool consecutive) {
            const auto first=now>o.start ? now : o.start;
            return spec.primary && first<by && awdl.acceptsVisit(home,
                {{},spec,first,end,by,scope,spec.band==2 && w.allPeersShare5GHz(first)},consecutive);
        };
        if (current.need && !current.shared) {
            // When linked, keep the first boundary for arbitration. The adjacent opportunity carries a
            // fixed segment end across continuations.
            const auto end=between ? phase.end : directResidenceEnd(currentSpec,phase,home.primary!=0);
            if (end>phase.end && fits(current,currentSpec,end,end,true)) {
                if (home.primary) {
                    current.continuous=1;
                    r.next.end=r.next.returnBy=end;
                } else current.end=current.returnBy=end;
            } else if (!fits(current,currentSpec,current.end,current.returnBy,false)) current.returnBy=0;
        }
        if (!current.continuous && r.next.need && !r.next.shared &&
            !fits(r.next,nextSpec,r.next.end,r.next.returnBy,false))
            r.next.returnBy=0;
    }
    if (pending || between) {
        const auto &scan=pending ? *pending : search;
        r.flags|=R::Scan;
        if (scan.directed()) r.flags|=R::Directed;
        r.deadline=scan.deadlineUs;
        if (between && !busy && !mandatory) {
            r.flags|=R::Between;
            if (!rechecking && gap.homeShared) r.flags|=R::HomeShared;
        }
    }
    auto &d=choice.decision;
    wa_decide_radio(&r,&d);
    if (rechecking) {
        if (!gap.revalidate(phase.number,currentSpec,d)) {
            if (gap.state==ScanGap::HomeShared && w.activeTraffic(now)) {
                gap={};
                gap.state=ScanGap::Pending;
                gap.homeShared=true;
            } else gap={};
            d={};
        }
        return choice;
    }
#ifdef WA_EVENT_PROBE
    recordStep(StepTrace::Arbitration,now,d.action,d.reason);
#endif
    if (d.action==D::Wait) w.io.schedule(d.start);
    if (r.flags&R::Between) {
        const bool later=d.reason==D::Next;
        gap.remember(p.session,later ? next.number : phase.number,later ? nextSpec : currentSpec,
                     d,later ? r.next.shared : r.current.shared);
    }
    return choice;
}
