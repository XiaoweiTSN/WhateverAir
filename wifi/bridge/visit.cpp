#include "coordinator.hpp"

namespace wa {
using Trip=TemporaryVisit;

uint64_t Coordinator::requestVisit(const VisitPlan &p,VisitPort &port) {
    const auto home=client.home();
    const auto first=front.clock.observed(p.start>time ? p.start : time);
    const bool authorized=p.scope.session ? p.scope.valid() && !p.peer.owner && p.peer.path==Path{} :
                                            !p.scope.uses && peers.bound(p.peer,client.id(),home);
    bool scanning=external!=0;
#ifdef WA_AWDL
    if (scanGap(first,p.scope.session) && p.end<=intermission.choice.end && p.returnBy<=intermission.choice.returnBy &&
        p.scope.session==direct.session && &port==&awdl) scanning=false;
#endif
    if (visit.active() || scanning || wanted || ids.visit==UINT64_MAX || peers.waiting() ||
        !control.apply(Step::Vacant) || !client.canScan() || client.needsHome() ||
        !authorized || (p.channel==home && !p.scope.session) ||
        !region.permits(p.channel) || !port.permits(p.channel,false) ||
        p.until()<=first || (client.active() && !online())) return 0;
    visit.request={++ids.visit,home,p};
#ifdef WA_AWDL
    if (!home.primary && p.scope.session && p.scope.session==direct.session &&
        direct.listening==p.channel) visit.request.retained=direct.listening;
    direct.listening={};
#endif
    visit.port=&port;
    return visit.request.id;
}

bool Coordinator::cancelVisit(uint64_t id) {
    if (!visit.matches(id)) return false;
    visit.cancel=true;
    return true;
}

bool Coordinator::readyVisit(uint64_t id,ChannelSpec actual,uint64_t start,uint64_t end) {
    if (!visit.matches(id) || visit.phase!=Trip::Submitted || visit.cancel) return false;
    const auto now=front.clock.observed(time);
    if (start<now) start=now;
    const auto until=control.grant(id,actual,start,end);
    if (!until) return false;
    visit.grantedStart=start>visit.request.plan.start ? start : visit.request.plan.start;
    visit.grantedEnd=until;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (id==direct.operation) {
        if (auto *r=direct.io.trace.find(direct.observer.operationRow)) {
            r->flags|=ClockTrace::Granted;
            r->granted=uint32_t(start);
        }
    }
    if (id==direct.operation && visit.request.home.primary) {
        direct.awayGranted=true;
        direct.io.data.note(DirectChannel::AwayStarted);
    } else if (id==direct.operation) {
        direct.io.data.note(DirectChannel::SoloReady);
        if (visit.request.retained==actual) direct.io.data.note(DirectChannel::SoloReused);
    }
#endif
    return true;
}

bool Coordinator::returnedVisit(uint64_t id,ChannelSpec actual,ChannelSpec listening) {
    if (!visit.matches(id) || (visit.phase!=Trip::Submitted && visit.phase!=Trip::Recalling))
        return false;
    if (!control.apply(Step::Restore,id,0,actual)) {
        visit.phase=Trip::Fault;
        return false;
    }
#ifdef WA_AWDL
    const auto &plan=visit.request.plan;
#ifdef WA_EVENT_PROBE
    const auto restored=front.clock.observed(time);
    if (id==direct.operation) {
        if (auto *r=direct.io.trace.find(direct.observer.operationRow)) {
            r->flags|=ClockTrace::Restored;
            r->restored=uint32_t(restored);
        }
    }
    if (actual.primary && id==direct.operation && direct.submittedAt) {
        direct.io.data.note(DirectChannel::AwayHome);
        auto &longest=direct.io.data.counters[DirectChannel::AwayMaxUs];
        const auto us=restored-direct.submittedAt;
        if (us>longest) longest=us>UINT32_MAX ? UINT32_MAX : uint32_t(us);
    }
#endif
    if (!actual.primary && !visit.request.home.primary && id==direct.operation &&
        plan.scope.session==direct.session && plan.scope.allows(VisitScope::data) &&
        listening==plan.channel) direct.listening=listening;
#else
    (void)listening;
#endif
    visit.phase=Trip::Finishing;
    return true;
}

bool Coordinator::canAnnounce(uint64_t id,uint64_t plan,uint64_t now,ChannelSpec actual) const {
    return canUse(id,plan,now,actual,Step::Announce);
}

bool Coordinator::canUse(uint64_t id,uint64_t plan,uint64_t now,ChannelSpec actual,Step use) const {
    return plan && visit.matches(id) && visit.request.plan.scope.session==plan &&
           visit.phase==Trip::Submitted && !visit.cancel && !client.needsHome() &&
           actual==visit.request.plan.channel && control.apply(use,id,now,actual);
}

bool Coordinator::permitted(Flow f,uint64_t id,uint64_t now) const {
    return visit.matches(id) && visit.phase==Trip::Submitted && !visit.cancel &&
           visit.owns(f) && !client.needsHome() && peers.bound(f,client.id(),client.home()) &&
           control.apply(Step::VisitTx,id,now,visit.request.plan.channel);
}

// Device task only. Revoke TX immediately on cancellation. Confirm quiescence by return of the original ID.
bool Coordinator::serviceVisit() {
    const auto id=visit.request.id;
    const auto &plan=visit.request.plan;
    if (client.needsHome() || (!plan.scope.session && !peers.bound(plan.peer,client.id(),visit.request.home))) visit.cancel=true;
    switch (visit.phase) {
    case Trip::Preparing: {
        if (visit.cancel || front.clock.observed(time)>=plan.until() || !client.canScan()) {
            visit.phase=Trip::Finishing;
            break;
        }
        if (!peers.empty()) return true;
        if (front.clock.observed(time)>=plan.until() ||
            !control.reserve(id,plan.peer.path.peer,plan.channel,plan.start,plan.end,plan.returnBy,plan.scope)) {
            visit.phase=Trip::Finishing;
            break;
        }
        visit.phase=Trip::Submitted;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        const auto submitted=front.clock.observed(time);
        if (id==direct.operation) {
            if (auto *r=direct.io.trace.find(direct.observer.operationRow)) {
                r->flags|=ClockTrace::Submitted;
                r->submitted=uint32_t(submitted);
            }
        }
#endif
        const auto answer=visit.port->begin(visit.request);
        if (answer==Submission::Reserved && !control.apply(Step::KeepVisitHome,id)) return false;
        if (answer==Submission::Accepted || answer==Submission::Reserved) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            if (visit.request.home.primary && id==direct.operation) direct.submittedAt=submitted;
#endif
            return true;
        }
        // Refusal cancels only the reservation. Only accepted visits require actual return.
        if (answer!=Submission::Refused || !control.apply(Step::Restore,id,0,visit.request.home)) return false;
        break;
    }
    case Trip::Submitted:
        if (visit.cancel && !control.apply(Step::Returning,id) && !control.apply(Step::Revoke,id)) return false;
        if (!control.apply(Step::Returning,id)) return true;
        visit.phase=Trip::Recalling;
        visit.recalledAt=time;
        return visit.port->recall(id);
    case Trip::Recalling:
        return time-visit.recalledAt<5000000;
    case Trip::Finishing: break;
    case Trip::Fault: return false;
    }
    if (control.away()==AwayPhase::Home || control.away()==AwayPhase::Free) visit.close();
    return true;
}
}
