#pragma once
#include "port.hpp"
#include "control.hpp"

namespace wa {
// Interface leases allow multiple peers subject to per-frame binding and overlap checks. Dedicated leases
// retain their original peer.
struct VisitPlan {
    Flow peer;
    ChannelSpec channel;
    // Monotonic microseconds. Request [start,end) and return by returnBy. Reserve cleanup time before
    // acceptance. Report actual return for every accepted request.
    uint64_t start,end,returnBy;
    VisitScope scope{};
    // For a 2.4 GHz request, all cached peers still share at least one 5 GHz window in the current cycle.
    bool allPeersShare5GHz=false;
    uint64_t until() const { return end<returnBy ? end : returnBy; }
};
struct VisitRequest {
    uint64_t id;
    ChannelSpec home;
    VisitPlan plan;
    // Last confirmed standalone position may avoid retuning. Always confirm readiness. Invalidate across
    // scans, address changes and association.
    ChannelSpec retained{};
};

// Separate from data PeerPort. The original radio completes return even after peer replacement. begin and
// recall submit without reentry. Keep port alive through closed or device shutdown. readyVisit confirms
// tuning. TX authorization may follow. On denied or revoked grants, firmware can report returnedVisit
// directly with actual results.
struct VisitPort {
    // shared asks only about concurrent STA use. Independent requests still need readyVisit even on the
    // home channel.
    virtual bool permits(ChannelSpec,bool shared) const = 0;
    virtual Submission begin(const VisitRequest &) = 0;
    virtual bool recall(uint64_t id) = 0;
    // End only this request. Shutdown additionally requires evidence of hardware isolation and cleanup.
    virtual void closed(uint64_t id) = 0;
protected:
    ~VisitPort() = default;
};

struct TemporaryVisit {
    // Track asynchronous submission only. Control determines radio rights and timing.
    enum Phase { Preparing, Submitted, Recalling, Finishing, Fault } phase=Preparing;
    VisitRequest request{};
    VisitPort *port=nullptr;
    uint64_t grantedStart=0,grantedEnd=0,recalledAt=0;
    bool cancel=false;
    bool active() const { return port!=nullptr; }
    bool scheduled(uint64_t now) const {
        return active() && phase==Preparing && now<request.plan.start;
    }
    bool busy(uint64_t now) const { return active() && !scheduled(now); }
    bool matches(uint64_t id) const { return id && id==request.id; }
    bool owns(Flow f) const {
        return active() && !request.plan.scope.session && f.owner==request.plan.peer.owner && f.path.interface==Interface::Direct &&
               f.path.peer==request.plan.peer.path.peer;
    }
    void close() {
        auto *dest=port;
        const auto id=request.id;
        *this={};
        if (dest) dest->closed(id);
    }
};
}
