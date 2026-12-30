#pragma once
#include "proximity.hpp"

namespace wa::tahoe {
// Borrow Skywalk pointers under one work-loop gate. Host manages only Tahoe pools, queues and manager
// calls. Return packets after pull finishes. Hardware descriptor reuse cannot recycle system packets.
// Retain pointers across backpressure.
template<class Host,class Tx,class Rx>
class DirectPackets {
    using P=DiscoveryProbe;
    NativeReturns<Tx,64> returns;
    PendingInput<Rx,1024> held;
    bool online=false,blocked=false,closing=false;
    MacAddress blockedFor{};
    uint64_t session=0;

    bool active(Host &h) {
        auto &e=h.endpoint();
        IOLockLock(e.lock);
        const auto id=e.direct.settings.session();
        const bool ok=online && e.direct.running && e.direct.settings.enabled();
        IOLockUnlock(e.lock);
        if (id!=session || !ok) {
            if (session) held.invalidate();
            session=ok ? id : 0;
        }
        return ok;
    }
    bool deliver(Host &h,Rx *p,bool accepted) {
        const bool posted=h.finishRx(p,accepted);
        auto &probe=h.endpoint().direct.probe;
        probe.add(posted ? P::InputPosted : P::InputFreed);
        if (accepted && !posted) probe.add(P::InputNoRoom);
        return posted;
    }
    bool pump(Host &h) {
        auto &e=h.endpoint();
        auto &probe=e.direct.probe;
        if (!returns.drain([&](Tx *p) {
#ifdef WA_EVENT_PROBE
            // post may reenter. Never access p afterward.
            bool reported=false,logged=false;
            const auto token=returns.postingToken(p,reported,logged);
#endif
            const bool ok=h.post(p);
#ifdef WA_EVENT_PROBE
            // Shutdown also drains inside the gate. Return natively outside the lock and update records and
            // snapshots under the endpoint lock.
            IOLockLock(e.lock);
            if (e.port) e.port->radio.proximity.data.step.posted(token,e.now(),ok,reported,logged);
            IOLockUnlock(e.lock);
#endif
            probe.add(ok ? P::TxReturned : P::TxRetry);
            return ok;
        })) return false;
        if (closing && returns.empty()) {
            closing=false;
            h.finishData();
        }
        if (blocked && returns.available() && active(h)) {
            IOLockLock(e.lock);
            const bool room=e.port && e.port->radio.proximity.data.outgoing.available(false,blockedFor,session);
            IOLockUnlock(e.lock);
            if (room) {
                // requestDequeue may enter pull synchronously. On further backpressure pull sets the flag
                // again.
                blocked=false;
                blockedFor={};
                if (!h.dequeue()) { blocked=true; return false; }
            }
        }
        return true;
    }
public:
    unsigned pull(Host &h,Tx *const *packets,unsigned count) {
        if (!count || !packets || !active(h)) return 0;
        auto &e=h.endpoint();
        auto &probe=e.direct.probe;
        unsigned n=0;
        for (;n<count && online;++n) {
            auto *p=packets[n];
            auto token=returns.accept(p);
            if (!token) { blockedFor={}; break; }
#ifdef WA_EVENT_PROBE
            const auto pulled=e.now();
#endif
            unsigned len=0;
            auto *bytes=h.txBytes(p,len);
            bool valid=bytes && len>=54 && len<=1498 && bytes[12]==0x86 && bytes[13]==0xdd;
            MacAddress mac;
            bool missing=false;
            if (valid) {
                __builtin_memcpy(mac.bytes,bytes,6);
                IOLockLock(e.lock);
                const auto *peer=e.direct.peers.find(mac);
                const auto local=e.direct.settings.local();
                valid=e.direct.settings.accepts(session) && (!peer || !peer->removing) &&
                    !__builtin_memcmp(bytes+6,local.bytes,6) &&
                    (mac.bytes[0]&1 ? mac.bytes[0]==0x33 && mac.bytes[1]==0x33 : mac.valid() && !(mac==local));
                missing=valid && !peer && !(mac.bytes[0]&1);
                const auto pending=valid && peer && !peer->admitted ? peer->key : 0;
                const auto sink=e.direct.sink;
                IOLockUnlock(e.lock);
                if (pending && !e.cacheExpected(sink,mac,pending)) missing=true;
            }
            if (!valid) {
                returns.finish(token);
                probe.add(P::TxBad);
                e.requestPacketService();
            } else {
                if (!e.offerDirect(token,bytes,len
#ifdef WA_EVENT_PROBE
                                   ,missing,pulled
#endif
                                   )) {
                    returns.withdraw(token);
                    blockedFor=mac;
                    break;
                }
                // Only Apple's manager initiates caching. Packets await handoff inside the gate during
                // synchronous 143.
                if (missing) probe.add(h.demand(mac) ? P::Demand : P::Unknown);
                // Record only accepted unicast. Apple looks up current cache entries from headers. No peer
                // pointers survive callbacks.
                if (!(mac.bytes[0]&1) && online &&
                    returns.record(token,[&](Tx *v,void *scratch) { return h.logRequest(v,scratch); }))
                    probe.add(P::TxRequests);
            }
            probe.add(P::TxPulled);
        }
        if (n<count && online) {
            blocked=true;
            probe.add(P::TxStalled);
        }
        return n;
    }
    static void complete(void *context,uint64_t token,bool ok,bool reported) {
        auto &h=*static_cast<Host *>(context);
        auto &q=h.data;
        void *scratch=nullptr;
        auto *p=q.returns.finish(token,&scratch);
        if (p && scratch && reported && q.active(h) && h.report(p,ok,scratch)) {
#ifdef WA_EVENT_PROBE
            q.returns.markReported(token);
#endif
            h.endpoint().direct.probe.add(P::TxReported);
        }
    }
    static bool input(void *context,const uint8_t *bytes,unsigned n) {
        auto &h=*static_cast<Host *>(context);
        auto &q=h.data;
        auto &probe=h.endpoint().direct.probe;
        if (!q.active(h) || !bytes || n<54 || n>1514) return false;
        auto *p=q.held.available() ? h.makeRx(bytes,n) : nullptr;
        if (!p) { probe.add(P::InputNoBuffer); return false; }
        const auto before=q.session;
        bool pending=false,posted=false;
        const bool accepted=h.offerRx(p,pending);
        if (!accepted) probe.add(P::InputRejected);
        if (accepted && pending) probe.add(P::InputHeld);
        q.held.arrive(p,accepted,pending,[&](Rx *packet,bool ok) {
            posted=q.deliver(h,packet,ok && q.active(h) && q.session==before);
        });
        if (accepted && pending) {
            if (!q.active(h) || q.session!=before) q.held.invalidate();
            return true;
        }
        return posted;
    }
    void pending(Host &h,Rx **packets,unsigned count,bool send) {
        const bool live=active(h);
        held.complete(packets,count,send && live,[&](Rx *p,bool ok) { deliver(h,p,ok && active(h)); });
    }
    static bool service(void *context) {
        auto &h=*static_cast<Host *>(context);
        return h.data.pump(h);
    }
    static void running(void *context,bool enabled) {
        auto &h=*static_cast<Host *>(context);
        auto &q=h.data;
        if (enabled==q.online) return;
        q.online=enabled;
        if (enabled) {
            q.closing=false;
            q.active(h);
            h.startData();
        } else {
            q.blocked=false;
            q.blockedFor={};
            q.session=0;
            q.held.invalidate();
            q.returns.cancel();
            q.closing=true;
            h.stopData();
        }
    }
    void detached(Host &h) {
        held.clear([&](Rx *p,bool) { deliver(h,p,false); });
    }
};
}
