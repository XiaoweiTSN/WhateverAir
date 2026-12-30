#pragma once
#include "port.hpp"

namespace wa {
// The port decides whether independent MAC contexts conflict with scans. Tickets omit hardware indices.
enum class ReleaseReason : uint8_t { Scan, Address, Join };
// Bindings follow STA topology by default. Confirmed independent roles follow only direct interface and
// peer generations.
enum class PeerScope : uint8_t { Station, Interface };
struct ScanRelease {
    Flow peer;
    uint64_t link=0, request=0;
    ChannelSpec home;
    ReleaseReason reason=ReleaseReason::Scan;
    PeerScope scope=PeerScope::Station;
    bool joinScan=false;
};

// Same-channel ports borrow bytes during submission only. Complete asynchronously on the device task.
// Release and completion callbacks confer no raw TX rights.
struct PeerPort {
    // Releasing requires asynchronous completion without upward callbacks during the call. Success confirms
    // generation removal.
    virtual BeforeScan beforeScan(const ScanRelease &) { return BeforeScan::Compatible; }
    // Last usable time in monotonic microseconds. UINT64_MAX for persistent home without a temporary grant.
    virtual Offer submit(Ticket,uint64_t /*deadline*/,ChannelSpec,const uint8_t *,unsigned) { return Offer::Drop; }
    virtual void completed(Ticket,TxResult) = 0;
protected:
    ~PeerPort() = default;
};

class PeerTx {
    struct Binding {
        PeerPort *port;
        uint64_t link;
        ChannelSpec home;
        uint32_t serial;
        PeerScope scope=PeerScope::Station;
        bool matches(uint64_t id,ChannelSpec ch) const {
            return scope==PeerScope::Interface || (link==id && home==ch);
        }
    };
    Binding peers[Counters::peers]{};
    struct Pending { Ticket ticket; uint64_t since; };
    // Track accepted outstanding tickets including detached generations. Retain the original packet on
    // exhaustion.
    Pending pending[64]{};
    unsigned active=0;
    ScanRelease clearing{};
    uint64_t issued=0;
    bool uncertain=false;
    Counters &ids;
    bool known(Flow f) const {
        return f.valid() && f.path.interface==Interface::Direct && f.path.peer<=Counters::peers &&
               ids.peerOwner[f.path.peer-1]==f.owner && peers[f.path.peer-1].port;
    }
public:
    explicit PeerTx(Counters &c) : ids(c) {}
    bool waiting() const { return clearing.request!=0; }
    uint64_t pendingRequest() const { return clearing.request; }
    bool hasAttached() const {
        for (const auto &p:peers) if (p.port) return true;
        return false;
    }
    bool empty() const { return !active && !waiting() && !uncertain; }
    BeforeScan beforeScan(uint64_t now,uint64_t link,ChannelSpec home,ReleaseReason reason=ReleaseReason::Scan,
                          bool joinScan=false) {
        if (!empty()) return BeforeScan::Releasing;
        for (unsigned i=0;i<Counters::peers;++i) {
            auto &p=peers[i];
            if (!p.port) continue;
            if (!p.matches(link,home) || ids.release==UINT64_MAX) return BeforeScan::Refused;
            const Flow peer{ids.peerOwner[i],{Interface::Direct,uint8_t(i+1),0}};
            const ScanRelease token{peer,link,++ids.release,home,reason,p.scope,joinScan};
            const auto action=p.port->beforeScan(token);
            if (action==BeforeScan::Compatible) {
                if (reason==ReleaseReason::Scan ||
                    (reason==ReleaseReason::Join && p.scope==PeerScope::Interface)) continue;
                return BeforeScan::Refused;
            }
            if (action==BeforeScan::Releasing) {
                clearing=token;
                issued=now;
            }
            return action;
        }
        return BeforeScan::Compatible;
    }
    bool released(const ScanRelease &t,bool ok) {
        const auto f=clearing.peer;
        if (!waiting() || t.request!=clearing.request || t.link!=clearing.link ||
            t.home!=clearing.home || t.reason!=clearing.reason || t.scope!=clearing.scope ||
            t.joinScan!=clearing.joinScan ||
            t.peer.owner!=f.owner || !(t.peer.path==f.path)) return false;
        clearing={};
        if (known(f)) {
            if (ok) detach(f);
        } else if (!ok) {
            // Interface gone and revocation failed. Without the port, hardware release cannot be confirmed.
            uncertain=true;
        }
        return true;
    }
    bool attach(Flow f,uint64_t link,ChannelSpec home,PeerPort &port) {
        if (waiting() || !f.valid() || f.path.interface!=Interface::Direct || f.path.peer>Counters::peers ||
            f.path.tid || (link ? !home.valid() : home.packed()!=0)) return false;
        auto &p=peers[f.path.peer-1];
        auto &last=ids.peerOwner[f.path.peer-1];
        if (p.port || f.owner<=last) return false;
        last=f.owner;
        p={&port,link,home,0};
        return true;
    }
    // Transfer ownership only after successful binding. Preserve Flow and sequence without moving or
    // resetting in-flight tokens.
    bool bindToInterface(Flow f) {
        if (waiting() || !known(f)) return false;
        auto &p=peers[f.path.peer-1];
        p.scope=PeerScope::Interface;
        p.link=0;
        p.home={};
        return true;
    }
    bool detach(Flow f) {
        if (!known(f) || (waiting() && clearing.peer.path.peer==f.path.peer)) return false;
        peers[f.path.peer-1]={};
        return true;
    }
    void disconnect() { for (auto &p:peers) p={}; }
    void forgetLinked() { for (auto &p:peers) if (p.link) p={}; }
    bool bound(Flow f,uint64_t link,ChannelSpec home) const {
        if (!known(f)) return false;
        const auto &p=peers[f.path.peer-1];
        return p.matches(link,home);
    }
    bool ready(Flow f) const {
        return !waiting() && known(f) && active<sizeof pending/sizeof *pending;
    }
    Offer send(Flow f,uint64_t now,const uint8_t *data,unsigned n,ChannelSpec target,uint64_t deadline) {
        if (!data || !n) return Offer::Drop;
        return submit(f,now,[&](Ticket t) { return peers[f.path.peer-1].port->submit(t,deadline,target,data,n); });
    }
    // Register tickets only on acceptance. No reentrant completion during submission.
    template<class Submit> Offer submit(Flow f,uint64_t now,const Submit &sendNow) {
        if (!known(f)) return Offer::Drop;
        auto &p=peers[f.path.peer-1];
        if (p.serial==UINT32_MAX) return Offer::Fault;
        if (!ready(f)) return Offer::Busy;
        for (auto &slot:pending) {
            if (slot.ticket.owner) continue;
            Ticket t{f.owner,++p.serial,Kind::Network,Payload::Other,f.path};
            const auto result=sendNow(t);
            if (result==Offer::Queued) { slot={t,now}; ++active; }
            return result;
        }
        return Offer::Busy;
    }
    bool finish(Ticket t,TxResult result) {
        if (!t.owner || t.path.interface!=Interface::Direct || t.kind!=Kind::Network) return false;
        for (auto &slot:pending) {
            const auto &old=slot.ticket;
            if (old.owner!=t.owner || old.serial!=t.serial || !(old.path==t.path)) continue;
            const auto actual=old;
            slot={};
            --active;
            if (known(actual.flow())) peers[actual.path.peer-1].port->completed(actual,result);
            return true;
        }
        return false;
    }
    bool current(uint64_t now) const {
        if (uncertain) return false;
        if (waiting() && now>=issued && now-issued>=5000000) return false;
        if (active) for (const auto &slot:pending)
            if (slot.ticket.owner && now>=slot.since && now-slot.since>=5000000) return false;
        return true;
    }
};
}
