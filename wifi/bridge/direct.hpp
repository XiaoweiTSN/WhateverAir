#pragma once
#include "direct_channel.hpp"
#include "direct_ba.hpp"
#include "peers.hpp"

namespace wa {
enum class PeerResult : uint8_t { Applied, Pending, Refused, Fault };
enum class ScanRetention : uint8_t { Detach, Preserve };
struct PeerReply {
    PeerResult result;
    bool replied;
    uint32_t status;
    // The backend confirms binding properties. Only stable installed contexts may survive external scans.
    // contextReset signals a rebuilt peer context with hardware BA entries cleared.
    ScanRetention scan=ScanRetention::Detach;
    PeerScope scope=PeerScope::Station;
    bool contextReset=false;
    PeerReply(PeerResult r,bool answered=false,uint32_t code=0,ScanRetention keep=ScanRetention::Detach,
              PeerScope owner=PeerScope::Station,bool reset=false)
        : result(r),replied(answered),status(code),scan(keep),scope(owner),contextReset(reset) {}
};
// One identity per cache lifetime. The backend owns channel, rate and firmware index.
struct PeerIdentity {
    Flow flow;
    MacAddress remote,network;
};
struct DirectPort {
    // Confirm caching only after bindPeer succeeds. Release cancels pending work and guarantees old
    // requests cannot take effect. Recheck Pending with the same identity. Arguments expire on return.
    virtual PeerReply bindPeer(const PeerIdentity &) = 0;
    virtual PeerReply releasePeer(const PeerIdentity &) = 0;
    // Prepare on demand. window describes the radio, phy the negotiated peer rate and width.
    // phy.operating() shares the primary and fits the window. Resident identities can be ready immediately.
    // Recheck shared resources on every admission.
    virtual bool peerReady(const PeerIdentity &,ChannelSpec window,const LinkPhy &phy) const = 0;
    virtual PeerReply preparePeer(const PeerIdentity &,ChannelSpec window,const LinkPhy &phy) = 0;
    // Optional host-driven direct ADDBA/DELBA. Common code checks peerReady before enabling. On disable,
    // return Applied even if suspension or reset already cleared the entry.
    virtual Setting directAgreement(const Agreement &,bool) { return Setting::Refused; }
    // Ticket::kind selects announcements, indications, BA management, multicast or unicast. deadline uses
    // absolute monotonic microseconds. Only Queued takes ownership. For busy or pending work, signal
    // readiness or provide nextPollUs.
    virtual Offer transmitDirect(Ticket,uint64_t deadline,ChannelSpec,const uint8_t *,unsigned) = 0;
protected:
    ~DirectPort() = default;
};

// One instance per boot. The device task tracks identities and completions. Hardware entries stay
// backend-private.
struct DirectWork final : PeerPort {
    DirectChannel &io;
    explicit DirectWork(DirectChannel &lane) : io(lane) {}
    PeerResult result(PeerReply reply) {
        if (reply.result==PeerResult::Refused) io.note(DirectChannel::PeerRefused);
#ifdef WA_EVENT_PROBE
        if (reply.replied) {
            io.note(DirectChannel::ContextReplies);
            if (reply.status) io.contextStatus=reply.status;
        }
#endif
        return reply.result;
    }
    struct Binding {
        Flow flow{};
        MacAddress remote{},network{};
        uint64_t session=0,lifetime=0;
        bool installed=false,retiring=false;
        ScanRetention scan=ScanRetention::Detach;
        uint64_t retryAt=0;
        ChannelSpec prepareChannel{};
        LinkPhy preparing{},activePhy{};
        uint64_t prepareVisit=0;
        uint64_t deniedKey=0,deniedUntil=0;
        uint16_t qosSequence=0;
        bool denied(uint64_t key,uint64_t now) const { return key==deniedKey && now<deniedUntil; }
        PeerIdentity identity() const { return {flow,remote,network}; }
        DirectBa::Scope baScope() const { return {flow.owner,session,lifetime}; }
    } bound[Counters::peers]{};
    DirectBa ba{};
    void clearBinding(unsigned peer) {
        if (peer>=Counters::peers) return;
        ba.clearPeer(peer);
        bound[peer]={};
    }
    bool rejectRx(const uint8_t *p,unsigned n,const uint8_t *bssid,DirectChannel::Metric reason) {
#ifdef WA_EVENT_PROBE
        if (n>=24 && !__builtin_memcmp(p+16,bssid,6)) io.note(reason);
#else
        (void)p; (void)n; (void)bssid; (void)reason;
#endif
        io.note(DirectChannel::DataRxRejected);
        return false;
    }
    uint64_t refused[Counters::peers]{};
    // If 143 needs a common window, canceling preparation still requires actual readiness before event 51.
    uint64_t needsWindow[Counters::peers]{};
    static constexpr unsigned recentCount=64;
    struct Recent {
        MacAddress from{};
        uint64_t at=0,rxAt=0;
        uint16_t sequence=0;
        uint8_t tid=0;
        bool unicast=false,calibrated=false;
    } recent[recentCount]{};
    struct Seen {
        MacAddress address{};
        uint64_t at=0,unicast=0;
    } present[Counters::peers]{};
    unsigned presentCount=0;
    const Seen *lastSeen(MacAddress addr,uint64_t since) const {
        for (unsigned i=0;i<presentCount;++i)
            if (present[i].address==addr && present[i].at>=since) return &present[i];
        return nullptr;
    }
    void observe(const uint8_t *address,uint64_t at,bool unicast=false) {
        MacAddress mac;
        __builtin_memcpy(mac.bytes,address,6);
        for (unsigned i=0;i<presentCount;++i)
            if (present[i].address==mac) {
                if (at>present[i].at) present[i].at=at;
                if (unicast && at>present[i].unicast) present[i].unicast=at;
                return;
            }
        if (presentCount<Counters::peers) present[presentCount++]={mac,at,unicast ? at : 0};
    }
    unsigned history=0,inflight=0,nextLane=0;
    uint16_t sequence=0;
    uint32_t serial=0;
    ScanRelease releasing{};
    BeforeScan beforeScan(const ScanRelease &t) override {
        if (releasing.request || !t.request || !t.peer.path.peer || t.peer.path.peer>Counters::peers)
            return BeforeScan::Refused;
        const auto i=t.peer.path.peer-1;
        auto &b=bound[i];
        if (!b.flow.owner || b.flow.owner!=t.peer.owner || !(b.flow.path==t.peer.path))
            return BeforeScan::Refused;
        const bool keepScan=b.scan==ScanRetention::Preserve;
        const bool keepJoin=t.scope==PeerScope::Interface && (!t.joinScan || keepScan);
        if (b.installed && !b.retiring && !b.preparing.channel &&
            ((t.reason==ReleaseReason::Scan && keepScan) || (t.reason==ReleaseReason::Join && keepJoin)))
            return BeforeScan::Compatible;
        // Release on address change, pending preparation or absent compatibility guarantees. The manager
        // owns the Apple cache.
        b.retiring=true;
        io.ready[i]=0;
        releasing=t;
        return BeforeScan::Releasing;
    }
    bool orphaned(const PeerTx &peers,uint64_t link,ChannelSpec home) const {
        for (const auto &b:bound)
            if (b.flow.owner && !peers.bound(b.flow,link,home)) return true;
        return false;
    }
    void completed(Ticket t,TxResult result) override;
    bool receive(const uint8_t *p,unsigned n,MacAddress local,const uint8_t *bssid,
                 uint64_t session,uint64_t now,bool inSlot,bool retained,
                 bool heardInSlot=true,uint64_t rxAt=0,bool rxCalibrated=false);
    void reset();
    void finish(DirectPacket &v,bool ok) {
        if (v.kind==DirectKind::Indication) io.changed=true;
        else io.delivery=true;
        v.finish(ok);
    }
    bool busy(Flow flow) const {
        if (ba.flightBusy(flow)) return true;
        for (const auto &v:io.outgoing.items)
            if (v.sent() && v.ticket.owner==flow.owner && v.ticket.path==flow.path) return true;
        return false;
    }
};
}
