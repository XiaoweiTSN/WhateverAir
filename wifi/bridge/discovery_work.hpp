#pragma once
#include "discovery_channel.hpp"
#include "direct.hpp"
#include "visit.hpp"

namespace wa {
// Backends report actual grant and return. Announcements require control authorization. Home sharing avoids
// retuning. Specify primary, center and width. Discovery broadcasts need no synthetic peer.
struct DiscoveryPort : VisitPort, DirectPort {
    // Preview without reserving resources. Combine consecutive windows or accept the first alone. begin
    // rechecks and readyVisit reports usable time after return reserves.
    virtual bool acceptsVisit(ChannelSpec home,const VisitPlan &,bool consecutive) const = 0;
    // Allow passive RX at residence boundaries only with backend channel confirmation. Never extend windows
    // or grant TX. Default false when firmware can leave autonomously.
    virtual bool stillListening(uint64_t,ChannelSpec) const { return false; }
    virtual SettingResult identity(const MacAddress &local,bool on) = 0;
};

// Share a device session with the ordinary client. Revoke all permissions and bindings on stop.
struct DiscoveryWork {
    DiscoveryChannel &io;
    DirectWork data;
    explicit DiscoveryWork(DiscoveryChannel &channel) : io(channel),data(channel.data) {}
    bool allPeersShare5GHz(uint64_t start) const;
    bool fresh() const { return io.fresh(); }
    Setting identity(DiscoveryPort &port,const MacAddress &value,bool on) {
        const auto result=port.identity(value,on);
        if (result.state!=Setting::Applied) io.note(DiscoveryChannel::IdentityFailed);
#ifdef WA_EVENT_PROBE
        if (result.hasStatus) {
            io.note(on ? DiscoveryChannel::IdentityOnReplies : DiscoveryChannel::IdentityOffReplies);
            io.counters[on ? DiscoveryChannel::IdentityOnStatus : DiscoveryChannel::IdentityOffStatus]=result.status;
        }
#endif
        return result.state;
    }
    // Device task only. New plans replace TX schedules without preempting operations awaiting return.
    MacAddress active{};
    // Ended standalone residence can prove listening position only. No extension or TX grant.
    ChannelSpec listening{};
    uint64_t attemptedEnd=0;
#ifdef WA_EVENT_PROBE
    ClockObserver observer{};
    uint64_t submittedAt=0;
    bool awayGranted=false;
#endif
    uint64_t session=0, operation=0, generation=0, refused=0;
    uint64_t psfAt=0, usedMessage=0, skipped=0;
    uint32_t serial=0;
    uint64_t pendingTx=0;
    // Freeze the final slot at request time. Track 41 attempts per operation independently of previous
    // publication.
    uint16_t sequence=0, visitNumber=0, visitLast=0;
    bool visitAttempted=false;
    struct Observation {
        MacAddress from{};
        SyncReference ref{};
        uint64_t at=0;
    } observation{};
    // Track clocks and TLV 18 directly from announcements without private system queries or probes. Compare
    // received, syncedAt and capsAt with DirectPeer::since in monotonic RX time, falling back to arrival.
    // Announcements lacking capabilities cannot refresh old capabilities. Once accepted under this root and
    // lifetime, live schedules permanently supersede 143 even after expiry or tree departure.
    struct LivePeer {
        MacAddress address{},root{},syncedLocalRoot{};
        uint64_t received=0,syncedAt=0,capsAt=0,session=0;
        DiscoveryTiming timing{};
        PeerSequence sequence{};
        DirectPeerCaps caps{};
        uint8_t timingValid=0;
        // Two calibrated MIs in distinct slots establish the peer timeline. PSFs cannot extend it.
        struct Witness {
            uint64_t received=0,epoch=0,pairedSince=0;
            uint16_t number=0;
        } mi{};
        // Consecutive PSFs can correct the bootstrap index but cannot grant new slots.
        bool background=false;
        uint64_t previousPsf=0;
        void witness(const LivePeer *previous,const SyncReference &,uint8_t channel,bool calibrated);
        uint64_t ttl() const { return uint64_t(timing.period)*1024*timing.step*timing.count*4; }
    } livePeers[16]{};
    unsigned liveNext=0;
    DiscoveryTiming reference{};
    MacAddress leader{},activeRoot{};
    uint8_t frame[24+2304]{};

    struct PeerWindow {
        bool known=false,live=false,overlaps=false,allowBootstrap=true;
        uint64_t readyAt=0,until=0;
        uint8_t peerClass=0;
#ifdef WA_EVENT_PROBE
        uint8_t peerIndex=0;
        bool independent=false,background=false,reply=false;
#endif
    };
    const DirectPeerCaps *peerCaps(const DirectPeer &) const;
    void reset();
    bool activeTraffic(uint64_t now) const;
    bool compatible(const LivePeer &) const;
    uint64_t liveSince(const LivePeer &,uint64_t now) const;
    void adopt(LivePeer &,uint64_t now) const;
    PeerWindow peerWindow(const DirectPeer &,const DiscoveryPhase &,uint8_t channel,uint64_t now) const;
    Announcement outbound(uint8_t kind) const;
    bool alreadyOpened(const DiscoveryPhase &,uint64_t now) const;
    enum class Demand { None, Transmit, Peer, Announcement };
    Demand demandsVisit(uint8_t channel,const DiscoveryPhase &phase,uint64_t now) const;
    bool continues(uint8_t channel,const DiscoveryPhase &,uint64_t now) const;
    bool receive(const uint8_t *p,unsigned n,uint8_t channel,int level,uint64_t now,RxMoment moment={}
#ifdef WA_EVENT_PROBE
                 ,RxInstant instant={},DirectEvidence::Reject *rejected=nullptr
#endif
                 );
    void close(uint64_t now);
    void select(uint64_t now);
    bool follow(const Observation &,uint64_t now);
    void schedule(uint64_t when) { io.schedule(when); }
};
}
