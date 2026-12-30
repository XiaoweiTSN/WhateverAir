#pragma once
#include "pipe.hpp"
#include "wcid.hpp"
#include "bridge/block_ack.hpp"

namespace wa::mt792x {

#ifdef WA_AWDL
// Internal operations also define VisitTrace::Context detail values.
enum class PeerChange : uint8_t { Create, Update, Remove };
// OMAC 1 shares one AP-role firmware context. Install open direct unicast entries only, separate from
// STA_REC, group keys, rate sampling and BA on the main link.
class DirectTable {
    struct Entry {
        uint8_t mac[6]{},bssid[6]{};
        uint64_t owner=0;
        LinkPhy phy{};
        Agreement agreements[2][8]{};
        bool baReset=false;
    } entries[Counters::peers]{};
    // bound counts reserved identities. count covers configured peers including cross-band suspensions.
    unsigned bound=0,count=0;
    // Match installed peers to grants via logicalSpec. Update programmedSpec only on successful BSS 1 RLM
    // or removal. Machine checks radio authorization and tuning independently. Neither field proves
    // listening position.
    ChannelSpec logicalSpec{},programmedSpec{};
    LinkPhy bssPhy{};
    // Suspended firmware entries retain binding identity and WCID. Rebuild on demand in the next common
    // window.
    bool suspended() const { return count && !logicalSpec.primary && !programmedSpec.primary; }
    static SettingResult incomplete(SettingResult r) { r.state=Setting::Fault; return r; }
    static LinkPhy sanitize(const LinkPhy &in);
    static LinkPhy bandBssPhy(ChannelSpec ch,bool allowHt,bool allowVht);
    static bool samePhy(const LinkPhy &a,const LinkPhy &b);
    SettingResult bss(Pipe &,const uint8_t (&)[6],const LinkPhy &,bool);
    SettingResult tune(Pipe &,ChannelSpec);
    SettingResult move(Pipe &,WcidMap &,const uint8_t (&local)[6],ChannelSpec,unsigned peerIdx,
                       const LinkPhy &hwPhy,bool allowHt,bool allowVht);
    enum class Update { Create, Associate, Remove };
    SettingResult change(Pipe &,const uint8_t (&)[6],uint8_t,const LinkPhy &,Update);
public:
#ifdef WA_EVENT_PROBE
    uint8_t observedChannel() const { return logicalSpec.primary; }
#endif
    uint8_t programmedChannel() const { return programmedSpec.primary; }
    ChannelSpec programmed() const { return programmedSpec; }
    bool empty() const { return !bound && !logicalSpec.primary && !programmedSpec.primary; }
    bool ready(Flow,ChannelSpec,const LinkPhy &,const uint8_t *remote,const uint8_t *network) const;
    LinkPhy peerPhy(Flow f) const {
        if (!f.valid() || f.path.interface!=Interface::Direct || !f.path.peer ||
            f.path.peer>Counters::peers) return {};
        const auto &e=entries[f.path.peer-1];
        return e.owner==f.owner ? e.phy : LinkPhy{};
    }
    uint8_t txBaWindow(Flow f) const {
        if (!f.valid() || f.path.interface!=Interface::Direct || !f.path.peer ||
            f.path.peer>Counters::peers || f.path.tid>=8) return 0;
        const auto &e=entries[f.path.peer-1];
        if (e.owner!=f.owner) return 0;
        const auto &a=e.agreements[1][f.path.tid];
        return a.epoch ? a.width : 0;
    }
    bool needsRebuild(ChannelSpec target) const {
        return count && (!programmedSpec.primary || programmedSpec.band!=target.band);
    }
    bool needsDrain(ChannelSpec target,Flow f,const LinkPhy &phy) const;
    // Registered peers without STA configuration may require first installation in this window.
    bool configured5GHz() const { return count && count==bound && programmedSpec.band==5 && programmedSpec.primary; }
    bool consumeContextReset(Flow f) {
        if (!f.valid() || f.path.interface!=Interface::Direct || !f.path.peer ||
            f.path.peer>Counters::peers) return false;
        auto &e=entries[f.path.peer-1];
        if (e.owner!=f.owner) return false;
        const bool had=e.baReset;
        e.baReset=false;
        return had;
    }
    bool bind(WcidMap &,Flow,const uint8_t (&remote)[6],const uint8_t (&network)[6]);
    SettingResult suspend(Pipe &,WcidMap &,const uint8_t (&local)[6]);
    SettingResult update(Pipe &,WcidMap &,Flow,const uint8_t (&local)[6],const uint8_t (&remote)[6],
                         const uint8_t (&network)[6],ChannelSpec,const LinkPhy &,
                         bool allowHt,bool allowVht,PeerChange);
    Setting aggregation(Pipe &,WcidMap &,const Agreement &,bool enable);
    bool matches(Flow,uint8_t,const uint8_t *) const;
};
#endif

// Never rebind entries with outstanding references. Use row 0 for STA and WCID-mapped rows for peers. Count
// accepted unicast per queue. Return old tokens to their owners after limits shrink.
class DataLanes {
    struct Lane { uint64_t owner; unsigned used; };
    Lane lanes[1+Counters::peers][4]{};
    Lane &lane(Flow f) { return lanes[f.path.peer][unsigned(f.path.category())]; }
public:
    bool ready(Flow f,unsigned depth) const {
        if (!f.valid() || f.path.peer>Counters::peers) return false;
        const auto &q=lanes[f.path.peer][unsigned(f.path.category())];
        return (!q.used || q.owner==f.owner) && q.used<depth;
    }
    unsigned charge(Flow f,unsigned depth) {
        if (!ready(f,depth)) return 0;
        auto &q=lane(f);
        q.owner=f.owner;
        return ++q.used;
    }
    unsigned refund(Flow f) {
        if (!f.valid() || f.path.peer>Counters::peers) return 0;
        auto &q=lane(f);
        if (!q.used || q.owner!=f.owner) return 0;
        return q.used--;
    }
};

class Transmitter {
    static constexpr unsigned limit = rom::Rings::dataPages;
    static_assert(limit && !(limit & (limit-1)) && limit <= 8192);
    struct Slot {
        Ticket task;
        uint64_t since;
        uint16_t token;
        uint8_t wcid;
        uint8_t depth;
        bool direct;
        uint32_t airUs;
    };
    Resident &device;
    const Region &region;
    WcidMap &mappings;
    Slot slots[limit]{};
    Offer queueFrame(Ticket,uint64_t,uint8_t wcid,uint16_t basic,const uint8_t *,unsigned,
                     unsigned depth=dataBudget,uint8_t directTries=0,uint32_t directAirUs=0,
                     bool directRa=false);
    uint32_t cursor = 0;
    uint64_t blockedSince = 0;
    uint64_t blockedOwner = 0;
    // Keep only the latest STA rate request. Late PIDs cannot update the next sample.
    uint64_t sampledOwner=0,sampledAt=0;
    uint8_t lastPid=2,sampledWcid=0;
    bool fault = false;
    // Increase ordinary TX queue depth after TX BA establishment based on width and peer RX streams.
    static constexpr unsigned dataBudget = 16;
    static constexpr unsigned maxDataBudget = 64;
    static_assert(dataBudget > 0 && dataBudget <= maxDataBudget && maxDataBudget <= limit - 8);
public:
    static constexpr unsigned defaultAttempts=15;
    static unsigned stationDepth(const LinkPhy &phy,bool txBa,unsigned window,unsigned aggregateLimit) {
        const auto width=phy.operating().widthMHz;
        unsigned depth=dataBudget;
        if (txBa && phy.active()) {
            if (width>=80) depth=phy.peerRxNss>=2 ? maxDataBudget : 48u;
            else if (width>=40 || phy.peerRxNss>=2) depth=32u;
        }
        if (window && window<depth) depth=window;
        return aggregateLimit && aggregateLimit<depth ? aggregateLimit : depth;
    }
    static unsigned directDepth(bool linked,const LinkPhy &phy,bool txBa,unsigned window,unsigned aggregateLimit) {
        unsigned depth=linked ? 2u : dataBudget;
        if (txBa && phy.active()) {
            const auto width=phy.operating().widthMHz;
            if (width>=80) depth=linked ? 32u : 48u;
            else if (width>=40) depth=linked ? 24u : 32u;
            else depth=linked ? 8u : dataBudget;
            if (window && window<depth) depth=window;
        }
        return aggregateLimit && aggregateLimit<depth ? aggregateLimit : depth;
    }
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    VisitProbe *visit=nullptr;
    static_assert(limit==128);
#endif
    DataLanes lanes{};
    // All ACs, direct multicast and control share one physical page count. Reserve the last eight for
    // control and address maintenance.
    bool roomForData() const { return trace.pending<limit-8; }
    bool canAccept(Flow f,unsigned depth) const { return roomForData() && lanes.ready(f,depth); }
    unsigned pendingDirect=0;
    uint32_t pendingDirectAirUs=0;
    uint64_t oldestDirectSince() const {
        if (!pendingDirect) return 0;
        uint64_t oldest=0;
        for (const auto &s:slots)
            if (s.task.owner && s.direct && (!oldest || s.since<oldest)) oldest=s.since;
        return oldest;
    }
    struct {
        uint32_t pending = 0, accepted = 0, busy = 0, success = 0, failed = 0, stale = 0;
        uint32_t mismatch=0, unpaired=0;
    } trace{};
    Transmitter(Resident &r,const Region &map,WcidMap &m) : device(r),region(map),mappings(m) {}
    Offer send(Ticket task, uint64_t now, uint8_t channel, uint16_t basic,
               const uint8_t *bytes, unsigned n,unsigned depth=dataBudget);
#ifdef WA_AWDL
    Offer direct(Ticket,uint64_t,uint8_t,const uint8_t (&address)[6],const DirectTable &,
                 const uint8_t *,unsigned,uint8_t tries,uint32_t airUs=0,unsigned depth=dataBudget);
    Offer announce(Ticket,uint64_t,uint8_t channel,const uint8_t (&address)[6],
                   const uint8_t *,unsigned,uint32_t airUs=0);
#endif
    bool release(unsigned token,bool ok,unsigned wcid,Ticket &out);
    bool status(uint32_t word,unsigned wcid,unsigned pid,uint64_t owner,TxMeasurement &out);
    bool current(uint64_t now) const;
    bool empty() const { return trace.pending == 0; }
};

struct Network {
    uint8_t bssid[6], channel, dtim;
    uint16_t interval, aid, rates, basicRates;
    bool shortSlot;
    Flow flow;
    WcidPair ids{1,19};
    Wmm wmm{};
    LinkPhy phy{};
    uint16_t localHeTxMcs = 0xfffa;
};

class Table {
    Pipe &pipe;
    const Region &region;
    WcidMap &mappings;
    bool present = false, connected = false;
    uint16_t rtsThreshold=2347;
    bool dynamicPower=false;
    uint8_t keys = 0;
    Network network{};
    Agreement agreements[2][8]{};
    bool peer(bool add, bool fresh);
    bool groupPeer(bool add);
    bool contention();
    bool bss(bool add);
    bool key(bool group, uint8_t id, const uint8_t *temporal);
public:
    Table(Pipe &p,const Region &r,WcidMap &m) : pipe(p),region(r),mappings(m) {}
    bool prepare(const Network &ap);
    bool update(const Wmm &params);
    SettingResult setRts(uint16_t rts);
    SettingResult setPowerSave(bool save);
    Setting aggregation(Agreement a,bool enable);
    bool bind(uint16_t aid,const Wmm &params={},const LinkPhy &phy={},uint8_t localStreams=2);
    bool install(bool group, uint8_t id, const uint8_t *temporal);
    bool clear();
    bool active() const { return present; }
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    TimHint beaconHint(const uint8_t *p,unsigned n,uint8_t channel) const {
        if (!connected || n<36 || channel!=network.channel || *p!=0x80 ||
            __builtin_memcmp(p+10,network.bssid,6) || __builtin_memcmp(p+16,network.bssid,6))
            return TimHint::Unknown;
        return stationTim(p,n,network.aid);
    }
#endif
    uint16_t basic() const { return network.basicRates ? network.basicRates : network.rates; }
};
}
