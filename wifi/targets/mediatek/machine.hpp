#pragma once
#include "bridge/coordinator.hpp"
#include "description.hpp"
#include "vendors/mediatek/mt792x/scan_run.hpp"
#include "vendors/mediatek/mt792x/station.hpp"
#include "vendors/mediatek/mt792x/interrupt.hpp"
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
#include "vendors/mediatek/mt792x/rx_clock.hpp"
#endif

namespace wa::mt7922 {
// Use measured MT7922 timing. Allow merging continuously idle continuation slices within ScanRun limits.
inline constexpr ScanSchedule stationScans() {
    ScanSchedule scans{};
#ifdef WA_SCAN_SLICES
    // The first slice measured up to about 574 ms from binding to return. Allow 200 ms after link-up.
    scans.initialHomeUs=200000;
    scans.sliceUs=400000;
    scans.minHomeUs=30000;
#endif
    return scans;
}

// Execute hardware work and translate events. Share Coordinator with callers for request ownership.
class Machine final : private mt792x::Listener, private RadioBackend
#ifdef WA_AWDL
    ,private DiscoveryPort
#endif
{
    RadioState &card;
    uint64_t checked=0,polledUs=0;
    const DeviceClock &watch;
    // Track only host Null Data to the AP. Firmware scans omit host PM1 but still require confirmed PM0 on
    // return.
    enum class Power { Idle, WaitDoze, Protected, NeedWake, WaitWake, Confirmed, Fault };
    Power power=Power::Idle;
    uint32_t powerSerial=0;
    uint64_t scanReturn=0;
    bool configure(const LinkPolicy &,bool home);
    bool depart(uint32_t scanRestUs=0);
    bool notifyAp(bool doze,uint64_t now);
    bool restore(uint64_t now);
    bool reportHome(uint64_t scan,ChannelSpec home,ChannelSpec listening={});
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    using Cost=mt792x::CostTrace;
    uint32_t restMinUs=0;
    void guard(Cost::GuardEvent event,uint32_t value=0);
#endif
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
    mt792x::RxClock rxClock{};
#endif
#ifdef WA_AWDL
#ifdef WA_EVENT_PROBE
    const QueueProbe &homeProbe;
    DirectChannel &dataProbe;
    const DiscoveryChannel &airLog;
#endif
    MacAddress secondary{};
    mt792x::DirectTable directTable;
    PeerReply applyPeer(mt792x::PeerChange,const PeerIdentity &,ChannelSpec,const LinkPhy &);
    PeerReply bindPeer(const PeerIdentity &p) override {
        if (!secondary.valid() || !p.remote.valid() || p.remote==secondary || !p.network.valid() ||
            scanner.running()) return PeerResult::Refused;
        return directTable.bind(mappings,p.flow,p.remote.bytes,p.network.bytes) ?
               PeerResult::Applied : PeerResult::Refused;
    }
    PeerReply releasePeer(const PeerIdentity &p) override {
        return applyPeer(mt792x::PeerChange::Remove,p,{},{});
    }
    bool peerReady(const PeerIdentity &,ChannelSpec window,const LinkPhy &) const override;
    PeerReply preparePeer(const PeerIdentity &p,ChannelSpec window,const LinkPhy &phy) override {
        const auto op=directTable.peerPhy(p.flow).channel ? mt792x::PeerChange::Update : mt792x::PeerChange::Create;
        return applyPeer(op,p,window,phy);
    }
    Setting directAgreement(const Agreement &a,bool enable) override {
        return directTable.aggregation(pipe,mappings,a,enable);
    }
    Offer transmitDirect(Ticket,uint64_t,ChannelSpec,const uint8_t *,unsigned) override;
    VisitRequest direct{};
    uint64_t stopUs=0;
    ChannelSpec tuned{},tuning{};
    bool retainFive=false,returning=false,restored=false,wakeRetried=false;
    bool visitWakeConfirmed() const { return direct.id && restored && power==Power::Confirmed; }
    bool stillListening(uint64_t id,ChannelSpec ch) const override {
        if (!id || direct.id!=id || restored || scanner.running()) return false;
        if (tuned.primary) return tuned==ch;
        if (tuning.primary) return tuning==ch;
        return !direct.home.primary && direct.retained==ch;
    }
    bool permits(ChannelSpec ch,bool shared=false) const override {
        return card.region.permits(ch) && (!shared || ch==session.station().home());
    }
    bool retainFor(const VisitPlan &p) const {
        return p.channel.primary==6 && p.allPeersShare5GHz && directTable.configured5GHz();
    }
    bool canTune(ChannelSpec home,ChannelSpec target,uint64_t now,uint64_t stop,bool retain) const;
    bool acceptsVisit(ChannelSpec,const VisitPlan &,bool consecutive) const override;
    SettingResult identity(const MacAddress &,bool) override;
    Submission begin(const VisitRequest &) override;
    bool recall(uint64_t) override;
    void closed(uint64_t) override;
    bool progressVisit(uint64_t);
    bool finishVisit(uint64_t now);
#endif
public:
    bool updateRegion(const Region &next);
    mt792x::Resident device;
    mt792x::Interrupts interrupts;
    mt792x::Pipe pipe;
    mt792x::WcidMap mappings;
    mt792x::Transmitter tx;
    mt792x::Table table;
    mt792x::ScanRun scanner;
    Coordinator session;
#ifdef WA_RADIO_PROBE
    mt792x::RadioProbe observation;
#endif
    unsigned aggregateLimit=0; // Local TX depth only. Zero adds no limit.
    unsigned stationDepth(Ac ac) const {
        const auto &client=session.station();
        const unsigned window=session.policy.owner==client.id() ? session.policy.aggregation.window : 0u;
        return mt792x::Transmitter::stationDepth(client.linkPhy(),client.hasTxBa(ac),window,aggregateLimit);
    }
    Machine(Pci &pci,Transfer &io,RadioState &radio,Control &core,Counters &c,
            Host &host,Authenticator &auth)
        : card(radio),watch(host.clock),
#ifdef WA_AWDL
#ifdef WA_EVENT_PROBE
          homeProbe(host.probes().timing),dataProbe(radio.proximity.data),airLog(radio.proximity),
#endif
#endif
          device(pci,io,mt792x::rom::images()), interrupts(device,io),
          pipe(device,*this),
          tx(device,card.region,mappings), table(pipe,card.region,mappings), scanner(pipe,card.region,&host.clock),
          session(*this,core,c,radio,host,auth
#ifdef WA_AWDL
                  ,*this
#endif
          )
#ifdef WA_RADIO_PROBE
          , observation(host.probes().timing)
#endif
    {
#ifdef WA_RADIO_PROBE
        pipe.probe=&observation;
#endif
    }
    bool start(mt792x::Origin origin,BlockAckPolicy owners={},BlockAckPolicy directOwners={});
    bool shutdown(Cause reason);
private:
    bool changeAddress(const MacAddress &previous,const MacAddress &next) override;
    bool subscribe(Signal signal) override { return interrupts.start(signal); }
    uint64_t nextPollUs() const override {
#ifdef WA_AWDL
        if (direct.id && !restored && tx.empty() && (!tuned.primary || returning))
            return 0;
#endif
        return interrupts.nextPollUs(polledUs);
    }
    bool poll(uint64_t now) override;
    bool progress(uint64_t now) override;
#if defined(WA_SCAN_SLICES) && defined(WA_HT20)
    uint32_t scanTx=0,scanRx=0;
    ScanSchedule scanSchedule(ScanSchedule defaults) override {
        const auto &stats=session.station().stats;
        scanTx=stats.send;
        scanRx=stats.receive;
        return defaults;
    }
#endif
    Submission startScan(const ScanWork &work) override;
#ifdef WA_AWDL
    uint64_t latestScanResumeUs(const ScanPlan &,const ScanSchedule &,uint32_t) const override;
#endif
    bool cancelScan(uint64_t id) override { return scanner.cancel(id); }
    bool canAcceptData(Flow f) const override { return tx.canAccept(f,stationDepth(f.path.category())); }
    void frame(const mt792x::Rx &rx, const uint8_t *p) override;
    bool receiveReady() override {
#ifdef WA_AWDL
        // RX2 may already hold AP traffic when RX4 confirms PM0. End the batch, return descriptors and let
        // progress() release the visit before normal STA validation and reordering.
        if (visitWakeConfirmed()) return false;
#endif
        return session.receiveReady();
    }
    void scanDone(const WaMtkRx &m) override { scanner.event(m); }
    void txDone(mt792x::TxFree) override;
    void txStatus(uint32_t word,unsigned wcid,unsigned pid) override {
        TxMeasurement sample{};
        const auto owner=session.station().id();
        if (tx.status(word,wcid,pid,owner,sample)) session.measured(owner,sample);
    }
    bool stopping() const override { return session.stopping(); }

    bool prepare(Flow flow,const Profile &p,ChannelSpec target) override;
    Setting hostAgreement(const Agreement &a,bool enable) override { return table.aggregation(a,enable); }
    bool contention(const Wmm &params) override { return table.update(params); }
    bool applyLink(const LinkPolicy &p) override { return configure(p,true); }
    bool bind(uint16_t aid,const Wmm &params,const LinkPhy &phy) override {
        const bool ok=table.bind(aid,params,phy,card.description().enabled.streams);
        if (ok) scanner.associated();
#ifdef WA_RADIO_PROBE
        if (ok) observation.bind(aid,session.station().current().channel);
#endif
        return ok;
    }
    bool install(bool group, uint8_t slot, const uint8_t *key) override {
#ifdef WA_RADIO_PROBE
        if (!group) observation.pairwiseChange();
#endif
        return table.install(group,slot,key);
    }
    Offer send(Ticket t, uint64_t now, ChannelSpec ch, const uint8_t *p, unsigned n) override {
        if (!ch.valid() || !card.region.permits(ch)) return Offer::Drop;
        return tx.send(t,now,ch.primary,table.basic(),p,n,stationDepth(t.path.category()));
    }
    bool empty() const override { return tx.empty(); }
    bool clear() override {
#ifdef WA_RADIO_PROBE
        observation.clear();
#endif
        return table.clear();
    }
};
}
