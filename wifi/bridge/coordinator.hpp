#pragma once
#include "backend.hpp"
#include "radio.hpp"
#include "visit.hpp"
#include "peers.hpp"
#include "scan_probe.hpp"
#ifdef WA_AWDL
#include "arbiter.hpp"
#include "discovery_work.hpp"
#endif

namespace wa {
// Borrow bytes through receive only, starting at 802.11 frame control. Zero scan means regular RX.
// Hardware-verified CCMP carries Security. Authenticate whole group ciphertext in software without mixing
// evidence.
struct Reception {
    const uint8_t *bytes;
    unsigned size;
    // RX establishes the band and primary only. It cannot prove return or negotiated bandwidth.
    struct { uint8_t band, primary; } channel;
    int8_t signal;
    uint64_t scan=0;
    Security security{};
    bool ciphertext=false;
    RxFormat format{};
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
    RxMoment moment{};
#endif
#ifdef WA_EVENT_PROBE
    RxInstant instant{};
#endif
};
enum class Dispatch { Ignored, Routed, Opened };

// One instance per boot. The device retains Control and Counters. All callbacks run serially on one device
// task.
class Coordinator final : public Runtime {
    RadioBackend &backend;
    Control &control;
    Counters &ids;
    const Region &region;
    const RadioDescription &device;
    Host &front;
#ifdef WA_EVENT_PROBE
public:
    ScanMeter meter{front.probes().timing};
private:
#endif
    MacAddress local{};
    uint64_t time=0, operation=0, external=0, wanted=0;
    ScanSchedule schedule{};
    uint32_t cursor=0;
    uint64_t soloScanSession=0;
    bool preparing=false, scanLinked=false, joiningPeers=false;
    struct {
        MacAddress target{};
        uint64_t generation=0, release=0;
        bool failed=false;
    } address{};
    uint32_t initialHome(const ScanSchedule &s) const {
        return client.initialHomeLeft(time,s.initialHomeUs);
    }
    // Session makes the final check before submitting regular traffic at home.
    bool stationDuringVisit(Flow f) const {
        return f.path.interface==Interface::Station && visit.phase==TemporaryVisit::Submitted && !visit.cancel;
    }
    bool submitScan();
    bool serviceScan();
    bool serviceJoinPeers();
    bool startDirectedJoin();
    TemporaryVisit visit{};
#ifdef WA_AWDL
    struct ScanGap {
        // Each physical return allows one shared home window and one departure. The scan owns its cursor
        // and standalone session throughout.
        enum State { Closed, Pending, HomeShared, Selected } state=Closed;
        bool homeShared=false;
        RadioDecision choice{};
        uint64_t session=0;
        uint16_t number=0;
        ChannelSpec channel{};
        bool committed() const { return state==Selected || state==HomeShared; }
        bool matches(const DiscoveryPlan &p) const {
            return committed() && session==p.session;
        }
        void remember(uint64_t,uint16_t,ChannelSpec,const RadioDecision &,bool shared);
        bool revalidate(uint16_t,ChannelSpec,const RadioDecision &);
    } intermission{};
    DiscoveryPort &awdl;
    DiscoveryWork direct;
#ifdef WA_EVENT_PROBE
    uint64_t requestedScanUs=0;
    void recordStep(StepTrace::Event,uint64_t at,uint32_t flags=0,uint32_t limit=0);
#endif
    bool scanGap(uint64_t now,uint64_t session) const {
        const auto &g=intermission;
        return external && !operation && preparing && cursor && scanLinked==client.active() &&
               session && session==g.session && g.matches(direct.io.plan) &&
               now>=g.choice.start && now<g.choice.returnBy && now<search.deadlineUs;
    }
    struct Choice {
        RadioDecision decision{};
        DiscoveryWork::Demand demand=DiscoveryWork::Demand::None;
        bool considered=false;
    };
#ifdef WA_EVENT_PROBE
    void recordPhase(const DiscoveryPhase &,uint64_t now,bool scheduled,bool gap,bool suspended);
    void recordDemand(const Choice &,uint64_t now,bool leaving);
    void recordVisit(DiscoveryWork::Demand,uint8_t ch,uint8_t home);
    void recordSubmission(DirectPacket &,uint64_t stamp,ChannelSpec,const DiscoveryPhase &);
#endif
    ChannelSpec directSlotSpec(const Announcement::Slot &) const;
    uint64_t directResidenceEnd(ChannelSpec currentSpec,const DiscoveryPhase &,bool linked) const;
    Announcement outboundAnnouncement(uint8_t kind) const;
    LinkPhy directPeerPhy(const DirectPeer &,ChannelSpec actual,uint8_t peerClass=0) const;
    bool directWindowOpen(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t at) const;
    bool directPeerReady(unsigned peerIdx,ChannelSpec actual,uint64_t at) const;
    bool retireDirectRx(unsigned peerIdx,uint8_t tid,bool graceful,bool hardwarePresent);
    bool teardownDirectBa(unsigned peerIdx,bool graceful,bool hardwarePresent);
    bool beginDirectRx(unsigned peerIdx,const DirectBa::Notice &notice,
                       ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now);
    bool handleDirectBaAction(unsigned peerIdx,const DirectBa::Notice &notice,
                              ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now);
    bool sendDirectBa(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now,uint32_t allowedPeers);
    bool serviceDirectBa(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now,uint32_t allowedPeers);
    DiscoveryWork::Demand project(const DiscoveryPhase &,uint64_t,
                                  RadioRequest::Opportunity &,ChannelSpec &,bool between) const;
    Choice chooseRadio(uint64_t,const DiscoveryPhase &,bool,const ScanPlan *);
    bool betweenSlices(uint64_t now);
    bool discoveryHome(uint8_t channel) const;
    bool discovery(bool suspended,const MacAddress &stationAddress,const ScanPlan *pending) override;
    bool retireDirect(bool pause,uint64_t now);
    bool prepareDirect(ChannelSpec,uint64_t now,const DiscoveryPhase *window);
    bool transfer(ChannelSpec,const DiscoveryPhase &,uint64_t now);
    bool broadcast(ChannelSpec,const DiscoveryPhase &,uint64_t now);
#endif
    bool serviceVisit();
    bool settledPeers() const {
        // PeerTx detaches on disconnect while hardware removal may still be pending.
#ifdef WA_AWDL
        if (direct.data.orphaned(peers,client.id(),client.home())) return false;
#endif
        return peers.empty();
    }
    bool canUse(uint64_t,uint64_t,uint64_t,ChannelSpec,Step) const;
    bool permitted(Flow f,uint64_t id,uint64_t now) const;
    Candidates aps{};
    Profile original{};
    Profile profile{}, target{};
    Join request{};
    ScanPlan search{};
    bool advance(uint64_t now);
    bool serviceRadio(uint64_t now);
    bool begin();
    bool resolve(Cause reason);
    bool withdraw();
    void notify(Result result);
    Client client;
    PeerTx peers;
public:
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    uint64_t observedScan() const { return external; }
#endif
    uint32_t foundLow=0, foundHigh=0, invalid=0, ignored=0;
    Coordinator(RadioBackend &b,Control &core,Counters &c,RadioState &radio,Host &host,
                Authenticator &auth
#ifdef WA_AWDL
                ,DiscoveryPort &discovery
#endif
                )
        : backend(b), control(core), ids(c), region(radio.region), device(radio.description()), front(host),
#ifdef WA_AWDL
          awdl(discovery),direct(radio.proximity),
#endif
          client(core,b,auth,host,c,region,radio.description(),local.bytes), peers(c) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        direct.io.data.step.start(radio.metrics.boots);
#endif
    }
    Coordinator(const Coordinator &)=delete;
    void initialAddress(const uint8_t (&value)[6]) { __builtin_memcpy(local.bytes,value,6); }
    const Client &station() const { return client; }
    const MacAddress &stationAddress() const { return local; }
    uint16_t stationSequence() { return client.nextSequence(); }
    void measured(uint64_t owner,TxMeasurement sample) {
        if (owner && owner==client.id() && client.online() && sample.rate.compatible(client.linkPhy()))
            front.txMeasurement(owner,sample);
    }
    void restoreStats(const ClientStats &total) { client.stats=total; }
    void snapshot(SessionTrace &out) const {
        out.low=foundLow;
        out.high=foundHigh;
        out.invalid=invalid;
        out.ignored=ignored;
        out.phase=uint32_t(client.state());
        out.station=client.stats;
        out.link=client.negotiation();
    }
    bool stop(Cause reason);
    bool quiet() { return control.apply(Step::Quiet); }
    bool stopping() const { return front.stopping(); }
    // startTx and reserveRx serve host negotiation. For software reordering after firmware negotiation, use
    // openRx and closeRx with the original epoch.
    bool startTx(Flow f,unsigned width) {
        return !visit.active() && !external && !operation && control.away()==AwayPhase::Free &&
               client.startTx(f,width,time);
    }
    bool reserveRx(Flow f,unsigned width,RxStream &memory) { return client.reserveRx(f,width,memory); }
    bool openRx(Flow f,uint64_t epoch,ChannelSpec ch,uint16_t head,unsigned width,RxStream &storage) {
        return client.openRx(f,epoch,ch,head,width,storage);
    }
    bool closeRx(Flow f,uint64_t epoch) { return client.closeRx(f,epoch); }
    bool receiveReady() { return !client.online() || (client.flushRx() && front.receiveReady()); }
    bool notifications(Signal signal) override { return backend.subscribe(signal); }
    unsigned waitMs() const override {
        const auto home=preparing ? initialHome(schedule) : 0;
        const bool urgent=operation || (external && !home) || visit.busy(time) || control.away()!=AwayPhase::Free ||
                          joining() || peers.waiting() || (client.active() && !client.canScan());
        const bool pendingRx=client.rxPending()
#ifdef WA_AWDL
                             || direct.data.ba.rxPending(direct.data)
#endif
                             ;
        unsigned wait=urgent ? 2 : (!backend.empty() || !peers.empty() || pendingRx) ? 8 : 32;
        if (home && home<wait*1000u) wait=(home+999)/1000;
        auto next=backend.nextPollUs();
#ifdef WA_AWDL
        if (direct.io.next && direct.io.next<next) next=direct.io.next;
#endif
        if (visit.scheduled(time) && visit.request.plan.start<next) next=visit.request.plan.start;
        if (next!=UINT64_MAX) {
            const auto now=front.clock.observed(time);
            if (next<=now) return 0;
            if (next-now<wait*1000u) return unsigned((next-now+999)/1000);
        }
        return wait;
    }
    bool online() const override { return client.online(); }
    void neighbors(Neighbors &out) const override {
        out.owner=online() ? client.id() : 0;
        out.count=0;
        if (out.owner) aps.neighbors(out,client.current(),region);
    }
    bool joining() const override { return wanted || (client.active() && !online()); }
    bool idle() const override { return !visit.busy(time) && settledPeers() && !external && !wanted && !client.active() && control.apply(Step::Vacant); }
    bool available() const override {
        return !roamTo.channel && !visit.busy(time) && settledPeers() && !external && !wanted && client.canScan() &&
               control.apply(Step::Vacant);
    }
    BeforeScan prepareAddress(const MacAddress &next,uint64_t generation=0) override;
    bool localAddress(const MacAddress &next) override;
    bool update(uint64_t now) override;
    bool scan(uint64_t id,const ScanPlan &plan,uint64_t now) override;
    bool cancel(uint64_t id) override;
    bool join(uint64_t id,const Join &request,uint64_t now) override;
    bool leave(Cause why) override;
    Pull pull(Flow flow,bool scanQueued,uint64_t permit=0) const override;
    Offer send(Flow flow,uint64_t now,const uint8_t *p,unsigned n,uint64_t permit=0) override;
    // Deliver visits and peer completions directly on the device task.
    bool canAnnounce(uint64_t,uint64_t,uint64_t,ChannelSpec) const;
    uint64_t requestVisit(const VisitPlan &,VisitPort &);
    bool cancelVisit(uint64_t id);
    bool readyVisit(uint64_t id,ChannelSpec actual,uint64_t start,uint64_t end);
    bool returnedVisit(uint64_t id,ChannelSpec actual,ChannelSpec listening={});
    bool attach(Flow f,ChannelSpec home,PeerPort &port) {
        return !visit.active() && (online() || idle()) && !external && control.apply(Step::Vacant) &&
               home==client.home() && peers.attach(f,client.id(),home,port);
    }
    bool detach(Flow f) {
        if (!peers.detach(f)) return false;
        if (visit.owns(f)) visit.cancel=true;
        if (!address.release) address={};
        return true;
    }
    bool finish(Ticket t,TxResult result) { return peers.finish(t,result); }
    bool released(const ScanRelease &,bool removed);
    void completed(Ticket task,TxResult result);
    Dispatch receive(const Reception &rx);
    // Only reservations submitted at home need this event. Match full operation IDs to exclude late starts
    // from earlier slices.
    bool scanStarted(uint64_t id) {
        return id && id==operation && control.apply(Step::ScanStarted,id);
    }
    // Use the submitted ScanWork ID. Current system requests and short sequences cannot identify it.
    bool finished(uint64_t id,Result result,uint32_t next=0);
    // Report only after link, TX and RX recover. Cancellation, command completion and timeouts do not
    // establish return.
    bool returned(uint64_t id,ChannelSpec actual);
};
}
