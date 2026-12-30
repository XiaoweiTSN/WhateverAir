#pragma once
#include "software_events.hpp"
#include "phy_sample.hpp"
#include "bridge/coordinator.hpp"
#include "bridge/station_setup.hpp"
#include <optional>
#include "platform/interrupt.hpp"

namespace {
// Two synthetic bands for offline tests only. Unsuitable for hardware TX or regulatory decisions.
#ifdef WA_VHT80
constexpr Region testBand{"00",true,
    {{1,0,true,true,false},{5,0,true,true,false},{6,0,true,true,false},{10,0,true,true,false},
     {36,0,true,true,false},{40,0,true,true,false},{44,0,true,true,false},{48,0,true,true,false},
     {149,0,true,true,false},{153,0,true,true,false},{157,0,true,true,false},{161,0,true,true,false}},12,
    {{2,1,3,40},{2,6,8,40},{5,36,38,40},{5,36,42,80},{5,149,155,80},{5,161,155,80},{5,161,159,40}},7};
#else
constexpr Region testBand{"00",true,{{1,0,true,true,false},{6,0,true,true,false},
                                    {149,0,true,true,false},{161,0,true,true,false}},4};
#endif

// Firmware returns scans whole or by band. The system sees only events, key results and frame handoffs.
template<class AP=WirelessAp,class Auth=NoCredentials,unsigned DataLimit=5,unsigned DataMax=DataLimit,
         unsigned DirectLimit=DataLimit>
struct SoftwareRadio : Radio, SoftwareEvents<DataLimit,DataMax>, private RadioBackend
#ifdef WA_AWDL
    ,private DiscoveryPort
#endif
{
    using Point=AP;
    // Choose software radio capabilities independently of hardware target headers.
#ifdef WA_HE80
    static constexpr auto buildMode=StationMode::He80;
#elif defined(WA_VHT80)
    static constexpr auto buildMode=StationMode::Vht80;
#elif defined(WA_HT20)
    static constexpr auto buildMode=StationMode::Ht;
#else
    static constexpr auto buildMode=StationMode::Legacy;
#endif
#ifdef WA_TX_BA
    static constexpr auto initiate=BlockAckPolicy::Host;
#else
    static constexpr auto initiate=BlockAckPolicy::Disabled;
#endif
#ifdef WA_RX_BA
    static constexpr auto reorder=BlockAckPolicy::Host;
#else
    static constexpr auto reorder=BlockAckPolicy::Disabled;
#endif
#ifdef WA_AWDL
    using Setup=StationSetup<buildMode,initiate,reorder,initiate,reorder>;
#else
    using Setup=StationSetup<buildMode,initiate,reorder>;
#endif
    static_assert(DirectLimit>0 && DirectLimit<=DataMax);
    static constexpr unsigned directBurst=DirectLimit;
    static constexpr unsigned baseDepth=DataLimit;
    // Return by band with independent slice and rest settings. Verify initial protection with historical joins.
    static constexpr ScanSchedule stationScans() {
#ifdef WA_SCAN_SLICES
        return {380000,25000,200000};
#else
        return {};
#endif
    }
    static void limitAggregation(unsigned) {} // Firmware handles coexistence internally without changing host queues.
    AP access;
    LocalPhy capabilities=fullPhy;
    BlockAckPolicy owners{};
#ifdef WA_AWDL
    BlockAckPolicy directOwners=Setup::directOwners;
#else
    BlockAckPolicy directOwners{};
#endif
    uint8_t bands=RadioDescription::Ghz2|RadioDescription::Ghz5;
    // Test-only audit of bind parameters received by firmware. The system cannot read this record.
    const LinkPhy &binding() const { return boundPhy; }
#ifdef WA_HE80
    uint8_t enabledWidth=80,enabledStreams=2;
    bool enableHe=true;
#endif
    InterruptGate gate{};
    static constexpr bool canProtectScan=true;
    bool hostScans=false,bookScan=false;
    bool scanEach=false;
    bool firmwarePm=false,returnBands=false,manageSettings=false,canIsolate=false;
    uint16_t defaultRts=2347,departureRts=2347;
    unsigned configuredRts=2347,stationPm=0,attemptLimit=0,policies=0;
    unsigned radioRts() const { return configuredRts; }
    unsigned agreementWidth(bool tx,unsigned tid) const { return negotiatedWidth[tx][tid]; }
    unsigned radioPm() const { return stationPm; }
    unsigned txTries() const { return attemptLimit; }
    unsigned changesSent() const { return policies; }
    uint32_t rejectRts=0,rejectPower=0;
    unsigned rtsCommands=0,powerCommands=0;
#ifdef WA_AWDL
    uint32_t refusedIdentity=0,refusedContext=0;
    bool hostVisits=false;
    uint64_t grantLimitUs=0,grantDelayUs=0,grantedStart=0,grantedEnd=0,requestedStart=0;
    mutable uint64_t checkedStart=0;
    // Firmware-private timing. Expose only request eligibility and actual grants.
    uint32_t startDelay=8000,returnDelay=10000,stayLimit=48000;
    uint32_t soloStart=0,soloReturn=0;
    uint64_t stopVisit=0,frameDeadline=0,airEnd=0;
    bool singleSolo=false,paired=false,denyVisit=false;
    bool interruptVisit=false,rejectInterval=false;
    unsigned visitRecalls=0;
    bool preserveScanPeers=false;
    bool independentPeers=false;
    unsigned bindings=0;
    unsigned scansWithPeers=0;
    unsigned directCapacity=DirectLimit;
    bool indicationBlocked=false;
    MacAddress pausedPeer{};
    // Inject Busy or local drops for actions independently of an available data queue.
    std::function<Offer(uint8_t)> admitAction;
    unsigned awayTunes=0,standaloneTunes=0,directAttemptLimit=0;
    unsigned soloTunes() const { return standaloneTunes; }
    unsigned departures() const { return awayTunes; }
    unsigned directTxTries() const { return directAttemptLimit; }
    void checkVisitPressure(unsigned held) const {
        assert(held && held<=directBurst && directTxTries()>0);
    }
    void hostVisitPower() { hostVisits=true; }
    // Reservation precedes grant. Signal the edge at tuning completion without revealing future times.
    uint64_t nextTuneUs=0,tuningUntil=0,switchAt=0,landedUs=0;
    bool resetOnBandChange=false;
    void volatileRadio() { resetOnBandChange=true; }
    void splitScan() { scanEach=true; }
    void continuousRadio() { paired=true; stayLimit=1000000; }
    ChannelSpec listeningOn() const {
        if (scan.id || tuningUntil) return {};
        return tuned.primary ? tuned : boundPhy.operating();
    }
    void delayTune(unsigned us) { nextTuneUs=us; landedUs=0; }
    uint64_t deviceEvent() const { return tuningUntil; }
    void refuseContext(uint32_t code) { refusedContext=code; }
    bool blockRemove=false;
    bool failMove=false,stablePeers=false,injectContextReset=false;
    PeerResult preparationReply=PeerResult::Applied;
    unsigned preparations=0;
    unsigned directBaAdds=0,directBaRemoves=0;
    uint64_t directBaEpoch[Counters::peers][2][8]{};
    uint8_t directBaWidth[Counters::peers][2][8]{};
    unsigned peerChanges() const { return preparations; }
    bool servesPeer(uint8_t channel) const {
        return directPeers[0].flow.owner && (stablePeers || directPeers[0].radio.primary==channel);
    }
    const LinkPhy &directPeerPhy(unsigned i=0) const { return directPeers[i].phy; }
    unsigned directBaSize(bool tx,unsigned tid=0,unsigned i=0) const { return directBaWidth[i][tx][tid]; }
    void failBandChange() { failMove=true; }
    unsigned removing=0;
    void delayDetach(bool hold) { blockRemove=hold; }
    unsigned detachAttempts() const { return removing; }
    void refuseIdentity(uint32_t code) { refusedIdentity=code; }
#endif
    void refuseLinkSetting(bool power=false,uint32_t code=1) {
        (power ? rejectPower : rejectRts)=code;
    }
    unsigned commandsFor(bool power) const { return power ? powerCommands : rtsCommands; }
    uint64_t scanDeadline=0;
    unsigned scanWorkCount() const { return access.searches; }
    static void checkQuietSlices(unsigned parts,unsigned,unsigned) { assert(parts==1); }
    // Use only plan and band. Real-time hints cannot change firmware cursor returns.
    static void checkScanWork(unsigned quiet,unsigned realtime) { assert(quiet && quiet==realtime); }
    bool suppress=false,notified=false;
    uint64_t pollAt=UINT64_MAX;
    void suppressEdge(bool drop) { suppress=drop; }
    void earlyHint() { notify(); }
    bool strayEdge() { return gate.raise(); }
    void notify() { if (!suppress && gate.raise()) notified=true; }
    Auth auth;
    unsigned attempts=0;
    static const Region &defaults() { return testBand; }
    bool updateRegion(const Region &next) override { commitRegion(next); return true; }
    SoftwareRadio(const Region &map=defaults()) : Radio(map) { memcpy(address,wlan::local,6); }
    Runtime *boot(Host &listener) override {
        assert(!session && !blocked);
        if (!control.apply(attempts ? Step::Resume : Step::Init,attempts ? 0 : 1)) return nullptr;
        ++attempts;
        pm={};
        waiting.reset();
#ifdef WA_AWDL
        directMac={}; vacation={}; tuned={}; leaving=restored=false;
        directAttemptLimit=0;
        airEnd=stopVisit=0;
        for (auto &p:directPeers) p={};
        memset(directBaEpoch,0,sizeof directBaEpoch);
        memset(directBaWidth,0,sizeof directBaWidth);
#endif
        configuredRts=2347;
        stationPm=attemptLimit=0;
        rtsCommands=powerCommands=rejectRts=rejectPower=0;
        ++metrics.boots;
        if (this->rejectBoot) {
            this->rejectBoot=false;
            ++metrics.failures;
            metrics.faultBoot=metrics.boots;
            assert(control.apply(Step::Stop) && control.apply(Step::Quiet));
            return nullptr;
        }
        LinkControls controls{31,true,true};
        controls.probeBytes=768;
        controls.privateProbes=true;
#if defined(WA_TX_BA) && defined(WA_RX_BA)
        if (owners.tx==BlockAckPolicy::Host && owners.rx==BlockAckPolicy::Host) controls.limitedWindow=8;
#endif
#ifdef WA_HE80
        assert(identify({{"Software","Reference","Virtual radio"},
                         {bands,2,true},{bands,enabledWidth,enabledStreams,true,true,enableHe},controls,capabilities,owners,directOwners}));
#elif defined(WA_VHT80)
        assert(identify({{"Software","Reference","Virtual radio"},
                         {bands,2,false},{bands,80,2,true,true,false},controls,capabilities,owners,directOwners}));
#else
        assert(identify({{"Software","Reference","Virtual radio"},
                         {bands,1,false},{bands,20,1,true,true,false},controls,capabilities,owners,directOwners}));
#endif
        memcpy(local.bytes,address,6);
        session.emplace(static_cast<RadioBackend &>(*this),control,ids,*this,listener,auth
#ifdef WA_AWDL
                        ,static_cast<DiscoveryPort &>(*this)
#endif
                        );
        metrics.online=1;
        session->restoreStats(metrics.station);
        session->initialAddress(address);
        return &*session;
    }
    bool stop(Cause why) override {
        if (!session) return true;
        gate.close();
        assert(gate.quiet());
        notified=false;
        pollAt=UINT64_MAX;
        const bool ok=session->stop(why);
        scan={};
        this->resetEvents();
        incoming.clear();
        // Power loss clears association and negotiated results. Allow standalone visits immediately after wake.
        const bool quiet=clear() && ok && session->quiet();
        metrics.online=0;
        metrics.exit=uint32_t(why);
        ++metrics.stops;
        if (why==Cause::Hardware) {
            ++metrics.failures;
            metrics.faultBoot=metrics.boots;
        }
        observe();
        session.reset();
        return quiet;
    }
    void observe() override {
        if (session) {
            session->snapshot(metrics);
            metrics.link.txBudget=stationDepth(Ac::BestEffort);
        }
        metrics.generation=publication;
    }
    void refuseScan() { refuse=true; }
    bool beginReservedScan() {
        assert(scan.id && scan.pendingStart);
        if (session->scanStarted(scan.id+1) || !session->scanStarted(scan.id)) return false;
        scan.pendingStart=false;
        return !session->scanStarted(scan.id);
    }
    void duplicateScan() { assert(last.id); repeat=true; }
    void missHome() { misdirect=true; }
    void injectFrame(const Bytes &v,unsigned key=0,uint64_t pn=0) {
        assert(session && (v.size()>=24 || (v.size()==20 && v[0]==0x84)));
        notify();
        incoming.push_back({v,access.channel,{pn,uint8_t(pn!=0),uint8_t(key),uint8_t(pn!=0),0,{}}});
    }
    void injectBurst(const Bytes &v,uint64_t pn) { injectFrame(v,0,pn); }
    void injectAggregate(const Bytes &v,uint64_t pn) {
        injectFrame(v,0,pn);
        const auto ch=boundPhy.operating();
        const uint8_t rxStreams=boundPhy.he() ? (((boundPhy.heRxMcs>>2)&3)!=3 ? 2 : 1) :
                                boundPhy.vht() ? (((boundPhy.vhtRxMcs>>2)&3)!=3 ? 2 : 1) :
                                boundPhy.active() ? (boundPhy.htMcs[1] ? 2 : 1) : 1;
        const bool ht20=boundPhy.mode==PhyMode::Ht && ch.widthMHz==20 && rxStreams==1;
        incoming.back().format={RxFormat::Aggregate,ht20,boundPhy.mode,ch.widthMHz,rxStreams};
    }
    void injectStation(const Bytes &v,uint8_t channel,uint64_t pn) {
        injectAt(v,channel); incoming.back().security={pn,1,0,1,0,{}};
    }
    void injectAt(const Bytes &v,uint8_t channel) {
        assert(session && (v.size()>=24 || (v.size()==20 && v[0]==0x84)));
        notify();
        incoming.push_back({v,channel,{}});
    }
#ifdef WA_AWDL
    void injectTimed(const Bytes &v,uint8_t channel,uint64_t stampUs=0) {
        injectAt(v,channel);
        incoming.back().arrival={stampUs ? stampUs : timer/1000,RxMoment::Synchronized};
    }
#endif
    void inject6(const Bytes &v,uint8_t primary) {
        assert(session);
        notify();
        incoming.push_back({v,primary,{},false,6});
    }
    void injectCiphertext(const Bytes &v,uint8_t channel) {
        // No decryption metadata. Derive key index, PN and authentication from air frames.
        assert(session && (v.size()>=24 || (v.size()==20 && v[0]==0x84)));
        notify();
        incoming.push_back({v,channel,{},true});
    }
    // Inject port callbacks to test ownership above firmware token deduplication.
    void injectReturn(Ticket t,TxResult result) { session->completed(t,result); }
    bool stalled=false, drainOnAgreement=false, refuseBa=false, dropRequest=false;
    uint64_t directAgreementDelayUs=0;
#ifdef WA_AWDL
    Bytes duringDirectAgreement{};
#endif
    void stallRing() { stalled=true; }
    void freeRing() { stalled=false; }
    void pollOnAgreement() { drainOnAgreement=true; }
private:
    struct Rx {
        Bytes bytes;
        uint8_t channel;
        Security security;
        bool ciphertext=false;
        uint8_t band=uint8_t(channel<=14 ? 2 : 5);
        RxFormat format{};
#ifdef WA_AWDL
        RxMoment arrival{};
#endif
    };
    void dispatch(const Rx &rx) {
        const auto &v=rx.bytes;
        Reception frame{v.data(),unsigned(v.size()),{rx.band,rx.channel},access.beaconSignal(v),0,rx.security,rx.ciphertext,rx.format};
#ifdef WA_AWDL
        frame.moment=rx.arrival;
        // Tag only management announcements on this slice's listening channels with the scan ID.
        if (scan.id && !scan.pendingStart && !scan.done && rx.channel<sizeof scan.listening &&
            scan.listening[rx.channel] && v.size()>=25 && v[0]==0xd0 && v[24]==127) frame.scan=scan.id;
#endif
        session->receive(frame);
    }
    std::deque<Rx> incoming;
    Control control;
    Counters ids{};
    MacAddress local{};
    std::optional<Coordinator> session;
    struct {
        uint64_t id;
        ChannelSpec home;
        bool cancelled, done;
        uint8_t band=0;
        bool wake=false;
        uint32_t next=0;
        uint8_t listening[197]{};
        bool pendingStart=false;
    } scan{}, last{};
    bool repeat=false, refuse=false, misdirect=false;
    ScanPlan savedPlan{};
    std::optional<ScanWork> waiting;
    struct {
        bool asleep=false,failed=false,waking=false,awake=false;
        uint32_t id=0;
    } pm;
    uint32_t nullSerial=0;
    // Optional host proxy. AP sleep state changes via received frames. Wait separately for device completion.
    bool nullData(bool sleep,uint64_t now) {
        if (stalled) return true;
        const auto &sta=session->station();
        uint8_t data[24];
        const auto size=wa_wifi_manage_wide(&sta.current(),local.bytes,
            sleep ? Action::Doze : Action::Awake,session->stationSequence(),&capabilities,
            0,0,false,false,data,sizeof data);
        assert(size==24 && !pm.id && sta.id() && sta.home()==boundPhy.operating() && !stationPm);
        const Ticket task{sta.id(),++nullSerial,Kind::Power};
        if (!this->enqueue(task,now,DataLimit)) return false;
        pm.id=task.serial;
        pm.asleep=sleep;
        pm.waking=!sleep;
        assert(access.receive(sta.home().primary,data,size).empty());
#ifdef WA_EVENT_PROBE
        if (scan.id && !sleep) {
            session->meter.restored(true,sta.stats,now);
            session->meter.submitted();
        }
#endif
        return true;
    }
    bool protectionResult(Ticket t,TxResult result,uint64_t now) {
        if (!pm.id || t.serial!=pm.id || t.owner!=session->station().id()) return false;
        pm.id=0;
        pm.failed=result!=TxResult::Confirmed;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (pm.failed && vacation.id) proximity.data.note(DirectChannel::AwayPmFailed);
#endif
        if (!pm.waking) return true;
#ifdef WA_EVENT_PROBE
        if (scan.id) session->meter.result(!pm.failed,session->station().stats,now);
#else
        (void)now;
#endif
        pm.awake=!pm.failed;
        return pm.awake;
    }


    bool changeAddress(const MacAddress &previous,const MacAddress &next) override {
        assert(local==previous);
#ifdef WA_AWDL
        assert(!(next==directMac));
        for (const auto &p:directPeers) assert(!p.flow.owner);
#endif
        local=next;
        return true;
    }
    bool subscribe(Signal signal) override { return gate.open(signal); }
    uint64_t nextPollUs() const override {
#ifdef WA_AWDL
        if ((tuningUntil && !leaving) || (pm.id && this->waitingReceipt())) return pollAt;
        if (vacation.id && !restored && (!tuned.primary || (leaving && empty())))
            return 0;
#endif
        return pollAt;
    }
    // Choose depth by TX BA installed in firmware independently of host queues and width.
    unsigned stationDepth(Ac ac) const {
        for (uint8_t tid=0;tid<8;++tid)
            if (sessions[1][tid] && Path{Interface::Station,0,tid}.category()==ac) return DataMax;
        return DataLimit;
    }
    bool canAcceptData(Flow f) const override { return this->space(f,stationDepth(f.path.category())); }
#ifdef WA_AWDL
    uint64_t latestScanResumeUs(const ScanPlan &plan,const ScanSchedule &schedule,uint32_t cursor) const override {
        const auto needed=remainingScan(plan,schedule,cursor);
        return needed && needed<plan.deadlineUs ? plan.deadlineUs-needed : 0;
    }
    virtual uint64_t remainingScan(const ScanPlan &plan,const ScanSchedule &schedule,uint32_t cursor) const {
        if (!scanEach && (schedule.sliceUs || returnBands)) {
            assert(cursor==0xb500);
            return schedule.sliceUs ? schedule.sliceUs : UINT64_MAX;
        }
        uint64_t reserve=0;
        for (unsigned ch=1;ch<sizeof plan.channels;++ch) {
            if (!plan.channels[ch] || (0xd000u|ch)<cursor) continue;
            const auto ms=plan.channels[ch]==2 ? plan.activeMs : plan.passiveMs;
            reserve+=uint64_t(ms ? ms : 1)*1000; // Defer firmware results until at least the next tick.
        }
        return reserve ? reserve : UINT64_MAX;
    }
#endif
    Submission startScan(const ScanWork &work) override {
        assert(!scan.id && !waiting && work.id && work.now<work.plan.deadlineUs);
        scanDeadline=work.plan.deadlineUs;
#ifdef WA_AWDL
        lastListen={};
        assert(!vacation.id);
        for (const auto &p:directPeers) if (p.flow.owner) {
            assert(preserveScanPeers);
            ++scansWithPeers;
            break;
        }
#endif
        if (refuse) { refuse=false; return Submission::Refused; }
        if (work.home.primary && !manageSettings && !configure(session->policy,false))
            return Submission::Fault;
        const bool held=!empty() && !(canIsolate && !hostScans && this->stationFrames(session->station().id()));
        scan={work.id,work.home,false,false};
        scan.pendingStart=bookScan && work.home.primary && !hostScans && !held;
        if (held || (work.home.primary && hostScans)) {
            savedPlan=work.plan;
            waiting.emplace(ScanWork{savedPlan,work.id,work.now,work.home,work.schedule,work.cursor,work.otherTraffic});
            if (!held && !nullData(true,work.now)) return Submission::Fault;
        } else launch(work);
        return scan.pendingStart ? Submission::Reserved : Submission::Accepted;
    }
    void launch(const ScanWork &work) {
        ++access.searches;
        if (work.home.primary) {
            scan.wake=hostScans || !firmwarePm;
            assert(access.asleep==hostScans && (!stationPm || manageSettings));
        }
        // Yield RF by band. Resume tokens use a different format from MT7922 cursors.
        if (!scanEach && (work.schedule.sliceUs || returnBands)) {
            assert(!work.otherTraffic);
            bool low=false,high=false;
            for (unsigned ch=1;ch<sizeof work.plan.channels;++ch)
                if (work.plan.channels[ch]) (ch<=14 ? low : high)=true;
            if (low && high) scan.band=work.cursor ? 5 : 2;
            assert(!work.cursor || (work.cursor==0xb500 && scan.band==5));
            if (scan.band==2) scan.next=0xb500;
        }
        // Standalone firmware uses channel tokens independently of MT7922 slice numbering.
        if (work.otherTraffic) assert(!work.home.primary && !work.schedule.sliceUs && !access.asleep);
        bool taken=false;
        for (unsigned ch=1;ch<sizeof scan.listening;++ch) {
            const auto mode=work.plan.channels[ch];
            if (!mode || (scan.band && (ch<=14 ? 2 : 5)!=scan.band)) continue;
            if (work.otherTraffic || scanEach) {
                if (work.cursor && (0xd000u|ch)<work.cursor) continue;
                if (taken) { scan.next=0xd000u|ch; break; }
                assert(!work.cursor || (0xd000u|ch)==work.cursor);
                taken=true;
            }
            scan.listening[ch]=mode;
            if (access.observed) access.observed->visit(ch,mode==2);
            if (mode==2) {
                const uint8_t empty[6]{};
                const auto *from=work.plan.probeAddress;
                access.hearProbe(ch,memcmp(from,empty,6) ? from : local.bytes);
            }
            if (mode==2 && ch==access.channel) {
                assert(work.plan.probe.used<=768);
                access.probeRequest(work.plan.probe.data,work.plan.probe.used);
            }
        }
    }
    bool cancelScan(uint64_t id) override {
        assert(id==scan.id);
        scan.cancelled=true;
        return true;
    }
#ifdef WA_AWDL
    // Report residence in a separate next batch. Return only after TX tokens are released.
    MacAddress directMac{};
    struct Entry { Flow flow; MacAddress address,bssid; ChannelSpec radio; LinkPhy phy{}; };
    Entry directPeers[Counters::peers]{};
    PeerReply installed(bool reset=false) const {
        return {PeerResult::Applied,false,0,preserveScanPeers ? ScanRetention::Preserve : ScanRetention::Detach,
                independentPeers ? PeerScope::Interface : PeerScope::Station,reset};
    }
    PeerReply bindPeer(const PeerIdentity &peer) override {
        const auto &[f,remote,bssid]=peer;
        assert(f.valid() && f.path.interface==Interface::Direct && f.path.peer<=Counters::peers);
        auto &p=directPeers[f.path.peer-1];
        const auto where=tuned.primary ? tuned : boundPhy.operating();
        assert(!p.flow.owner && directMac.valid() && remote.valid() && bssid.valid() && where.valid());
        if (refusedContext) {
            const auto status=refusedContext;
            refusedContext=0;
            return {PeerResult::Refused,true,status};
        }
        p={f,remote,bssid,stablePeers ? ChannelSpec{} : where,LinkPhy::legacy(where)};
        ++bindings;
        return installed();
    }
    PeerReply releasePeer(const PeerIdentity &peer) override {
        const unsigned idx=peer.flow.path.peer-1;
        auto &p=directPeers[idx];
        assert(p.flow.owner==peer.flow.owner && p.address==peer.remote && p.bssid==peer.network);
        for (unsigned d=0;d<2;++d) for (unsigned t=0;t<8;++t) assert(!directBaEpoch[idx][d][t]);
        ++removing;
        if (blockRemove) return PeerResult::Pending;
        p={};
        return PeerResult::Applied;
    }
    bool peerReady(const PeerIdentity &peer,ChannelSpec window,const LinkPhy &phy) const override {
        const auto &p=directPeers[peer.flow.path.peer-1];
        assert(p.flow.owner==peer.flow.owner && p.address==peer.remote && p.bssid==peer.network);
        const auto live=tuned.primary ? tuned : boundPhy.operating();
        const auto where=phy.operating();
        return preparationReply==PeerResult::Applied && window==live &&
               where.primary==window.primary && where.band==window.band && where.widthMHz<=window.widthMHz &&
               (stablePeers || (p.radio==window && !memcmp(&p.phy,&phy,sizeof phy)));
    }
    PeerReply preparePeer(const PeerIdentity &peer,ChannelSpec window,const LinkPhy &phy) override {
        const unsigned idx=peer.flow.path.peer-1;
        auto &p=directPeers[idx];
        const auto live=tuned.primary ? tuned : boundPhy.operating();
        const auto where=phy.operating();
        assert(!stablePeers && !peerReady(peer,window,phy) && window==live &&
               where.primary==window.primary && where.band==window.band && where.widthMHz<=window.widthMHz);
        ++preparations;
        // No separate ready interrupt. Device supplies its own next check time.
        if (preparationReply==PeerResult::Pending && pollAt>timer/1000+4000) pollAt=timer/1000+4000;
        if (preparationReply!=PeerResult::Applied) return preparationReply;
        if (failMove && p.radio.band!=window.band) {
            failMove=false;
            return PeerResult::Fault;
        }
        bool reset=false;
        if (injectContextReset || (resetOnBandChange && p.radio.primary && p.radio.band!=window.band)) {
            injectContextReset=false;
            memset(directBaEpoch[idx],0,sizeof directBaEpoch[idx]);
            memset(directBaWidth[idx],0,sizeof directBaWidth[idx]);
            reset=true;
        }
        p.radio=window;
        p.phy=phy;
        return installed(reset);
    }
    Setting directAgreement(const Agreement &a,bool enable) override {
        assert((a.transmit ? directOwners.tx : directOwners.rx)==BlockAckPolicy::Host);
        assert(a.valid() && a.flow.path.interface==Interface::Direct && a.flow.path.peer<=Counters::peers);
        const unsigned idx=a.flow.path.peer-1;
        const auto &p=directPeers[idx];
        const auto live=tuned.primary ? tuned : boundPhy.operating();
        assert(p.flow.owner==a.flow.owner && p.phy.active());
        if (enable) assert(stablePeers || p.radio==live);
        if (directAgreementDelayUs) timer+=directAgreementDelayUs*1000ull;
        if (!duringDirectAgreement.empty()) {
            const auto reply=std::move(duringDirectAgreement);
            duringDirectAgreement.clear();
            dispatch({reply,live.primary,{}});
        }
        auto &epoch=directBaEpoch[idx][a.transmit][a.flow.path.tid];
        auto &width=directBaWidth[idx][a.transmit][a.flow.path.tid];
        assert(enable ? !epoch : epoch==a.epoch);
        if (enable && refuseBa) return Setting::Refused;
        epoch=enable ? a.epoch : 0;
        width=enable ? a.width : 0;
        ++(enable ? directBaAdds : directBaRemoves);
        return Setting::Applied;
    }
    // Vary firmware latency with fixed TX rate. Check final grant and occupancy per frame.
    virtual unsigned serviceTime(Kind kind,unsigned n) const {
        return 32+(n*4+2)/3+(kind==Kind::Network || kind==Kind::UnicastMI ? 60u : 0u);
    }
    bool enqueueDirect(Ticket t,uint64_t now,uint64_t deadline,ChannelSpec live,const uint8_t *p,unsigned n) {
        assert(now<deadline);
        if (vacation.id) assert(now>=grantedStart && deadline<=grantedEnd && deadline<=vacation.plan.until());
        if (t.kind==Kind::Network) frameDeadline=deadline;
        const auto start=empty() || now>airEnd ? now : airEnd;
        const auto duration=serviceTime(t.kind,n);
        if (!duration || start>=deadline || duration>deadline-start) return false;
        if (!this->enqueue(t,now,DirectLimit,[&] {
            if (t.kind==Kind::Announcement) access.overhear(live,p,n);
            else {
                if (!(p[4]&1) && access.handset && !access.handset(live,p,n)) return false;
                access.direct(live.primary,p,n);
            }
            return true;
        })) return false;
        airEnd=start+duration;
        return true;
    }
    Offer transmitDirect(Ticket t,uint64_t deadline,ChannelSpec where,const uint8_t *p,unsigned n) override {
        const auto now=timer/1000;
        const auto live=tuned.primary ? tuned : boundPhy.operating();
        assert(!scan.id && !leaving && directMac.valid() && n>=30 && !memcmp(p+10,directMac.bytes,6));
        assert(live==where && (!vacation.id || now<vacation.plan.end));
        if (t.kind==Kind::Announcement) {
            assert(n>=40);
            if (vacation.id) assert(vacation.plan.scope.session==t.owner && (vacation.plan.scope.uses&1));
            if (!enqueueDirect(t,now,deadline,live,p,n)) return Offer::Busy;
            return Offer::Queued;
        }
        if (vacation.id) {
            const unsigned bit=(t.kind==Kind::Network || t.kind==Kind::Action) ? 8 :
                               t.kind==Kind::UnicastMI ? 2 : 4;
            assert(vacation.plan.scope.session && (vacation.plan.scope.uses&bit));
        }
        if (t.kind==Kind::Network) {
            assert(((*p==8 && n>=40) || (*p==0x88 && n>=42)) && !(p[4]&1) &&
                   t.path.peer && t.path.peer<=Counters::peers);
            const auto &context=directPeers[t.path.peer-1];
            assert(t.owner==context.flow.owner && !memcmp(p+4,context.address.bytes,6));
            assert(stablePeers ? !context.radio.primary : context.radio==live);
            assert(!memcmp(p+16,context.bssid.bytes,6));
            if (*p==0x88) assert(stablePeers || context.phy.active());
            if (pausedPeer==context.address) return Offer::Busy;
        } else if (t.kind==Kind::Action) {
            assert(*p==0xd0 && p[24]==3 && !(p[4]&1) && t.path.peer && t.path.peer<=Counters::peers);
            const auto &context=directPeers[t.path.peer-1];
            assert(t.owner==context.flow.owner && !memcmp(p+4,context.address.bytes,6) &&
                   !memcmp(p+16,context.bssid.bytes,6));
            assert(stablePeers ? !context.radio.primary : context.radio==live);
            if (pausedPeer==context.address) return Offer::Busy;
            if (admitAction) {
                const auto result=admitAction(p[25]);
                if (result!=Offer::Queued) return result;
            }
        } else if (t.kind==Kind::UnicastMI) assert(n>=40 && *p==0xd0 && !(p[4]&1));
        else assert(t.kind==Kind::DirectGroup && n>=40 && *p==8 && p[4]&1);
        assert(!t.attempts);
        // Without fresh events, avoid repeatedly polling a queue that refused work this tick.
        assert(!indicationBlocked);
        const unsigned depth=vacation.home.primary && directCapacity>3 ? 3 : directCapacity;
        if (this->directCount()>=depth || !enqueueDirect(t,now,deadline,live,p,n)) {
            indicationBlocked=t.kind==Kind::UnicastMI;
            return Offer::Busy;
        }
        if (t.kind==Kind::Network || t.kind==Kind::UnicastMI) directAttemptLimit=7;
        return Offer::Queued;
    }
    VisitRequest vacation{};
    ChannelSpec tuned{},lastListen{};
    bool leaving=false,restored=false;
    uint8_t joinedBssid[6]{};
    void managedPower(bool doze) {
        // Firmware sends Null Data on negotiated home. Host must not notify the AP twice.
        uint8_t frame[24]={0x48,uint8_t(doze ? 17 : 1)};
        memcpy(frame+4,joinedBssid,6);
        memcpy(frame+10,local.bytes,6);
        memcpy(frame+16,joinedBssid,6);
        assert(!tuned.primary && vacation.home==boundPhy.operating() && (!stationPm || manageSettings));
        assert(access.receive(vacation.home.primary,frame,sizeof frame).empty());
    }
    bool stillListening(uint64_t id,ChannelSpec channel) const override {
        if (!id || id!=vacation.id || scan.id || restored) return false;
        if (tuned.primary) return tuned==channel;
        return !vacation.home.primary && lastListen==channel;
    }
    bool permits(ChannelSpec ch,bool shared) const override {
        return description().permits(region,ch) && (!shared || ch==boundPhy.operating());
    }
    uint64_t offerEnd(ChannelSpec home,const VisitPlan &p) const {
        const auto tail=home.primary ? returnDelay : soloReturn;
        if (p.returnBy<=tail) return 0;
        auto end=p.returnBy-tail;
        if (p.end<end) end=p.end;
        if (home.primary && end>p.start && end-p.start>stayLimit) end=p.start+stayLimit;
        return end;
    }
    bool acceptsVisit(ChannelSpec home,const VisitPlan &p,bool consecutive) const override {
        checkedStart=p.start;
        if (denyVisit || (consecutive && (home.primary ? !paired : singleSolo))) return false;
        const auto end=offerEnd(home,p);
        return end>p.start && end-p.start>(home.primary ? startDelay : soloStart);
    }
    SettingResult identity(const MacAddress &mac,bool on) override {
        assert(mac.valid() && !scan.id && !vacation.id && (on ? !directMac.valid() : directMac==mac));
        if (refusedIdentity) {
            auto code=refusedIdentity;
            refusedIdentity=0;
            return {Setting::Refused,true,code};
        }
        directMac=on ? mac : MacAddress{};
        lastListen={};
        return {Setting::Applied,true,0};
    }
    Submission begin(const VisitRequest &v) override {
        assert(!scan.id && directMac.valid() && v.plan.scope.session && !vacation.id);
        assert(v.home.primary ? v.home==boundPhy.operating() : !boundPhy.channel);
        const auto now=timer/1000;
        stopVisit=offerEnd(v.home,v.plan);
        if (now>=stopVisit || stopVisit-now<=(v.home.primary ? startDelay : soloStart)) return Submission::Refused;
        if (v.home.primary && !manageSettings && !configure(session->policy,false))
            return Submission::Fault;
        vacation=v;
        requestedStart=v.plan.start;
        if (v.retained.primary) assert(!v.home.primary && v.retained==lastListen && v.plan.channel==lastListen);
        if (v.home.primary && empty() && !sleepForVisit(now)) return Submission::Fault;
        return Submission::Accepted;
    }
    bool sleepForVisit(uint64_t now) {
        if (hostVisits) return nullData(true,now);
        managedPower(true);
        pm.asleep=true;
        return true;
    }
    bool recall(uint64_t id) override {
        assert(id && id==vacation.id && !leaving);
        ++visitRecalls;
        leaving=true;
        return true;
    }
    void closed(uint64_t id) override {
        assert(!vacation.id || id==vacation.id);
        vacation={};
        tuningUntil=0;
        tuned={};
        leaving=restored=false;
        pm={};
    }
    void drainIncoming() {
        unsigned remaining=32;
        while (remaining && !incoming.empty() && session->receiveReady()) {
            --remaining;
            const auto rx=std::move(incoming.front());
            incoming.pop_front();
            dispatch(rx);
        }
    }
    bool progressVisit(uint64_t now) {
        if (!vacation.id || restored || pm.id) return true;
        if (leaving || interruptVisit || pm.failed || pm.waking || now>=stopVisit ||
            (!tuned.primary && !tuningUntil && stopVisit-now<=(vacation.home.primary ? startDelay : soloStart))) {
            if (!empty()) return true;
            interruptVisit=false;
            tuningUntil=0;
            if (vacation.home.primary && tuned.primary) drainIncoming();
            const auto listening=vacation.home.primary ? ChannelSpec{} : tuned;
            lastListen=listening;
            tuned={};
            if (pm.asleep) {
                if (hostVisits) return nullData(false,now);
                managedPower(false);
            }
            restored=true;
            return session->returnedVisit(vacation.id,vacation.home,listening);
        }
        if (tuned.primary) return true;
        if (!empty()) return true;
        if (vacation.home.primary) {
            if (!pm.asleep && !sleepForVisit(now)) return false;
            if (pm.id || !pm.asleep) return true;
            assert(access.asleep);
            drainIncoming();
        }
        if (nextTuneUs) {
            switchAt=tuningUntil=now+nextTuneUs;
            nextTuneUs=0;
        }
        if (now<tuningUntil) return true;
        tuningUntil=0;
        landedUs=now;
        tuned=vacation.plan.channel;
        if (vacation.home.primary) ++awayTunes;
        else if (!vacation.retained.primary) ++standaloneTunes;
        grantedEnd=stopVisit;
        if (grantLimitUs && grantedEnd>now && grantedEnd-now>grantLimitUs)
            grantedEnd=now+grantLimitUs;
        grantedStart=now+grantDelayUs;
        if (rejectInterval) grantedEnd=grantedStart;
        static_cast<void>(session->readyVisit(vacation.id,tuned,grantedStart,grantedEnd));
        return true;
    }
#endif
    bool progress(uint64_t now) override {
#ifdef WA_AWDL
        if (vacation.id) return progressVisit(now);
#endif
        if (!scan.id || pm.id) return true;
        if (waiting) {
            if (scan.cancelled || pm.failed) {
                if (!session->finished(scan.id,Result::Failed)) return false;
                scan.done=true;
                scan.wake=pm.asleep;
            } else {
                if (!empty()) return true;
                if (scan.home.primary && hostScans && !pm.asleep) return nullData(true,now);
                launch(*waiting);
            }
            waiting.reset();
        }
        if (!scan.done || this->returnHeld) return true;
        if (scan.wake && !pm.awake) return nullData(false,now);
        last=scan;
        scan={};
        pm={};
        const auto actual=misdirect ? (last.home==6 ? 1 : 6) : last.home;
        misdirect=false;
        return session->returned(last.id,actual);
    }
    bool poll(uint64_t now) override {
#ifdef WA_AWDL
        indicationBlocked=false;
#endif
        bool ok=true;
        if (!this->completions(now,[&](Ticket task,TxResult result){
            if (task.kind==Kind::Power) ok&=protectionResult(task,result,now);
            else session->completed(task,result);
        }) || !ok) return false;
        unsigned remaining=32;
        while (remaining && !incoming.empty() && session->receiveReady()) {
            --remaining;
            const auto &rx=incoming.front();
            dispatch(rx);
            incoming.pop_front();
        }
        pollAt=(!remaining && !incoming.empty()) ? 0 :
               (notified && remaining==32 && incoming.empty() && now<UINT64_MAX-1000) ? now+1000 : UINT64_MAX;
        notified=false;
        if (repeat) {
            repeat=false;
            auto old=access.advertisement();
            session->receive({old.data(),unsigned(old.size()),
                              {uint8_t(access.channel<=14 ? 2 : 5),access.channel},access.signal,last.id});
            if (!session->finished(last.id,Result::Complete) || !session->returned(last.id,last.home))
                return false;
        }
        if (scan.id && !waiting && !this->scanHeld && !scan.done) {
            assert(!scan.pendingStart || scan.cancelled);
            // Inject late results even after cancellation. Common logic decides validity.
            access.advertisements([&](const Bytes &b,uint8_t ch,int8_t level) {
                if (ch<sizeof scan.listening && scan.listening[ch] && (b[0]!=0x50 || scan.listening[ch]==2))
                    session->receive({b.data(),unsigned(b.size()),{uint8_t(ch<=14 ? 2 : 5),ch},level,scan.id});
            });
            scan.done=true;
            if (!session->finished(scan.id,scan.cancelled ? Result::Cancelled : Result::Complete,
                                   scan.next))
                return false;
        }
        return true;
    }
    ChannelSpec prepared{};
    bool prepare(Flow flow,const Profile &p,ChannelSpec ch) override {
        if (!(flow.valid() && flow.path==Path{} && ch.primary==p.channel && description().permits(region,ch)))
            return false;
        prepared=ch;
#ifdef WA_AWDL
        memcpy(joinedBssid,p.bssid,6);
#endif
        return true;
    }
    uint64_t sessions[2][8]{};
    uint8_t negotiatedWidth[2][8]{};
    Setting hostAgreement(const Agreement &a,bool enable) override {
        assert((a.transmit ? owners.tx : owners.rx)==BlockAckPolicy::Host);
        assert(a.valid() && negotiated.active && access.requestedHt);
        if (drainOnAgreement) {
            drainOnAgreement=false;
            // During synchronous firmware commands, pending frames can emerge first from shared RX even with receiveReady() false.
            while (!incoming.empty()) {
                const auto rx=std::move(incoming.front());
                incoming.pop_front();
                dispatch(rx);
            }
        }
        auto &current=sessions[a.transmit][a.flow.path.tid];
        assert(enable ? !current : current==a.epoch);
        if (enable && refuseBa) return Setting::Refused;
        current=enable ? a.epoch : 0;
        negotiatedWidth[a.transmit][a.flow.path.tid]=enable ? a.width : 0;
        return Setting::Applied;
    }
    Wmm negotiated{};
    LinkPhy boundPhy{};
    bool bind(uint16_t aid,const Wmm &params,const LinkPhy &phy) override {
        const auto ch=phy.operating();
        assert(phy.validFor(prepared,description().permits(region,ch),params.active,description().enabled.streams));
        if (phy.active()) {
            assert(params.active && access.requestedHt && phy.htMcs[0]==255 && phy.htAmpdu==0x12);
            if (phy.vht()) assert(access.requestedVht && ch.band==5);
            if (phy.he()) assert(access.requestedHe && ch.widthMHz<=80);
        }
        negotiated=params;
        boundPhy=phy;
        return aid!=0;
    }
    bool applyLink(const LinkPolicy &p) override { return configure(p,true); }
    bool configure(const LinkPolicy &p,bool home) {
        const uint16_t rts=home ? p.rtsOr(defaultRts) : departureRts;
        const bool save=home && !session->station().needsHome() && !p.realtime && p.dynamicPower;
#ifdef WA_EVENT_PROBE
        auto &seen=session->linkObservation;
#endif
        auto &failed=session->linkRefusals;
        if (!failed.rts) {
            const auto r=setRts(rts);
#ifdef WA_EVENT_PROBE
            if (r.hasStatus) seen.rtsReply={seen.rtsReply.count+1,r.status,rts};
#endif
            failed.rts=r.state!=Setting::Applied;
            if (failed.rts && setRts(defaultRts).state!=Setting::Applied) return false;
        }
        if (!failed.power) {
            const auto r=setPowerSave(save);
#ifdef WA_EVENT_PROBE
            if (r.hasStatus) seen.powerReply={seen.powerReply.count+1,r.status,uint32_t(save)};
#endif
            failed.power=r.state!=Setting::Applied;
            if (failed.power && setPowerSave(false).state!=Setting::Applied) return false;
        }
#ifdef WA_EVENT_PROBE
        // Account for actual device settings including fallback after rejection.
        const auto previous=seen.owner==p.owner ? seen.rts : defaultRts;
        const bool saving=seen.owner==p.owner && seen.power;
        seen.owner=p.owner;
        seen.rts=uint16_t(configuredRts);
        seen.power=stationPm!=0;
        seen.changes+=previous!=seen.rts || saving!=seen.power;
        if (previous!=seen.rts && seen.watchTight!=seen.watchNormal) {
            seen.tight+=seen.rts==seen.watchTight;
            seen.normal+=seen.rts==seen.watchNormal;
        }
        seen.enabled+=seen.power && !saving;
        seen.disabled+=!seen.power && saving;
#endif
        return true;
    }
    SettingResult setRts(uint16_t rts) {
        assert(!scan.id && boundPhy.channel);
        if (configuredRts==rts) return {Setting::Applied};
        ++rtsCommands;
        const auto raw=rejectRts;
        rejectRts=0;
        if (raw) return {Setting::Refused,true,raw};
        configuredRts=rts;
        ++policies;
        return {Setting::Applied,true,0};
    }
    SettingResult setPowerSave(bool save) {
        assert(!scan.id && boundPhy.channel);
        if (bool(stationPm)==save) return {Setting::Applied};
        ++powerCommands;
        const auto raw=rejectPower;
        rejectPower=0;
        if (raw) return {Setting::Refused,true,raw};
        stationPm=save ? 2 : 0;
        ++policies;
        return {Setting::Applied,true,0};
    }
    bool contention(const Wmm &params) override {
        assert(empty() && !scan.id && params.active && negotiated.active && params.count!=negotiated.count);
        negotiated=params;
        return true;
    }
    bool install(bool group,uint8_t slot,const uint8_t *key) override {
        if (this->rejectKey) { this->rejectKey=false; return false; }
        access.installed(group,slot,key);
        return true;
    }
    Offer send(Ticket t,uint64_t now,ChannelSpec target,const uint8_t *p,unsigned n) override {
#ifdef WA_AWDL
        assert(!vacation.id || restored);
#endif
        assert((!scan.id || (scan.pendingStart && target==scan.home && t.path.interface==Interface::Station)) &&
               (!firmwarePm || t.kind!=Kind::Power) && description().permits(region,target));
        const auto ch=target.primary;
        if (dropRequest && t.kind==Kind::Action && n>=26 && p[24]==3 && !p[25]) {
            dropRequest=false;
            return Offer::Drop;
        }
        if (stalled || !this->enqueue(t,now,stationDepth(t.path.category()))) return Offer::Busy;
        if (t.kind==Kind::Network || t.kind==Kind::Address) attemptLimit=t.attempts ? t.attempts : 15;
        assert(n>=24 && !memcmp(p+10,local.bytes,6));
        if (t.kind==Kind::Network && t.path.interface==Interface::Station) {
            switch (access.report) {
            case WirelessAp::NoSample: break;
            case WirelessAp::Ofdm54: session->measured(t.owner,{now,{PhyMode::Legacy,0,1,20,0,108}}); break;
            case WirelessAp::Ht20Long: session->measured(t.owner,{now,{PhyMode::Ht,7,1,20,800}}); break;
            case WirelessAp::Vht80Short: session->measured(t.owner,{now,{PhyMode::Vht,9,2,80,400}}); break;
            case WirelessAp::He80Mid: session->measured(t.owner,{now,{PhyMode::He,11,2,80,1600}}); break;
            }
            if (p[0]==0x88) assert(negotiated.active && n>=26 && p[24]==t.path.tid);
            else assert(p[0]==8 && n>=32 && (!negotiated.active || t.withoutTid));
        }
        access.lastAggregate=t.kind==Kind::Network && p[0]==0x88 && sessions[1][t.path.tid];
        auto reply=access.receive(ch,p,n);
        if (!reply.empty()) injectAt(reply,ch);
        return Offer::Queued;
    }
    bool empty() const override { return this->drained(); }
    bool clear() override {
        configuredRts=2347;
        stationPm=0;
        prepared={};
        negotiated={};
        boundPhy={};
        memset(sessions,0,sizeof sessions);
        memset(negotiatedWidth,0,sizeof negotiatedWidth);
        return empty();
    }
};
}
