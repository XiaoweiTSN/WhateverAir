#pragma once
#include "association.hpp"
#include "targets/mediatek/board.hpp"
#include "targets/mediatek/station_build.hpp"

namespace {
// Check legacy word indices. Extra counters must not move the historical snapshot generation.
template<unsigned Version,unsigned N>
void checkBoardReport(const SessionTrace &sample) {
    const wa::mt7922::BoardReport<Version> report(sample);
    uint32_t raw[N]{};
    static_assert(sizeof report==sizeof raw);
    memcpy(raw,&report,sizeof raw);
    assert(raw[0]==Version && raw[1]==11 && raw[40]==22 && raw[N-1]==88);
    if constexpr (Version>=3) assert(raw[41]==33 && raw[59]==44);
    if constexpr (Version>=4) assert(raw[60]==55 && raw[70]==66);
    if constexpr (Version>=5) assert(raw[71]==77 && raw[75]==99);
}
inline void boardReports() {
    SessionTrace sample{};
    sample.boots=11;
    sample.station.dhcpOut=22;
    sample.link.wmm=33;
    sample.link.rxHt20=44;
    sample.link.phyMode=55;
    sample.link.rxTwoStream=66;
    sample.link.heRxMcs=77;
    sample.link.txBudget=99;
    sample.generation=88;
    checkBoardReport<2,42>(sample);
    checkBoardReport<3,61>(sample);
    checkBoardReport<4,72>(sample);
    checkBoardReport<5,77>(sample);
}

// Run actual Board and Machine on simulated PCI. Only this layer handles MT7922 queues.
template<class AP=AccessPoint,class Auth=NoCredentials>
struct Mt7922Radio : Radio {
    using Point=AP;
    using Setup=wa::mt7922::StationBuild;
    BlockAckPolicy owners{};
#ifdef WA_AWDL
    BlockAckPolicy directOwners=Setup::directOwners;
#else
    BlockAckPolicy directOwners{};
#endif
    static constexpr ScanSchedule stationScans() { return wa::mt7922::stationScans(); }
    static constexpr unsigned baseDepth=16;
    static constexpr bool canProtectScan=false; // Firmware notifies the AP during scans on this device.
    Fixture f;
    AP access;
    Auth auth;
    unsigned radioRts() const { return access.fwRts; }
    unsigned agreementWidth(bool tx,unsigned tid) const { return access.staWidth[tx][tid]; }
    unsigned radioPm() const { return access.fwPm; }
    unsigned txTries() const { return access.fwLimit; }
    unsigned changesSent() const { return access.policyCalls; }
#ifdef WA_AWDL
    static constexpr unsigned directBurst=16;
    void refuseIdentity(uint32_t code) { access.rejectIdentity=code; }
    void refuseContext(uint32_t code) { access.rejectContext=code; }
    // With two peers configured, reject the first peer at STA_REC stage two on the next band change.
    void failBandChange() { refuseContext(0x81e60405u); }
    void delayDetach(bool hold) { access.holdRemoval=hold; }
    unsigned peerChanges() const { return access.directRlms; }
    bool servesPeer(uint8_t channel) const {
        return access.directSta[14].stage==2 && access.directBssChannel==channel;
    }
    LinkPhy directPeerPhy(unsigned i=0) const {
        const auto &st=access.directSta[14-i];
        if (st.stage!=2 || !access.directBssChannel) return {};
        const uint8_t ch=access.lastChannel ? access.lastChannel : access.directBssChannel;
        const uint8_t band=ch<=14 ? 2u : 5u;
        const uint8_t width=st.bw==2 ? 80u : st.bw==1 ? 40u : 20u;
        const uint8_t center=width==80 ? (ch<=48 ? 42u : 155u) :
                             width==40 ? ((ch==36 || ch==44 || ch==149 || ch==157) ? uint8_t(ch+2) : uint8_t(ch-2)) :
                             ch;
        LinkPhy p=LinkPhy::legacy(ChannelSpec(band,ch,center,width));
        if (st.ht) {
            p.mode=st.vht ? PhyMode::Vht : PhyMode::Ht;
            p.streams=st.streams;
            p.peerRxNss=st.peerRxStreams;
            p.htCap=st.htCap;
            p.vhtCap=st.vhtCap;
        }
        return p;
    }
    unsigned directBaSize(bool tx,unsigned tid=0,unsigned i=0) const {
        return access.directSta[14-i].baSta[tx][tid];
    }
    unsigned detachAttempts() const { return access.removeCommands; }
#endif
    void refuseLinkSetting(bool power=false,uint32_t code=1) {
        (power ? access.rejectPower : access.rejectRts)=code;
    }
    unsigned commandsFor(bool power) const { return power ? access.powerCommands : access.rtsCommands; }
    unsigned scanWorkCount() const { return access.pairedScans; }
    // Only this target merges two active channels on idle resume. Passive dwell fills 441's target duration.
    static void checkQuietSlices(unsigned parts,unsigned active,unsigned passive) {
        assert(parts<=((active ? 1+active/2 : 0)+passive));
    }
    static void checkScanWork(unsigned quiet,unsigned realtime) {
#if defined(WA_HT20) && defined(WA_SCAN_SLICES)
        assert(quiet && !realtime);
#else
        assert(quiet==realtime);
#endif
    }
    mt7922::Board board;
    void limitAggregation(unsigned frames) { board.limitAggregation(frames); }
    Error inject=Error::None;
    void (*firstCard)(Card &)=nullptr;
    uint32_t attempts=0;
    static const Region &defaults() { return china; }
    Mt7922Radio(const Region &map=defaults()) : Radio(map),board(f,f,auth) {}
#ifdef WA_AWDL
    void hostVisitPower() {} // MT7922 temporary visits use host notification to the AP.
    unsigned departures() const { return access.awayTunes; }
    void volatileRadio() {} // This firmware model tears down tables across bands.
    void splitScan() {} // Real-time firmware scans already split per channel.
    void continuousRadio() {} // Use actual Machine grants and timing limits unchanged.
    Bytes switchCommand;
    uint64_t switchAt=0,landedUs=0;
    ChannelSpec listeningOn() const { return switchCommand.empty() ? access.listeningOn() : ChannelSpec{}; }
    uint64_t deviceEvent() const { return 0; } // Device waits advance time during synchronous MCU calls.
    void delayTune(unsigned us) {
        assert(switchCommand.empty());
        landedUs=0;
        access.holdSwitch=[this,us](const uint8_t *p,unsigned n) {
            if (landedUs) return false;
            assert(switchCommand.empty());
            switchAt=timer/1000+us;
            if (!us) { landedUs=switchAt; return false; }
            switchCommand.assign(p,p+n);
            return true;
        };
        // Doorbell takes only the command. The simulated MCU retunes and queues an RX event at the target time while the host waits.
        f.onSleep=[this](unsigned ms) {
            if (switchCommand.empty()) return;
            const auto remaining=switchAt-timer/1000;
            timer+=std::min<uint64_t>(remaining,ms*1000u)*1000;
            if (timer/1000<switchAt) return;
            landedUs=timer/1000;
            Bytes cmd;
            cmd.swap(switchCommand);
            access.command(f.card,cmd.data(),unsigned(cmd.size()));
        };
    }
    unsigned soloTunes() const { return access.standaloneTunes; }
    unsigned directTxTries() const { return access.directLimit; }
    // This regression value comes from a temporary policy tested on hardware. It does not measure hardware capacity.
    void checkVisitPressure(unsigned held) const { assert(held==2 && directTxTries()==3); }
    void holdDirect() { assert(access.heldDirect.empty()); access.delayDirect=true; }
    unsigned heldDirectCount() const { return unsigned(access.heldDirect.size()); }
    void completeDirect(bool ok=true) {
        assert(access.delayDirect && !access.heldDirect.empty());
        const auto h=access.heldDirect.front();
        access.heldDirect.pop_front();
        access.completion(f.card,h.token,ok,h.wcid);
    }
    void releaseDirect(bool ok=true) {
        while (!access.heldDirect.empty()) completeDirect(ok);
        access.delayDirect=false;
    }
#endif
    Runtime *boot(Host &front) override {
        assert(!f.held);
        f=Fixture{};
        f.dataPages=rom::Rings::dataPages;
        f.card.peer=&access;
#ifdef WA_AWDL
        access.secondary=false;
        access.visiting=false;
        access.delayDirect=false;
        access.directLimit=0;
        access.heldDirect.clear();
        access.secondBss=access.directBssQos=access.directBssHt=access.directBssVht=false;
        access.directBssChannel=access.directBssCenter=access.directBssBw=access.directBssPhy=0;
        access.directRaFrames=access.directAmpduFrames=0;
        for (auto &p:access.directSta) p={};
        memset(access.secondMac,0,sizeof access.secondMac);
#endif
        f.card.error=inject;
        if (!attempts && firstCard) firstCard(f.card);
        access.fwPm=access.fwLimit=0;
        access.fwRts=2347;
        access.bssPsReset=false;
        access.initPsCount=0;
        access.rtsCommands=access.powerCommands=access.rejectRts=access.rejectPower=0;
        inject=Error::None;
        ++attempts;
        auto *m=board.start(*this,front,owners,directOwners);
        assert(bool(m)==bool(metrics.online));
        return m;
    }
    bool updateRegion(const Region &next) override {
        if (!board.updateRegion(next)) return false;
        commitRegion(next);
        return true;
    }
    bool stop(Cause cause) override {
        const bool wasOnline=metrics.online;
        const bool stopped=board.stop(*this,cause);
        assert(!f.card.ptaChanges);
        assert(!stopped || (!f.held && (!wasOnline || f.released)));
        access.heldData.clear();
#ifdef WA_AWDL
        access.heldDirect.clear();
        access.delayDirect=false;
#endif
        access.delayData=access.delayNext=access.deferred=false;
        access.autoDone=true;
        return stopped;
    }
    void observe() override {
        board.refresh(*this);
    }
    void suppressEdge(bool drop) { f.card.loseEdge=drop; }
    void earlyHint() { f.card.receiveEvent(0); }
    bool strayEdge() { return f.gate.raise(); }
    void injectFrame(const Bytes &v,unsigned key=0,uint64_t pn=0) { access.inject(f.card,v,key,pn,MT_CIPHER_AES_CCMP,2,0,access.signal); }
    void injectAggregate(const Bytes &v,uint64_t pn) {
        access.inject(f.card,v,0,pn,MT_CIPHER_AES_CCMP,2,0,-46,true);
    }
    void injectStation(const Bytes &v,uint8_t channel,uint64_t pn) {
        access.inject(f.card,v,0,pn,MT_CIPHER_AES_CCMP,2,channel);
    }
    void injectAt(const Bytes &v,uint8_t channel) {
        access.inject(f.card,v,0,0,MT_CIPHER_AES_CCMP,2,channel,access.beaconSignal(v));
    }
#ifdef WA_AWDL
    // Use only CHANNEL_SWITCH geometry received by firmware. A PPDU exceeding the tuned block produces no RXD.
    bool receivePpdu(const Bytes &v,uint8_t primary,uint8_t center,uint8_t mhz) {
        const int tunedWidth=20<<access.lastBw;
        const int offset=(int(center)-int(access.lastCenter))*5;
        if (primary!=access.lastChannel || mhz>tunedWidth ||
            2*offset+mhz>tunedWidth || mhz-2*offset>tunedWidth) return false;
        injectAt(v,primary);
        return true;
    }
    void injectTimed(const Bytes &v,uint8_t channel,uint64_t stampUs=0) {
        // Independent 1 MHz device clock with its own epoch.
        const auto tick=uint32_t(stampUs ? stampUs : timer/1000)+0x83492ab7u;
        access.inject(f.card,v,0,0,MT_CIPHER_AES_CCMP,2,channel,-46,false,&tick);
    }
#endif
    void inject6(const Bytes &v,uint8_t primary) {
        assert(primary>=1 && primary<=233 && (primary-1)%4==0);
        injectAt(v,uint8_t(181+(primary-1)/4));
    }
    void injectCiphertext(const Bytes &v,uint8_t channel) { access.ciphertext(f.card,v,channel); }
    void injectBurst(const Bytes &v,uint64_t pn) {
        // Inject 63 consecutive frames into the 64-slot RX4 without advancing the host.
        access.inject(f.card,v,0,pn,MT_CIPHER_AES_CCMP,4);
    }
    void pollOnAgreement() {}
    void failBoot() { inject=Error::NoIrq; }
    void loseDevice() { f.card.bar[0xe00f0]=1; }
    void failInstall() { access.rejectKey=true; }
    void holdScan() { access.autoDone=false; }
    void finishScan() {
        assert(!access.autoDone && access.scanCount);
        access.autoDone=true;
        access.done(f.card,access.lastScan,access.scanCount);
    }
    void holdNext() {
        assert(!access.deferred && !access.delayNext);
        access.delayNext=true;
    }
    void receipt(bool ok) {
        assert(access.deferred);
        access.deferred=false;
        access.completion(f.card,access.delayed,ok,access.delayedWcid);
    }
    void duplicateReceipt(bool ok) {
        assert(!access.deferred);
        access.completion(f.card,access.delayed,ok,access.delayedWcid);
    }
    // Stall the device read pointer temporarily. The driver still sees available TX credits.
    uint32_t savedTail=0;
    void stallRing() {
        auto &tail=f.card.bar[0xd430c];
        savedTail=tail;
        const auto ring=f.card.bar[0xd4304];
        assert(ring);
        tail=(tail+1)%ring;
    }
    void freeRing() { f.card.bar[0xd430c]=savedTail; }
    void holdData(bool allQueues=false) {
        assert(access.heldData.empty() && !access.silent && access.ack);
        access.delayData=true;
        access.delayAllData=allQueues;
    }
    void completeOne() {
        assert(access.delayData && !access.heldData.empty());
        access.completion(f.card,access.heldData.front(),true);
        access.heldData.pop_front();
    }
    void resumeData(unsigned expected=16) {
        // Compare snapshots to unreturned TXD tokens. Shared tests assume no device-specific credit limits.
        board.refresh(*this);
        assert(board.hardware.pending==access.heldData.size() && access.heldData.size()==expected);
        if (!access.heldData.empty()) {
            access.completionBatch(f.card,access.heldData);
            access.heldData.clear();
        }
        access.delayData=false;
        access.delayAllData=false;
    }
};

// Shared tests observe frames and system events. This target also checks TX/RX snapshot accounting.
template<class Setup> void countedNetwork(Setup &s,unsigned slot=0,uint64_t start=0) {
    s.radio.observe();
    const auto &stats=s.radio.metrics.station;
    auto c=stats;
    network(s,slot,start);
    s.radio.observe();
    assert(stats.dhcpIn==c.dhcpIn+2 && stats.dhcpOut==c.dhcpOut+2);
    assert(stats.ipIn==c.ipIn+3 && stats.ipOut==c.ipOut+3);
    assert(stats.arpIn==c.arpIn+1 && stats.arpOut==c.arpOut+1);
    assert(stats.good==c.good+4);
}

// The hardware checker reads MT7922-specific snapshots. Other backends need no synthetic counters.
template<class Task> void sample(Task &s,const char *name) {
    printf("WA-SNAPSHOT %s",name);
    const auto show=[](const auto &data) {
        printf(" ");
        const auto *p=reinterpret_cast<const uint8_t *>(&data);
        for (unsigned i=0;i<sizeof data;++i) printf("%02x",p[i]);
    };
    show(s.e.snapshot);
    show(wa::mt7922::BoardSnapshot(s.metrics));
    show(s.board.hardware);
    show(s.io.counters);
#ifdef WA_RADIO_PROBE
    show(s.board.observation);
#endif
#ifdef WA_BA_PROBE
    show(s.owner.negotiation);
    show(s.board.baProbe);
#endif
    puts("");
}
}
