#pragma once
#include "menu.hpp"
#include "roam.hpp"
#include "infra_accounting.hpp"

namespace wa::tahoe {
// Queues carry Ethernet frames and ownership only. The frontend returns every system object.
struct Packet {
    uint64_t id;
    uint16_t size;
    uint8_t bytes[1518];
    Ac ac=Ac::BestEffort;
    uint64_t order=0;
#ifdef WA_EVENT_PROBE
    uint64_t queuedUs;
#endif
};

template<unsigned N>
class Ring {
    Packet slots[N]{};
    unsigned head = 0, count = 0;
public:
#ifdef WA_EVENT_PROBE
    const QueueProbe *probe=nullptr;
#endif
    static constexpr unsigned capacity = N;
    unsigned size() const { return count; }
    unsigned available() const { return N-count; }
    bool put(uint64_t id, const uint8_t *p, unsigned n,Ac ac=Ac::BestEffort) {
        if (!id || count == N || n < 14 || n > sizeof(Packet::bytes)) return false;
        auto &slot = slots[(head+count)%N];
        slot.id = id;
        slot.size = uint16_t(n);
        slot.ac = ac;
        __builtin_memcpy(slot.bytes,p,n);
#ifdef WA_EVENT_PROBE
        slot.queuedUs=probe ? probe->stamp() : 0;
#endif
        ++count;
        return true;
    }
    const Packet *peek() const { return count ? &slots[head] : nullptr; }
    void pop() {
        if (!count) return;
        __builtin_memset(&slots[head],0,sizeof(Packet));
        head = (head+1)%N;
        --count;
    }
    void reset() { while (count) pop(); }
    void invalidate() { head = count = 0; }
};

struct Stream {
    // Protect concurrent take and native put briefly. Return eligible ACs by bitmap and handle address
    // maintenance separately. Only earlier regular packets may pass a deferred packet.
    virtual bool take(Packet &out,unsigned allowed,uint64_t before) = 0;
    virtual bool input(const Packet &in) = 0;
    virtual bool setAddress(const MacAddress &next) = 0;
    virtual bool cancelled() const = 0;
protected:
    ~Stream() = default;
};

// Restart counts per authorization. Register DHCP on enqueue since replies can precede TX completion. Count
// IP uplink on device success and downlink on system delivery. Keep addresses and names private.
struct LinkTraffic {
    uint32_t session=0, switched=0;
    uint32_t dhcpTx=0, dhcpRx=0, dhcpAck=0, arpTx=0, arpRx=0, tx4=0, rx4=0, tx6=0, rx6=0;
    void note(const Packet &p,bool outbound,LeaseTracker &lease) {
        switch (wa_wifi_traffic(p.bytes,p.size)) {
        case Payload::Configure:
            if (outbound) {
                ++dhcpTx;
                wa_wifi_lease(&lease,p.bytes,p.size,true);
            }
            break;
        case Payload::Lease:
            if (!outbound) {
                ++dhcpRx;
                dhcpAck+=wa_wifi_lease(&lease,p.bytes,p.size,false);
            }
            break;
        case Payload::Arp: ++(outbound ? arpTx : arpRx); break;
        case Payload::Ip4: if (!outbound) ++rx4; break;
        case Payload::Ip6: if (!outbound) ++rx6; break;
        default: break;
        }
    }
};
// Device task writes monotonic interface counters. Readers derive totals and subsets from the same values.
// Preserve across wake and network changes. WCL refreshes baselines.
struct WmeTotals {
    uint64_t lanes[4]{};
    uint64_t counter(Ac ac) const {
        return __atomic_load_n(lanes+unsigned(ac),__ATOMIC_RELAXED);
    }
    void note(Ac ac) {
        auto *p=&lanes[unsigned(ac)];
        __atomic_store_n(p,__atomic_load_n(p,__ATOMIC_RELAXED)+1,__ATOMIC_RELAXED);
    }
    void read(uint64_t &realtime,uint64_t &all) const {
        realtime=all=0;
        for (unsigned i=0;i<4;++i) {
            const auto n=counter(Ac(i));
            if (Ac(i)==Ac::Video || Ac(i)==Ac::Voice) realtime+=n;
            all+=n;
        }
    }
};
struct Roaming {
    RoamProfile config{};
    Reassoc request{};
    Exclusions excluded{};
    ScanPlan plan{};
    Neighbors neighbors{};
    Profile best{};
    uint64_t started=0,nextScan=0,lastFull=0,period=0;
    unsigned partial=0;
    int score=0;
    bool locked=false,awaiting=false,forced=false,scanning=false,finished=false,moving=false,failed=false;
    const RoamBand::Bracket *bracket(const Profile &) const;
    bool matches(const Profile &,const Profile &,int &) const;
    void consider(const Profile &,const Profile &);
    bool pending() const { return forced || scanning || finished || moving || failed; }
    void reset() {
        started=nextScan=lastFull=period=partial=0;
        awaiting=forced=scanning=finished=moving=failed=false;
        erase(&request,sizeof request);
        erase(&best,sizeof best);
        erase(&plan,sizeof plan);
    }
#ifdef WA_EVENT_PROBE
    struct {
        uint32_t version=1,profiles=0,profile=0,bands=0;
        int32_t trigger=0,delta=0;
        uint32_t scans=0,selected=0,noMatch=0,submitted=0,success=0,rollback=0,failed=0,elapsedMs=0;
        uint32_t brackets=0;
        int32_t currentTrigger=0,currentDelta=0;
    } trace;
#endif
};

struct Engine final : Host {
    Roaming roam{};
    bool roamCycle(Runtime &,uint64_t);
#if defined(WA_BA_PROBE) || defined(WA_EVENT_PROBE)
    DeliveryProbes diagnostics{};
    DeliveryProbes &probes() override { return diagnostics; }
#endif
    explicit Engine(Stream &s) : stream(s) {}
    Stream &stream;
    MacAddress requested{}, applied{}, refused{};
    LinkPolicy linkPolicy{};
    LinkRefusals linkRefusals{};
    uint32_t addressRevision = 0, refusedRevision = 0;
    bool stopping() const override { return stream.cancelled(); }

    // Return RX pages before entering the gate. Keep submission progress and one deduplication record
    // throughout the scan.
    uint64_t search = 0, desired = 0, running = 0;
    bool activeSearch = false, cancelSearch = false, scanReady = false;
    bool resultFailed = false;
    unsigned reportedBss = 0;
    bool associationReady = false, linked = false, lost = false, refreshed = false, txMore = false;
    Cause leaveReason = Cause::None, reason = Cause::None;
    uint16_t status = 0, aid = 0;
    uint8_t previous[6]{};
    LinkTraffic traffic{};
    TxMeasurement lastTx{};
#ifdef WA_EVENT_PROBE
    uint32_t txSamples=0;
#endif
    bool rateChanged=false;
    LeaseTracker lease{};
    ScanPlan plan{};
    Join join{};
    Profile ap{};
    LinkPhy phy{};
    Batch results{};
    Result scanEnd = Result::Failed;
    Sample sample{};
    WaInventory scratch{};
    Ring<48> incoming{};
    uint64_t published = 0;
    void deliver(bool online);
    bool receiveReady() override;
    Packet held[4]{}, next{};
    bool pendingOutput() const {
        for (auto &p:held) if (p.size) return true;
        return next.size;
    }
    void clearOutput() {
        for (auto &p:held) if (p.size) erase(&p,sizeof p);
        if (next.size) erase(&next,sizeof next);
    }
    uint32_t txDrops = 0, stale = 0;
    uint64_t txBytes = 0, rxBytes = 0, txPackets = 0, rxPackets = 0;
    WmeTotals outgoingAc,incomingAc;
    InfraBatch infraBatch;

    bool newBss() const { return !resultFailed && reportedBss<results.count; }
    bool pending() const {
        return roam.failed || newBss() || scanReady || associationReady || linked || lost || refreshed || rateChanged; }
    void found(uint64_t id, const Profile &p,const uint8_t *bytes,unsigned n) override {
        if (roam.scanning && id==running) {
            roam.consider(ap,p);
            return;
        }
        if (id != search || !activeSearch || cancelSearch || scanReady) return;
        if (!plan.matches(p.bssid,p.channel,p.name,p.length)) { ++results.filtered; return; }
        results.encode(bytes,n,p.channel,p.signal,nullptr);
    }
    void scanned(uint64_t id, Result r) override {
        if (roam.scanning && id==running) {
            roam.scanning=false;
            roam.finished=r==Result::Complete;
            if (!roam.finished) {
                roam.best={};
                roam.failed=roam.forced;
            }
            return;
        }
        if (id!=search || scanReady) { ++stale; return; }
        scanEnd = cancelSearch ? Result::Cancelled : r;
        scanReady = true;
    }
    void associated(uint64_t id, const Profile &p, uint16_t a, const LinkPhy &link={}) override {
        if (id!=running || lost) { ++stale; return; }
        if (roam.moving) erase(&sample,sizeof sample);
        ap = p;
        phy = link.channel ? link : LinkPhy::legacy(ChannelSpec(p.channel));
        aid = a;
        associationReady = true;
    }
    bool heard(uint64_t id,const Profile &p,const uint8_t *raw,unsigned n) override {
        if (id==running && !lost && sample.put(p,raw,n,scratch)) {
            refreshed = true;
            ap.signal = p.signal;
            return true;
        }
        return false;
    }
    void joined(uint64_t id,const Profile &p,uint16_t a,const LinkPhy &link={}) override {
        if (id!=running || lost) { ++stale; return; }
        ap = p;
        phy = link.channel ? link : LinkPhy::legacy(ChannelSpec(p.channel));
        aid = a;
        linked = true;
        lastTx = {};
        if (roam.moving) {
            __builtin_memcpy(previous,p.bssid,6);
            return;
        }
        traffic = {};
        lease = {};
        traffic.session = uint32_t(id);
        traffic.switched = (previous[0]|previous[1]|previous[2]|previous[3]|previous[4]|previous[5]) &&
                           __builtin_memcmp(previous,p.bssid,6)!=0;
        __builtin_memcpy(previous,p.bssid,6);
    }
    void ended(uint64_t id,Cause why,uint16_t detail) override {
        if (id!=running || lost) { ++stale; return; }
        lease = {};
        lost = true;
        status = detail;
        reason = why;
        incoming.reset();
        clearOutput();
    }
    void txMeasurement(uint64_t id,const TxMeasurement &measurement) override {
        if (id==running && !lost && measurement.since>=lastTx.since) {
            lastTx=measurement;
#ifdef WA_EVENT_PROBE
            ++txSamples;
#endif
            rateChanged=true;
        }
    }
    void submitted(uint64_t id,Ac ac,unsigned length) override {
        if (id!=running || lost) return;
        outgoingAc.note(ac);
        infraBatch.add(unsigned(ac),length);
    }
    void transmitted(uint64_t id,Payload payload) override {
        if (id!=running || lost) return;
        if (payload==Payload::Ip4) ++traffic.tx4;
        if (payload==Payload::Ip6) ++traffic.tx6;
    }
    bool ethernet(uint64_t id,const uint8_t *p,unsigned n,Ac ac) override {
        return id==running && !lost && incoming.put(id,p,n,ac);
    }
    void clearScan() {
        results.clear();
        reportedBss=0;
        resultFailed=false;
        erase(&plan,sizeof plan);
        search = 0;
        activeSearch = cancelSearch = scanReady = false;
    }
    void clearLink() {
        roam.reset();
        lastTx={};
        rateChanged=false;
        running = published = 0;
        traffic = {};
        lease = {};
        lost = linked = associationReady = refreshed = false;
        reason = Cause::None;
        status = aid = 0;
        phy = {};
        erase(&ap,sizeof ap);
        erase(&sample,sizeof sample);
        erase(&scratch,sizeof scratch);
        incoming.reset();
        clearOutput();
    }
    void discard(Cause cause) {
        linkRefusals={};
        txMore = false;
        applied=refused={};
        erase(previous,sizeof previous);
        if (search && !scanReady) scanned(search,Result::Cancelled);
        if (running && !lost) ended(running,cause,0);
        erase(&join,sizeof join);
        desired = 0;
    }
    bool cycle(Runtime &r, uint64_t now, bool waitForDown=false);
    bool packets(Runtime &r, uint64_t now);
};
}
