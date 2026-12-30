#pragma once
#include "abi/scan_plan.hpp"
#include "engine.hpp"

namespace wa::tahoe {
struct Mail {
    virtual bool post(unsigned id, void *payload, unsigned n, bool wcl = true) = 0;
    virtual void linkChanged(uint64_t id) = 0;
    virtual void quality(int value) = 0;
protected:
    ~Mail() = default;
};

struct StationTrace {
    uint32_t version = 4, paired = 0, enabled = 1, off = 0, on = 0, sleeps = 0, wakes = 0;
    uint32_t scans = 0, completed = 0, cancelled = 0, scanFailures = 0, duplicates = 0;
    uint32_t visible = 0, omitted = 0, results = 0, scanPosts = 0, scanAcks = 0;
    uint32_t joins = 0, unsupported = 0, invalid = 0, aborts = 0, failures = 0;
    uint32_t associates = 0, beaconUpdates = 0, connects = 0, leaves = 0;
    uint32_t lastCause = 0, lastStatus = 0, posted = 0, received = 0, postErrors = 0;
    uint32_t channel = 0, authorized = 0, protection = 0, directed = 0, cached = 0;
    uint32_t btProfiles = 0, btActive = 0, btChain = 0, btExtended = 0, btNss = 0;
    uint32_t joinReplies = 0, linkUpdates = 0, abortReplies = 0, lqmPosts = 0;
    uint32_t readyPosts = 0, downPosts = 0, availabilityReceived = 0;
    uint32_t firmwarePosts = 0, firmwareReceived = 0;
};
static_assert(sizeof(StationTrace)==50*sizeof(uint32_t));

// Access only under the Wi-Fi gate. System calls submit requests or read committed snapshots. Another task
// enters the gate for exchange.
class Console {
    uint64_t serial = 0, search = 0, target = 0, connection = 0;
    bool cancelSearch = false, abortJoin = false, disconnect = false;
    bool powerChanged = false, queuedScan = false, retiring = false;
    Cause drop = Cause::None;
    ScanPlan scanRequest{}, next{}, decoded{};
    uint32_t defaultAwayMs=0;
    Join join{};
    Supplements elements[2]{};
    unsigned activeElements=0;
    uint8_t selected[6]{};
    uint32_t reported = 0;
    events::Quality update{};
    void terminal(Mail &, Engine &);
    bool emit(Mail &,unsigned id,void *p,unsigned n);
    void finish(Mail &,Cause why,uint16_t reason);
    void report(Mail &,Engine &);
    bool signal(Mail &,bool up);
    void clearView();
    void interrupt(Cause why);
public:
    bool waiting454=false,confirmed454=false;
    events::RoamDone completion{};
    StationTrace trace{};
    Profile ap{};
    LinkPhy phy{};
    TxMeasurement lastTx{};
    Sample latest{};
    uint64_t txBytes = 0, rxBytes = 0;
    uint16_t aid = 0;
    bool connected() const { return connection!=0; }
    bool scanning() const { return search || queuedScan; }
    bool pending() const { return target!=0; }
    bool current() const { return connected() || (pending() && aid); }
    bool operational() const { return trace.paired && trace.enabled && trace.wakes==trace.sleeps; }
    void power(bool on);
    void sleep(bool asleep);
    void close();
    unsigned changeElement(const uint8_t *data,size_t n,uint16_t limit) {
        const auto result=wa_tahoe_elements(data,n,limit,&elements[activeElements],&elements[activeElements^1]);
        if (result==1) activeElements^=1;
        return result;
    }
    void scanAway(uint32_t ms) { defaultAwayMs=ms; }
    ScanPlan &acceptedScan() { return queuedScan ? next : scanRequest; }
    void directedSource(const MacAddress &source) { __builtin_memcpy(join.probeAddress,source.bytes,6); }
    Admission scan(const uint8_t *p,size_t n,const Region &map,uint64_t acceptedUs,ScanAttributes &);
    bool cancel();
    Admission changeAddress();
    Admission associate(const uint8_t *p,size_t n);
    void leave(bool abort);
    void exchange(Engine &e, Mail &m, bool ready,uint64_t now=0);
    bool firmwareLoaded(Mail &);
    bool notifyDriver(Mail &,bool ready);
    void received(unsigned event);
};
}
