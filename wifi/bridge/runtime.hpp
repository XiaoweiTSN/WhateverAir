#pragma once
#include "client.hpp"
#include "description.hpp"
#include "clock.hpp"
#include "signal.hpp"
#include "scan_plan.hpp"

namespace wa {
enum class Result : uint8_t { Complete, Cancelled, Failed, TimedOut };

// Fixed-width client totals survive device rebuilds. Publish hardware entries, firmware and interrupts
// separately.
struct SessionTrace {
    uint32_t boots=0, online=0, stops=0, failures=0, isolated=0, exit=0;
    uint32_t faultBoot=0, low=0, high=0, invalid=0, ignored=0, phase=0;
    ClientStats station{};
    LinkTrace link{};
    uint32_t generation=0;
};

struct Host : Delivery {
    DeviceClock clock{};
    // Copy only into frontend worker storage. Never enter its control queue or reenter the device.
    virtual void found(uint64_t id, const Profile &, const uint8_t *frame, unsigned n) = 0;
    virtual void scanned(uint64_t id, Result result) = 0;
    virtual bool stopping() const = 0;
};

// Worker-owned. Callers assign monotonically increasing request IDs per device.
struct Runtime {
#ifdef WA_AWDL
    virtual bool discovery(bool suspended,const MacAddress &stationAddress,const ScanPlan *pending)=0;
#endif
    // The target supplies defaults. Backends confirm settings once at scan admission. Preserve cursor
    // semantics on continuation.
    ScanSchedule background{};
    // Same-network targets from connected scans. Device task alone publishes and consumes them.
    Profile roamTo{};
    LinkPolicy policy{};
    LinkRefusals linkRefusals{};
#ifdef WA_EVENT_PROBE
    // Optional read-only device snapshot. Equal frontend thresholds disable classification.
    struct {
        struct Reply { uint32_t count=0,status=0,target=0; } rtsReply,powerReply;
        uint64_t owner=0;
        uint32_t changes=0,tight=0,normal=0,enabled=0,disabled=0;
        uint16_t rts=0,watchTight=0,watchNormal=0;
        bool power=false;
    } linkObservation{};
#endif
    // Sample at association start.
    StationMode mode=StationMode::Legacy;
    HostReorder *reorder=nullptr; // Optional all-TID RX buffers. Read negotiation ownership only from startup capabilities.
#ifdef WA_AWDL
    DirectReorder *directReorder=nullptr; // Optional direct reorder pool for directBlockAck.rx == Host only.
#endif
    // Enable wakeups after device task creation. Zero delay requests immediate service. Route timers and
    // interrupts to this task.
    virtual bool notifications(Signal) = 0;
    virtual unsigned waitMs() const = 0;
    virtual bool online() const = 0;
    virtual void neighbors(Neighbors &out) const = 0;
    virtual bool joining() const = 0;
    virtual bool idle() const = 0;
    virtual bool available() const = 0;
    virtual BeforeScan prepareAddress(const MacAddress &next,uint64_t generation=0) = 0;
    virtual bool localAddress(const MacAddress &next) = 0;
    virtual bool update(uint64_t now) = 0;
    virtual bool scan(uint64_t id, const ScanPlan &request, uint64_t now) = 0;
    virtual bool cancel(uint64_t id) = 0;
    virtual bool join(uint64_t id, const Join &request, uint64_t now) = 0;
    virtual bool leave(Cause why) = 0;
    // Check queue ownership before every pull and radio authorization at TX. Native interfaces never handle
    // hardware tokens.
    virtual Pull pull(Flow,bool scanQueued,uint64_t visit=0) const = 0;
    virtual Offer send(Flow,uint64_t now,const uint8_t *p,unsigned n,uint64_t visit=0) = 0;
protected:
    ~Runtime() = default;
};
}
