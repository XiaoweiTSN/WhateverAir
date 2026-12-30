#pragma once
#include "pipe.hpp"
#include "plan.hpp"
#include "bridge/clock.hpp"

namespace wa::mt792x {
enum class Finish : uint8_t { Pending, Complete, Cancelled, Failed, TimedOut };

// Firmware lacks reliable cancellation completion. Discard submitted slice results and await natural
// completion and return. Device teardown handles sleep, stop or firmware failure.
class ScanRun {
    Pipe &pipe;
    const Region &region;
    const DeviceClock *clock;
    ScanPlan plan{};
    Segment part{};
    unsigned batch = 0, resume=0;
    uint8_t first=0, second=0;
    bool slow=false;
    uint64_t began=0;
    uint32_t pairBudget=0;
    bool choose(const ScanPlan &request,unsigned cursor);
    uint8_t token = 0;
    ChannelSpec home{};
    uint64_t id = 0, deadline = 0, settled = 0;
    bool inFlight = false, done = false, shortSlot = false;
    Finish outcome = Finish::Pending;

    bool next(uint64_t now);
    bool end(Finish status);
public:
    uint32_t issued = 0, stale = 0, drains = 0, returns = 0, timeouts = 0;
    ScanRun(Pipe &p,const Region &r,const DeviceClock *c=nullptr) : pipe(p), region(r), clock(c) {}
    bool start(const ScanPlan &request, uint64_t requestId, uint64_t now, ChannelSpec channel,
               bool shortTiming = false,bool sliced=false,unsigned cursor=0,uint32_t idleBudget=0,
               bool defer=false);
    void associated() { slow=false; }
    unsigned continuation() const { return outcome==Finish::Complete ? resume : 0; }
    bool cancel(uint64_t requestId);
    void event(const WaMtkRx &msg);
    bool tick(uint64_t now);
    bool running() const { return id != 0; }
    bool waiting() const { return id && !inFlight; }
    Finish result() const { return outcome; }
    uint64_t owner() const { return id; }
    ChannelSpec homeChannel() const { return home; }
    bool accepts(uint8_t ch) const {
        return inFlight && (!first || first==ch || (second && second==ch)) &&
               outcome == Finish::Pending && ch < sizeof plan.channels &&
               plan.channels[ch] == part.mode;
    }
};
}
