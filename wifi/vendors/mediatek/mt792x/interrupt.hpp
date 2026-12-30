#pragma once
#include "resident.hpp"
#include "bridge/signal.hpp"

namespace wa::mt792x {
// Runtime observations independent of ROM validation. Platform counts callbacks. Only the device task
// accesses registers and queues.
struct InterruptStats {
    uint32_t active=0, edges=0, serviced=0, causes=0, work=0;
    uint32_t budget=0, again=0, withoutEdge=0, spurious=0;
};

class Interrupts {
    Resident &device;
    Transfer &io;
    uint32_t base=0, observed=0;
    bool masked=true, continuation=false, signalled=false;
    bool notified=false, recheck=false;
    bool fail(const char *why) {
        device.boot.result=why;
        return false;
    }
    bool mask(uint32_t value);
    bool status(uint32_t &bits);
public:
    InterruptStats trace{};
    Interrupts(Resident &r,Transfer &d) : device(r),io(d) {}
    bool start(Signal signal);
    bool stop();
    uint64_t nextPollUs(uint64_t now) const {
        if (continuation) return 0;
        return recheck && now<UINT64_MAX-1000 ? now+1000 : UINT64_MAX;
    }
    bool begin();
    bool end(bool moreRx,bool progress,bool blocked,bool network=true);
};
}
