#pragma once
#include <stdint.h>

namespace wa {
// Device-task monotonic microseconds. Only calibrated timestamps reconstruct timing before dequeue.
struct RxMoment {
    enum Source : uint8_t { Unspecified, Arrival, Mapped, Synchronized };
    uint64_t us=0;
    Source source=Unspecified;
};

// Optional raw backend clock. Assume no common domain, units or zero point. Keep the monotonic clock
// authoritative.
struct RxInstant { uint32_t tick=0; bool present=false; uint8_t lane=255; };

// Device-task monotonic microseconds. Offline stepping may supply one timestamp per batch.
struct DeviceClock {
    uint64_t (*readUs)()=nullptr;
    uint64_t observed(uint64_t batch) const {
        const auto stamp=readUs ? readUs() : batch;
        return stamp>batch ? stamp : batch;
    }
};
}
