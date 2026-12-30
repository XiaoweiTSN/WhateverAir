#pragma once
#include <stdint.h>
#include "echo_probe.hpp"

namespace wa {
#ifdef WA_EVENT_PROBE
// Device-task writes only. Bind the cross-thread clock once before accepting system requests.
struct QueueDelay {
    uint32_t samples=0, peakUs=0, bins[6]{};
    void record(uint64_t from,uint64_t to) {
        if (!from || from>to || samples==UINT32_MAX) return;
        const auto elapsed=to-from;
        if (elapsed>peakUs) peakUs=elapsed>UINT32_MAX ? UINT32_MAX : uint32_t(elapsed);
        const unsigned i=elapsed<1000 ? 0 : elapsed<8000 ? 1 : elapsed<32000 ? 2 :
                         elapsed<128000 ? 3 : elapsed<512000 ? 4 : 5;
        ++samples;
        ++bins[i];
    }
};

struct QueueTrace {
    uint32_t version=1;
    QueueDelay txWait{},priorityWait{},txReturn{},rxDeliver{};
    uint32_t generation=0;
};
static_assert(sizeof(QueueTrace)==34*4);

// Count only accepted, budgeted online scan slices. beacons/probeResponses count valid frames across all
// scans.
struct SliceTrace {
    uint32_t version=2, started=0, completed=0, cancelled=0, expired=0, failed=0;
    uint32_t returned=0, wakeSent=0, wakeOk=0, wakeFailed=0;
    uint32_t intervals=0, txIntervals=0, homeTx=0, homeRx=0, minHomeUs=0;
    QueueDelay away{}, wake{};
    uint32_t beacons=0, probeResponses=0;
    uint32_t generation=0;
};
static_assert(sizeof(SliceTrace)==34*4);

struct QueueProbe {
    QueueTrace stats{};
    SliceTrace scan{};
    EchoTrace echo{};
    uint64_t edgeUs=0; // First coalesced device signal or zero if absent. No per-packet attribution.
    // Read only during synchronous receive on this task pass. Arrival is uncalibrated.
    EchoReception reception{};
    // Admission may precede submission by several passes. Compute only the first slice delta and omit the
    // start clock.
    struct { uint64_t acceptedUs=0; uint32_t homeLeftUs=0; } admission{};
    uint64_t (*clockUs)()=nullptr;
    uint64_t stamp() const { return clockUs ? clockUs() : 0; }
};
#endif
}
