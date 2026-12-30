#pragma once

#include "native.hpp"
#include <IOKit/IOWorkLoop.h>

namespace wa::tahoe {

// Dedicated synchronous IO80211CommandGate entry. IO80211WorkQueue uses a different argument order.
using GateAction = IOReturn (*)(OSObject *, void *, void *, void *, void *);
using GateRun = IOReturn (*)(void *, OSObject *, GateAction, void *, void *, void *, void *);

struct GateWitness {
    OSObject *expected;
    IOWorkLoop *loop;
    uint32_t checks = 0;

    static IOReturn inspect(OSObject *owner, void *context, void *, void *, void *) {
        if (!context) return kIOReturnBadArgument;
        auto &w = *static_cast<GateWitness *>(context);
        if (w.checks) {
            w.checks |= 32;
            return kIOReturnError;
        }
        w.checks = 1u | (owner == w.expected ? 2u : 0) | (w.loop->inGate() ? 4u : 0) |
                   (!w.loop->onThread() ? 8u : 0);
        return w.checks == 15 ? kIOReturnSuccess : kIOReturnError;
    }
};

// Verify invocation separately after synchronous return. Gate status alone cannot confirm callback
// execution.
inline bool checkGate(void *gate, OSObject *owner, IOWorkLoop *queue, GateRun run, NativeTrace &trace) {
    if (!gate || !owner || !queue || !run || queue->inGate() || queue->onThread()) return false;
    GateWitness witness{owner, queue};
    const auto status = run(gate, owner, GateWitness::inspect, &witness, nullptr, nullptr, nullptr);
    trace.gateChecks = witness.checks | (status == kIOReturnSuccess ? 16u : 0);
    if (trace.gateChecks != 31 || queue->inGate() || queue->onThread()) return false;
    trace.gate = 1;
    return true;
}

} // namespace wa::tahoe
