#pragma once

#include "scan_output.hpp"

namespace wa {

// Create and end one exclusive device session per call outside frontend queues and device tasks. Return
// only cleanup evidence and diagnostics. Keep RX buffers outside the system gate.
struct RadioResult {
    uint32_t opened = 0, ready = 0, sent = 0, done = 0, channels = 0, cancelled = 0;
    uint32_t beacons = 0, rejected = 0, off = 0, stopped = 0, unmapped = 0, released = 0;
    uint32_t rollback = 0, isolated = 0, ok = 0;
    ScanIssue issue = ScanIssue::None;
    const char *device = "not-run", *step = "admission", *boot = "not-run";
};

struct RadioPort {
    void *context = nullptr;
    void (*run)(void *, ScanOutput &, RadioResult &) = nullptr;
};
} // namespace wa
