#pragma once
#include "bridge/scan_plan.hpp"

namespace wa::tahoe {
struct ScanAttributes {
    uint16_t flags;
    uint8_t mode,privateScan;
};
static_assert(sizeof(ScanAttributes)==4 && offsetof(ScanAttributes,mode)==2);
// Borrow raw requests only during Tahoe callbacks. Pass the copied ScanSelection to the device task.
extern "C" uint8_t wa_scan_plan(const uint8_t *raw, size_t length, ScanSelection *out,ScanAttributes *attributes);
}
