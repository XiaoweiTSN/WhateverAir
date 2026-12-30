#pragma once

#include "bridge/scan_output.hpp"
#include "abi/tahoe.h"

namespace wa::tahoe {

// Without a pending request, check layout and ownership only. Exclude cold-start broadcasts from menu
// results.
struct ResultTrace {
    uint32_t encoded = 0, rescan = 0, oversized = 0, errors = 0;
    uint32_t bss = 0, names = 0, hidden = 0, limited = 0;
    uint32_t complete = 0, cancelled = 0;
};

class Projection final : public ScanOutput {
    WaInventory index{};
    uint8_t slot[0x844]{};
    ResultTrace trace{};
    uint8_t next = 1;

    static void erase(void *memory, size_t bytes) {
        auto *p = static_cast<volatile uint8_t *>(memory);
        while (bytes--) *p++ = 0;
    }

public:
    void beacon(uint8_t tag, const uint8_t *frame, unsigned length,
                uint8_t channel, int8_t signal) override {
        if (tag != next || (tag != 1 && tag != 2 && tag != 4) || !frame || length < 36 ||
            channel < 1 || channel > 11 || signal >= 0 || signal < -110) {
            ++trace.errors;
            return;
        }
        if (length > 36 + 0x800) {
            ++trace.oversized;
            return;
        }
        const auto size = wa_tahoe_result(frame, length, channel, signal, slot, sizeof slot, &index);
        const uint32_t ie = length - 36;
        if (size == 0x44 + ie && slot[0] == (ie & 255) && slot[1] == (ie >> 8) &&
            !slot[2] && !slot[3] && slot[4] == channel && slot[5] == 0x10 &&
            slot[0x26] <= 32 && slot[0x27] == channel &&
            slot[0x30] == static_cast<uint8_t>(signal)) {
            ++trace.encoded;
            if (tag == 4) ++trace.rescan;
        } else ++trace.errors;
        erase(slot, sizeof slot);
    }

    void finish(uint8_t tag, bool cancelled) override {
        if (tag != next || tag < 1 || tag > 4 || cancelled != (tag == 3) ||
            wa_tahoe_status(cancelled) != (cancelled ? 0xe00002ebU : 0)) {
            ++trace.errors;
            return;
        }
        (cancelled ? trace.cancelled : trace.complete) |= 1u << (tag - 1);
        ++next;
    }

    // Run on exit regardless of startup success. Retain only anonymized counters in the service.
    ResultTrace seal() {
        trace.bss = index.bss;
        trace.names = index.visible;
        trace.hidden = index.hiddenFrames;
        trace.limited = index.limited;
        erase(&index, sizeof index);
        erase(slot, sizeof slot);
        next = 0;
        return trace;
    }
};

} // namespace wa::tahoe
