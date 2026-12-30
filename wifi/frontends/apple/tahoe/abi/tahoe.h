#pragma once

#include <stddef.h>
#include <stdint.h>

struct WaFilter {
    uint16_t mask;
    uint8_t address[6], targets[11][33], count;
};
static_assert(sizeof(WaFilter) == 372 && offsetof(WaFilter, count) == 371);

extern "C" uint8_t wa_tahoe_request(const uint8_t *raw, size_t length, WaFilter *out);

struct WaInventory {
    uint8_t addresses[64][6];
    uint8_t names[64][33];
    uint32_t bss, visible, hiddenFrames, limited;
};
static_assert(sizeof(WaInventory) == 2512 && offsetof(WaInventory, bss) == 2496 &&
              offsetof(WaInventory, names) == 384 && offsetof(WaInventory, limited) == 2508);

// Zero statistics before first use. Frame, output and counters are exclusive. Only caller-owned data
// survives.
extern "C" size_t wa_tahoe_result(const uint8_t *frame, size_t length, uint8_t channel,
                                   int8_t signal, uint8_t *dst, size_t capacity, WaInventory *inventory,
                                   const WaFilter *filter = nullptr);
extern "C" uint32_t wa_tahoe_status(uint8_t code);
