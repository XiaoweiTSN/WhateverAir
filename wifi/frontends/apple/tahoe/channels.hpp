#pragma once

#include <stddef.h>
#include <stdint.h>

namespace wa::tahoe {

// Internal and external WCL messages on 25G332 use distinct channel representations.
struct WclChannels {
    struct Channel {
        uint16_t spec;
        uint8_t reserved[4], primary, flags;
    } entry[400];
    uint16_t count;
    uint8_t country[3], sixGHz;
};
struct SystemChannels {
    uint8_t reserved[8], country[4];
    uint16_t count, spec[400];
    uint8_t primary[400], indoor[400], dfs[400], passive[400], wide40[400], wide80[400], pad[2];
    uint32_t firmware[400], bitmap[400];
    uint8_t tail[0x2720 - 0x1910];
};
static_assert(sizeof(WclChannels) == 0xc86 && offsetof(WclChannels, count) == 0xc80);
static_assert(sizeof(SystemChannels) == 0x2720 && offsetof(SystemChannels, spec) == 0xe &&
              offsetof(SystemChannels, primary) == 0x32e && offsetof(SystemChannels, passive) == 0x7de &&
              offsetof(SystemChannels, firmware) == 0xc90 && offsetof(SystemChannels, bitmap) == 0x12d0);

} // namespace wa::tahoe
