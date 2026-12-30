#pragma once
#include <stdint.h>

extern "C" bool wa_channel_valid(uint32_t);
extern "C" uint64_t wa_channel_parts(uint32_t);

namespace wa {
// Width in MHz and band in GHz (2, 5 or 6). Channel numbers overlap across bands. All zeros means
// unassociated. A primary alone specifies only 20 MHz in 2.4 or 5 GHz.
struct ChannelSpec {
    uint8_t band, primary, center, widthMHz;
    constexpr ChannelSpec() : band(0),primary(0),center(0),widthMHz(0) {}
    constexpr ChannelSpec(uint8_t b,uint8_t p,uint8_t c,uint8_t w)
        : band(b),primary(p),center(c),widthMHz(w) {}
    constexpr ChannelSpec(unsigned p)
        : band(!p ? 0 : p<=14 ? 2 : p<=196 ? 5 : 0),
          primary(uint8_t(p)),center(uint8_t(p)),widthMHz(p ? 20 : 0) {}
    constexpr uint32_t packed() const {
        return primary | uint32_t(center)<<8 | uint32_t(band)<<16 | uint32_t(widthMHz)<<24;
    }
    static constexpr ChannelSpec unpack(uint32_t v) {
        return {uint8_t(v>>16),uint8_t(v),uint8_t(v>>8),uint8_t(v>>24)};
    }
    constexpr uint8_t bwIndex() const {
        return widthMHz==160 ? 3 : widthMHz==80 ? 2 : widthMHz==40 ? 1 : 0;
    }
    constexpr bool operator==(ChannelSpec other) const { return packed()==other.packed(); }
    constexpr bool operator!=(ChannelSpec other) const { return !(*this==other); }
    bool valid() const { return wa_channel_valid(packed()); }
};
static_assert(sizeof(ChannelSpec)==4);
}
