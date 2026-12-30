#pragma once
#include "channel.hpp"

namespace wa {
// Each 20 MHz primary rule preserves active, passive and location restrictions.
struct Rule {
    uint8_t primary;
    uint8_t halfDbm;
    bool active, indoor, dfs;
};
struct Region {
    char code[3];
    bool indoors;
    Rule rules[64];
    unsigned count;
    // Verify both block and primary against board and region. Narrow rules alone cannot authorize wide
    // channels.
    static constexpr unsigned maxWide=96;
    ChannelSpec wide[maxWide]{};
    unsigned wideCount=0;
    const Rule *find(unsigned primary) const {
        for (unsigned i = 0; i < count; ++i)
            if (rules[i].primary == primary) return &rules[i];
        return nullptr;
    }
    bool permits(unsigned primary) const {
        auto *r = find(primary);
        return r && r->active && !r->dfs && (!r->indoor || indoors);
    }
    bool permits(ChannelSpec ch) const {
        if (ch.band!=2 && ch.band!=5) return false;
        if (ch.widthMHz==20) return ch.valid() && permits(ch.primary);
        for (unsigned i=0;i<wideCount && i<maxWide;++i) {
            if (wide[i]!=ch) continue;
            auto parts=wa_channel_parts(ch.packed());
            if (!parts) return false;
            for (;parts;parts>>=8) if (!permits(unsigned(parts&255))) return false;
            return true;
        }
        return false;
    }
    bool supportsWidth(unsigned primary,uint8_t widthMHz) const {
        if (widthMHz==20) return permits(primary);
        for (unsigned i=0;i<wideCount && i<maxWide;++i)
            if (wide[i].primary==primary && wide[i].widthMHz==widthMHz && permits(wide[i])) return true;
        return false;
    }
    uint8_t maxWidth(uint8_t band) const {
        uint8_t best=0;
        for (unsigned i=0;i<count && i<64;++i)
            if (ChannelSpec(rules[i].primary).band==band && permits(rules[i].primary)) { best=20; break; }
        if (!best) return 0;
        for (unsigned i=0;i<wideCount && i<maxWide;++i)
            if (wide[i].band==band && wide[i].widthMHz>best && permits(wide[i])) best=wide[i].widthMHz;
        return best;
    }
};
}
