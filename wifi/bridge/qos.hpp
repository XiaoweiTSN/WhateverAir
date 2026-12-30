#pragma once
#include "flow.hpp"
#include <stddef.h>

namespace wa {
// In wire ACI order. CW is the actual contention window. TXOP uses 32-microsecond units.
struct Edca {
    uint16_t cwMin, cwMax, txop;
    uint8_t aifs, acm;
};
struct Wmm {
    Edca ac[4];
    uint8_t count, active;
    // No TSPEC yet. Follow mac80211 downgrade order and recheck each new AC.
    void admit(Path &path) const {
        if (path.tid>=6 && ac[unsigned(Ac::Voice)].acm) path.tid=5;
        if (path.tid>=4 && path.tid<6 && ac[unsigned(Ac::Video)].acm) path.tid=3;
        if (path.category()==Ac::BestEffort && ac[unsigned(Ac::BestEffort)].acm) path.tid=2;
    }
};
static_assert(sizeof(Edca)==8 && sizeof(Wmm)==34 && offsetof(Wmm,count)==32);
// 0 absent or invalid, 1 advertised support only, 2 all four parameter sets.
extern "C" uint8_t wa_wifi_wmm(const uint8_t *ies,size_t n,Wmm *out);
}
