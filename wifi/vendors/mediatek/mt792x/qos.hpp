#pragma once
#include "bridge/qos.hpp"

namespace wa::mt792x {
// Linux reverses mac80211 queues and mt7921_mcu_set_tx swaps BK and BE. Wire ACI input already matches CE
// 0x1d order BE, BK, VI, VO. Host admission handles ACM.
inline bool encodeEdca(const Wmm &w,uint8_t (&out)[44]) {
    if (w.active!=1) return false;
    __builtin_memset(out,0,sizeof out);
    auto put=[](uint8_t *p,uint16_t v) { p[0]=uint8_t(v); p[1]=uint8_t(v>>8); };
    for (unsigned i=0;i<4;++i) {
        const auto &e=w.ac[i];
        if (e.aifs<2 || e.aifs>15 || !e.cwMin || e.cwMin>e.cwMax || e.cwMax>32767) return false;
        auto *p=out+i*10;
        put(p,e.cwMin);
        put(p+2,e.cwMax);
        put(p+4,e.txop);
        put(p+6,e.aifs);
    }
    out[41]=1;
    return true;
}
}
