#pragma once
#include "bridge/block_ack.hpp"

namespace wa::mt792x {
// Connac2 WTBL_BA and STA_REC_BA have distinct enable encodings and deletion parameters.
inline bool encodeBa(const Agreement &a,bool enable,const uint8_t (&peer)[6],
                     uint8_t (&wt)[28],uint8_t (&sta)[12]) {
    if (!a.valid()) return false;
    const auto tid=a.flow.path.tid;
    __builtin_memset(wt,0,sizeof wt);
    __builtin_memset(sta,0,sizeof sta);
    wt[0]=8;
    wt[2]=sizeof wt;
    sta[0]=6;
    sta[2]=sizeof sta;
    wt[4]=sta[4]=tid;
    wt[5]=sta[5]=a.transmit ? 1 : 2;
    wt[12]=enable ? a.width : 0;
    if (a.transmit) {
        if (enable) {
            wt[8]=uint8_t(a.head);
            wt[9]=uint8_t(a.head>>8);
            wt[10]=1;
        }
    } else {
        __builtin_memcpy(wt+14,peer,6);
        wt[20]=tid;
        wt[22]=1;
    }
    sta[7]=uint8_t(unsigned(enable)<<tid);
    sta[8]=uint8_t(a.head);
    sta[9]=uint8_t(a.head>>8);
    sta[10]=a.width;
    return true;
}
}
