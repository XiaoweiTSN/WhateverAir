#pragma once
#include "wifi.hpp"

namespace wa {
// Actual modulation of one regular transmission. Legacy rates use 500 kbps units. Compute others from
// full-width single-user symbols only with known GI and bandwidth beyond RU placement.
struct TxRate {
    PhyMode mode=PhyMode::Legacy;
    uint8_t mcs=0,streams=0,widthMHz=0;
    uint16_t giNs=0;
    uint8_t legacy=0;
    unsigned mbps() const {
        if (mode==PhyMode::Legacy) {
            switch (legacy) {
            case 2: case 4: case 11: case 22: case 12: case 18: case 24: case 36:
            case 48: case 72: case 96: case 108: return legacy/2;
            default: return 0;
            }
        }
        if (!streams || streams>8) return 0;
        const bool he=mode==PhyMode::He;
        if (he ? giNs!=800 && giNs!=1600 && giNs!=3200 : giNs!=400 && giNs!=800) return 0;
        unsigned index=mcs;
        if (mode==PhyMode::Ht) {
            if (mcs>31 || 1+mcs/8!=streams || widthMHz>40) return 0;
            index=mcs%8;
        } else if (mode==PhyMode::Vht) {
            if (mcs>9 || (mcs==9 && widthMHz==20 && streams%3)) return 0;
        } else if (!he || mcs>11) return 0;
        unsigned tones=0;
        switch (widthMHz) {
        case 20: tones=he ? 234 : 52; break;
        case 40: tones=he ? 468 : 108; break;
        case 80: tones=he ? 980 : 234; break;
        case 160: tones=he ? 1960 : 468; break;
        default: return 0;
        }
        constexpr unsigned bitsTimesSix[]={3,6,9,12,18,24,27,30,36,40,45,50};
        return tones*bitsTimesSix[index]*streams*1000u/(6u*((he ? 12800u : 3200u)+giNs));
    }
    bool compatible(const LinkPhy &link) const {
        if (!mbps()) return false;
        if (mode==PhyMode::Legacy) return link.operating().band==2 ||
            (legacy!=2 && legacy!=4 && legacy!=11 && legacy!=22);
        if (widthMHz>link.operating().widthMHz) return false;
        if (mode==PhyMode::Ht)
            return link.active() && streams<=sizeof(link.htMcs) && (link.htMcs[mcs/8]&(1u<<(mcs%8)));
        const bool he=mode==PhyMode::He;
        if (he ? !link.he() : !link.vht()) return false;
        const auto code=((he ? link.heTxMcs : link.vhtTxMcs)>>((streams-1)*2))&3u;
        return code<3 && mcs<=(he ? 7+2*code : 7+code);
    }
};
struct TxMeasurement {
    uint64_t since=0;
    TxRate rate{};
};
}
