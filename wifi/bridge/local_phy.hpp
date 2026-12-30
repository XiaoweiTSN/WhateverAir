#pragma once
#include <stdint.h>

namespace wa {
// Local advertised 802.11 fields shared by queries, association and negotiation. Intersect driver
// bandwidth, region and stream limits separately. PeerOffer holds peer capabilities.
struct LocalPhy {
    uint32_t vhtFlags=0;
    // One and two streams per HT width. Basic HT can have all optional bits clear.
    uint16_t ht20[2]{},ht40[2]{};
    uint8_t htEnabled=0,htAmpdu=0;
    uint8_t heMac[6]{},hePhy[11]{},reserved=0;
    uint16_t vhtRx=0xffff,vhtTx=0xffff,heRx=0xffff,heTx=0xffff;

    bool vht() const { return (vhtRx&3)!=3 && (vhtTx&3)!=3; }
    bool he() const { return (heRx&3)!=3 && (heTx&3)!=3; }
    bool operator==(const LocalPhy &p) const { return !__builtin_memcmp(this,&p,sizeof p); }
};
static_assert(sizeof(LocalPhy)==40 && __builtin_offsetof(LocalPhy,ht20)==4 &&
              __builtin_offsetof(LocalPhy,htEnabled)==12 && __builtin_offsetof(LocalPhy,heMac)==14 &&
              __builtin_offsetof(LocalPhy,hePhy)==20 && __builtin_offsetof(LocalPhy,vhtRx)==32);
}
