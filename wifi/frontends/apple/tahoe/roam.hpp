#pragma once
#include "station_wire.hpp"

namespace wa::tahoe {
// 25G332 IO80211RoamProfile::configureExtendedRoamParams has sections for 2.4, 5 and 6 GHz. enabled marks
// presence. Score each bracket with destination-band parameters rather than one source delta.
struct RoamBand {
    struct Bracket {
        uint32_t flags;
        int16_t trigger,lower;
        uint16_t nfscan,full,initial,multiplier,maximum,lowPower,maxFull,other[3],bands;
        int16_t reserved[2];
        struct Score { int16_t reserved,delta,threshold,boost; } score[3];
        uint16_t tail;
    };
    uint32_t enabled;
    Bracket brackets[3];
};
struct RoamProfile {
    RoamBand bands[3]{};
    int16_t global[4]{};
    uint32_t profile=0, options=0, flags=0;
};
static_assert(sizeof(RoamBand::Bracket)==60 && offsetof(RoamBand::Bracket,score)==0x22);
static_assert(sizeof(RoamBand)==184 && sizeof(RoamProfile)==572 && offsetof(RoamProfile,profile)==560);

// WCLNetManager::sendReassocToDriver allows unaligned IOCTLs. Copy by byte.
struct Reassoc {
    uint16_t channels[50]{};
    uint8_t peers[7][6]{},pad[2]{};
    uint32_t count=0, channelCount=0;
    uint8_t flags=0,retries=0;
    int8_t prune=0;
    uint8_t name[32]{},length=0;
    bool read(const void *data,size_t n) {
        if (!data || n!=sizeof *this) return false;
        __builtin_memcpy(this,data,n);
        return count<=7 && channelCount<=50 && length<=32;
    }
    bool any() const {
        if (!count) return true;
        for (unsigned i=0;i<count;++i) {
            constexpr uint8_t all[6]={255,255,255,255,255,255};
            if (!__builtin_memcmp(peers[i],all,6)) return true;
        }
        return false;
    }
};
static_assert(sizeof(Reassoc)==188 && offsetof(Reassoc,count)==144 && offsetof(Reassoc,name)==155);

struct Exclusions {
    unsigned count=0;
    MacAddress list[7]{};
    bool contains(const uint8_t *bssid) const {
        for (unsigned i=0;i<count;++i) if (!__builtin_memcmp(list[i].bytes,bssid,6)) return true;
        return false;
    }
};

namespace events {
// AppleBCMWLANCoreMac STA event 80. Leave unobserved firmware-only statistics zero.
struct RoamDone {
    uint32_t status=0, reason=0, reserved[5]{}, elapsedMs=0;
    int32_t before=0, after=0;
    uint32_t from=0, to=0, other[10]{};
    uint8_t previous[6]{}, current[6]{}, tail[68]{};
    void set(const Profile &old,const Profile &next,uint32_t failure,uint64_t elapsed) {
        status=failure;
        elapsedMs=uint32_t(elapsed/1000);
        before=old.signal;
        after=next.signal;
        from=old.channel;
        to=next.channel;
        __builtin_memcpy(previous,old.bssid,6);
        __builtin_memcpy(current,next.bssid,6);
    }
};
static_assert(sizeof(RoamDone)==168 && offsetof(RoamDone,previous)==0x58);
}
}
