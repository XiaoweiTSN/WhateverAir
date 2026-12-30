#pragma once
#include "bridge/runtime.hpp"

namespace wa::tahoe {
// On 25G332 request complete Ethernet frames from IO80211DataPathInformAgent each time. Never cache leases.
IOReturn readArpImage(IO80211InfraProtocol *,void *,bool);

struct ArpImage {
    uint8_t bytes[44]{};
    uint32_t n=0;
    bool valid(MacAddress station,bool garp) const {
        constexpr uint8_t header[]={8,6,0,1,8,0,6,4,0,1};
        if (n!=42 || !station.valid() || __builtin_memcmp(bytes+12,header,sizeof header) ||
            __builtin_memcmp(bytes+6,station.bytes,6) || __builtin_memcmp(bytes+22,station.bytes,6))
            return false;
        if (!(bytes[28]|bytes[29]|bytes[30]|bytes[31]) || (bytes[28]==169 && bytes[29]==254))
            return false;
        if (!garp) {
            MacAddress router{};
            __builtin_memcpy(router.bytes,bytes,6);
            return router.valid() && !(router==station) && (bytes[38]|bytes[39]|bytes[40]|bytes[41]);
        }
        for (unsigned i=0;i<6;++i) if (bytes[i]!=255 || bytes[i+32]!=255) return false;
        return !__builtin_memcmp(bytes+28,bytes+38,4);
    }
};
static_assert(sizeof(ArpImage)==48);

struct ArpSchedule {
    struct Slot { uint64_t due=0,period=0; };
    Slot slots[2]{};
    uint64_t next() const {
        const auto a=slots[0].due,b=slots[1].due;
        return !a || (b && b<a) ? b : a;
    }
    IOReturn configure(const void *data,size_t size,bool linked,uint64_t now,bool &changed) {
        if (!data || size!=20) return kIOReturnBadArgument;
        const auto *p=static_cast<const uint8_t *>(data);
        uint32_t kind=0,ms=0;
        __builtin_memcpy(&kind,p+8,4);
        __builtin_memcpy(&ms,p+12,4);
        if (kind>1 || p[16]>1 || (p[16] && (!ms || ms>>31))) return kIOReturnBadArgument;
        if (p[16] && !linked) return kIOReturnNotReady;
        auto &slot=slots[kind];
        changed=true;
        slot={};
        if (p[16]) {
            slot.period=uint64_t(ms)*1000;
            slot.due=kind ? now : now+slot.period;
        }
        // Broadcom executes ARP then returns the accompanying WNM max-idle result. WNM offload is
        // unavailable here.
        return p[4] && p[5] ? kIOReturnUnsupported : kIOReturnSuccess;
    }
    IOReturn take(uint64_t now,IO80211InfraProtocol *iface,MacAddress local,ArpImage &image) {
        const auto t=next();
        if (!t || t>now) return kIOReturnNotReady;
        const bool garp=slots[1].due==t;
        auto &slot=slots[garp];
        slot.due=now+slot.period;
        if (readArpImage(iface,&image,garp) || !image.valid(local,garp)) return kIOReturnNotReady;
        return kIOReturnSuccess;
    }
};
}
