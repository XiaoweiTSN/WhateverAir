#pragma once
#include "bridge/description.hpp"

namespace wa::tahoe {
// Gate writes only. 5 sets preferences, 392 supplies combined mode and 443 updates one link. Validate
// static capabilities first. Isolate rejected firmware options at runtime without disabling other fields.
struct LinkRequests {
    static constexpr uint16_t normalRts=2347;
    LinkPolicy current{0,normalRts};
    bool preference=false,initialPower=false;
    void changed(uint64_t id) {
        current={id,normalRts};
        current.dynamicPower=initialPower;
    }
    IOReturn set(unsigned id,const void *data,size_t n,LinkControls caps,LinkRefusals refused={}) {
        if (!data || !(((id==5 || id==392 || id==493) && n==8) || (id==436 && n==1) || (id==443 && n==24)))
            return kIOReturnBadArgument;
        uint32_t w[6]{};
        __builtin_memcpy(w,data,n);
        if (id==493) {
            if (w[0]>1 || w[1]>1) return kIOReturnBadArgument;
            if (!caps.limitedWindow) return kIOReturnUnsupported;
            if (!current.owner) return kIOReturnNotReady;
            current.aggregation={uint8_t(w[0] ? caps.limitedWindow : 0),w[1]!=0};
            return kIOReturnSuccess;
        }
        if (id==5 || id==392) {
            if (id==5 && w[1]>1) return kIOReturnBadArgument;
            if (!caps.dynamicPower || w[1]>2 || (id==392 && refused.power)) return kIOReturnUnsupported;
            if (id==5) preference=w[1]!=0;
            else {
                if (!current.owner) initialPower=w[1]!=0;
                current.dynamicPower=w[1]!=0;
            }
            return kIOReturnSuccess;
        }
        if (!current.owner) return kIOReturnNotReady;
        if (id==436) {
            if (w[0]>1) return kIOReturnBadArgument;
            if (caps.maxAttempts<12) return kIOReturnUnsupported;
            current.realtime=w[0]!=0;
            return kIOReturnSuccess;
        }
        const auto mask=w[5]>>24;
        // 25G332 also specifies AC lifetime, real-time apps and MLO. The current backend lacks these
        // controls.
        if (mask&~0x13u) return kIOReturnUnsupported;
        if (((mask&1) && !w[0]) || ((mask&2) && w[1]>normalRts)) return kIOReturnBadArgument;
        if (((mask&1) && w[0]>caps.maxAttempts) || ((mask&2) && !caps.rts) ||
            ((mask&16) && (!caps.dynamicPower || w[4]>2))) return kIOReturnUnsupported;
        // Reject requests containing only disabled options. Still apply the 0x13 length threshold to
        // per-frame long retries.
        if (mask && !(mask&1) && (!(mask&2) || refused.rts) && (!(mask&16) || refused.power))
            return kIOReturnUnsupported;
        if (mask&1) current.longAttempts=uint8_t(w[0]);
        if (mask&2) current.rts=uint16_t(w[1]);
        if (mask&16) current.dynamicPower=w[4]!=0;
        return kIOReturnSuccess;
    }
    LinkPolicy snapshot() const {
        LinkPolicy p=current;
        // Revoke 436 independently of IP protection. Apply system long-retry guidance during real-time use
        // without overriding higher explicit limits.
        if (p.realtime && p.longAttempts<12) p.longAttempts=12;
        return p;
    }
};
}
