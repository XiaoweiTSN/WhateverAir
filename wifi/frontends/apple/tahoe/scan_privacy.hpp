#pragma once
#include "bridge/runtime.hpp"
#if defined(KERNEL)
#include <sys/random.h>
#else
#include <stdlib.h>
#endif

namespace wa::tahoe {
// With scan privacy enabled, 25G332 requests rotation at 441 +4. Use the address only for active probes.
// Never update ifnet, network private addresses or association commands. Slices and retries share one
// accepted scan.
struct ScanPrivacy {
    bool enabled=true;
    MacAddress current{};

    IOReturn set(const void *data,size_t n) {
        if (!data || n!=28) return kIOReturnBadArgument;
        uint32_t words[7]{};
        __builtin_memcpy(words,data,n);
        if (words[1]>1) return kIOReturnBadArgument;
        // Only the standalone switch is supported. No firmware rotation timer, frame mask or forced
        // address.
        if (words[2]|words[3]|words[4]|words[5]|words[6]) return kIOReturnUnsupported;
        enabled=words[1]!=0;
        if (!enabled) current={};
        return kIOReturnSuccess;
    }
    MacAddress source(bool refresh,const MacAddress &station,const uint8_t *permanent) {
        if (!enabled) return {};
        const auto available=[&](const MacAddress &m) {
            return !(station==m) && __builtin_memcmp(permanent,m.bytes,6);
        };
        if (!refresh && current.valid() && available(current)) return current;
        MacAddress next{};
#if defined(KERNEL)
        read_random(next.bytes,sizeof next.bytes);
#else
        arc4random_buf(next.bytes,sizeof next.bytes);
#endif
        next.bytes[0]=uint8_t((next.bytes[0]&0xfc)|2);
        // Exclude exactly three addresses. Terminate even if the random source repeats forever.
        while (next==current || !available(next)) ++next.bytes[5];
        current=next;
        return current;
    }
};
}
