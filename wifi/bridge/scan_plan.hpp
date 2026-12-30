#pragma once
#include "region.hpp"
#include "wifi.hpp"
#include <stddef.h>

namespace wa {
extern "C" uint8_t wa_scan_supersedes(uint8_t next,uint8_t current);
enum class ScanMethod : uint8_t { None, Passive, Active };
// Frontend scan criteria. 0 excluded, 1 passive, 2 active.
struct ScanSelection {
    uint32_t caller; // Frontend diagnostic correlation only. Opaque to backends.
    uint8_t channels[197], bssid[6], targets[11][33];
    uint8_t count, wildcard;
    ScanMethod method;
    uint8_t specified;
    uint32_t awayMs,activeMs,passiveMs,restMs;
    uint8_t empty;
    uint64_t deadlineUs;
    bool probes() const { return method==ScanMethod::Active; }
    bool directed() const {
        return (count && !wildcard) || (bssid[0]|bssid[1]|bssid[2]|bssid[3]|bssid[4]|bssid[5]);
    }
    bool supersedes(const ScanSelection &other) const {
        return wa_scan_supersedes(directed(),other.directed());
    }
    bool select(const Region &region) {
        if (!probes() && method!=ScanMethod::Passive) { empty=true; return false; }
        bool any = false;
        for (unsigned i = 0; i < sizeof channels; ++i) {
            const unsigned allow = !region.find(i) ? 0 : probes() && region.permits(i) ? 2 : 1;
            if (!specified || channels[i] > allow) channels[i] = static_cast<uint8_t>(allow);
            any |= channels[i] != 0;
        }
        empty=!any;
        return any;
    }
    bool matches(const uint8_t *ap, uint8_t channel, const uint8_t *ssid, unsigned len) const {
        if (channel >= sizeof channels || !channels[channel] || len > 32) return false;
        if ((bssid[0]|bssid[1]|bssid[2]|bssid[3]|bssid[4]|bssid[5]) &&
            __builtin_memcmp(ap, bssid, 6)) return false;
        if (!count || wildcard) return true;
        for (unsigned n = 0; n < count; ++n)
            if (targets[n][0] == len && !__builtin_memcmp(targets[n] + 1, ssid, len)) return true;
        return false;
    }
};
static_assert(sizeof(ScanSelection)==608 && offsetof(ScanSelection,count)==570 &&
              offsetof(ScanSelection,method)==572 && offsetof(ScanSelection,awayMs)==576 &&
              offsetof(ScanSelection,empty)==592 && offsetof(ScanSelection,deadlineUs)==600);
struct ScanPlan : ScanSelection {
    FrameElements probe{};
    uint8_t probeAddress[6]{};
    bool separateAddress() const {
        return probeAddress[0]|probeAddress[1]|probeAddress[2]|probeAddress[3]|probeAddress[4]|probeAddress[5];
    }
};

struct ScanSchedule {
    // Zero applies only the overall absolute deadline. The backend chooses whether to return a continuation
    // token.
    uint32_t sliceUs=0;
    // Minimum home service after each actual return including the last. Honor longer requested intervals.
    uint32_t minHomeUs=0;
    // Earliest background scan after association, relative to link-up.
    uint32_t initialHomeUs=0;
};

// Borrow the plan only for submission. Backends retain full operation IDs across asynchronous reporting
// without reusing them on reboot. Report results, completion and actual return separately via poll.
struct ScanWork {
    const ScanPlan &plan; // Absolute monotonic deadline in microseconds, unchanged across slices.
    uint64_t id, now;
    ChannelSpec home;
    ScanSchedule schedule;
    // Start at zero. Each slice may return a nonzero backend-defined continuation token, including internal
    // join scans.
    uint32_t cursor;
    bool otherTraffic=false; // Another radio user predates scan admission while unassociated.
};
}
