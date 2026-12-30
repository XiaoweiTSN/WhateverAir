#pragma once
#include <kern/clock.h>
#include <mach/mach_time.h>

namespace wa::tahoe {
#ifdef WA_EVENT_PROBE
// Diagnostic builds only. Device callbacks retain the first raw time before coalescing. Convert and count
// in task context.
struct WakeTrace {
    uint32_t version=1,runs=0,timers=0,device=0,output=0,immediate=0,timedRx=0;
    uint32_t samples=0,maxUs=0,delays[5]{},peakRunUs=0,generation=0;
};
static_assert(sizeof(WakeTrace)==16*4);

class WakeProbe {
    alignas(8) uint64_t first=0;
    uint64_t start=0,received=0;
    bool timed=false;
    static uint32_t elapsed(uint64_t from,uint64_t to) {
        if (from>=to) return 0;
        uint64_t ns=0;
        absolutetime_to_nanoseconds(to-from,&ns);
        return ns/1000>UINT32_MAX ? UINT32_MAX : uint32_t(ns/1000);
    }
    static void count(uint32_t &field) { if (field!=UINT32_MAX) ++field; }
public:
    WakeTrace stats{};
    void edge() {
        uint64_t empty=0;
        __atomic_compare_exchange_n(&first,&empty,mach_absolute_time(),false,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
    }
    uint64_t begin(unsigned sources,bool control,uint64_t rx) {
        count(stats.runs);
        received=rx;
        timed=!sources && !control;
        if (timed) count(stats.timers);
        if (sources&1) count(stats.device);
        if (sources&2) count(stats.output);
        if (sources&4) count(stats.immediate);
        const auto stamp=__atomic_exchange_n(&first,0ULL,__ATOMIC_ACQ_REL);
        start=mach_absolute_time();
        if (!stamp || stamp>start || stats.samples==UINT32_MAX) return 0;
        const auto us=elapsed(stamp,start);
        ++stats.samples;
        ++stats.delays[us<100 ? 0 : us<500 ? 1 : us<1000 ? 2 : us<2000 ? 3 : 4];
        if (us>stats.maxUs) stats.maxUs=us;
        // Convert only the first recorded interrupt edge without affecting callbacks or wake order.
        uint64_t ns=0;
        absolutetime_to_nanoseconds(stamp,&ns);
        return ns/1000;
    }
    void end(uint64_t rx) {
        if (timed && rx>received) count(stats.timedRx);
        const auto us=elapsed(start,mach_absolute_time());
        if (us>stats.peakRunUs) stats.peakRunUs=us;
    }
    void stopped() { __atomic_store_n(&first,0ULL,__ATOMIC_RELEASE); }
};
#endif
}
