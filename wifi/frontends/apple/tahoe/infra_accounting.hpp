#pragma once
#include "bridge/flow.hpp"

namespace wa::tahoe {
// On 25G332 the ordinary interface uses a separate BSD path. Count each frame once on the device task by
// actual batch AC. Completions and GET 434 add nothing. RX uses one total.
struct InfraBatch {
    static_assert(unsigned(Ac::BestEffort)==0 && unsigned(Ac::Background)==1 &&
                  unsigned(Ac::Video)==2 && unsigned(Ac::Voice)==3);
    static constexpr unsigned input=4;
    struct Delta { unsigned packets,bytes; } lane[5]{};
    unsigned mask=0;
#ifdef WA_EVENT_PROBE
    struct Totals { uint64_t packets[5]{},bytes[5]{}; };
    struct Trace {
        Totals eligible{},submitted{};
        uint64_t missing=0,errors=0;
    } trace{};
#endif
    void add(unsigned index,unsigned length) {
        ++lane[index].packets;
        lane[index].bytes+=length;
        mask|=1u<<index;
#ifdef WA_EVENT_PROBE
        ++trace.eligible.packets[index];
        trace.eligible.bytes[index]+=length;
#endif
    }
};
}
