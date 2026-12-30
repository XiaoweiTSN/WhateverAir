#pragma once
#include "bridge/clock.hpp"

namespace wa::mt792x {
// MT7922 Group 2 uses an independent 32-bit microsecond counter. Dequeue bounds RX time above. Minimize
// host minus tick over two recent one-second intervals to limit backlog and drift effects. Use deltas
// across wrap and ring reordering. Report the first frame at dequeue precision.
class RxClock {
    struct Anchor {
        uint64_t host=0;
        uint32_t tick=0;
        int64_t delay(uint64_t now,uint32_t value) const {
            return int64_t(now-host)-int32_t(value-tick);
        }
    } current{},previous{};
    uint64_t begin=0;
    static constexpr uint64_t span=1000000;
public:
    RxMoment observe(uint64_t now,uint32_t tick,bool present) {
        const RxMoment fallback{now,RxMoment::Arrival};
        if (!present || !now) return fallback;
        const Anchor sample{now,tick};
        if (!current.host || now<current.host || now-begin>=2*span) {
            begin=now;
            previous={};
            current=sample;
            return fallback;
        }
        if (now-begin>=span) {
            previous=current;
            begin=now;
            current=sample;
        }
        auto age=current.delay(now,tick);
        if (age<0) current=sample;
        if (previous.host && now-previous.host<2*span) {
            const auto other=previous.delay(now,tick);
            if (other>age) age=other;
        }
        // Reanchor after outliers or device reset without extrapolating across generations.
        if (age>int64_t(span) || age< -int64_t(span) || (age>0 && uint64_t(age)>now)) {
            begin=now;
            previous={};
            current=sample;
            return fallback;
        }
        return {age>0 ? now-uint64_t(age) : now,RxMoment::Mapped};
    }
};
}
