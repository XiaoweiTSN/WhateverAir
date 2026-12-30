#pragma once
#include "runtime.hpp"

namespace wa {
#ifdef WA_EVENT_PROBE
// Coordinator tracks scan acceptance and completion. Devices may record actual return and wake
// acknowledgments separately. Never infer success from elapsed time. Only counters survive restarts.
class ScanMeter {
    SliceTrace &stats;
    uint64_t startUs=0, returnedUs=0, homeUs=0;
    uint32_t sent=0, received=0;
    bool active=false, waiting=false;

    void ready(uint64_t now,const ClientStats &station) {
        homeUs=now;
        sent=station.send;
        received=station.receive;
    }
public:
    explicit ScanMeter(QueueProbe &p) : stats(p.scan) {}
    void begin(uint64_t issued,bool continuation,const ClientStats &station) {
        // Account at next slice acceptance within the same request. Exclude idle time after completion,
        // cancellation or shutdown.
        if (continuation) {
            const auto tx=station.send-sent;
            ++stats.intervals;
            stats.txIntervals+=tx!=0;
            stats.homeTx+=tx;
            stats.homeRx+=station.receive-received;
            if (homeUs && issued>=homeUs) {
                const auto delta=issued-homeUs;
                const auto us=delta>UINT32_MAX ? UINT32_MAX : uint32_t(delta);
                if (stats.intervals==1 || us<stats.minHomeUs) stats.minHomeUs=us;
            }
        }
        ++stats.started;
        active=true;
        startUs=issued;
    }
    void terminal(Result result) {
        if (!active) return;
        switch (result) {
        case Result::Complete: ++stats.completed; break;
        case Result::Cancelled: ++stats.cancelled; break;
        case Result::TimedOut: ++stats.expired; break;
        case Result::Failed: ++stats.failed; break;
        }
    }
    void restored(bool wake,const ClientStats &station,uint64_t now) {
        if (!active) return;
        active=false;
        ++stats.returned;
        returnedUs=now;
        stats.away.record(startUs,returnedUs);
        waiting=wake;
        if (!waiting) ready(returnedUs,station);
    }
    void submitted() { if (waiting) ++stats.wakeSent; }
    void result(bool ok,const ClientStats &station,uint64_t now) {
        if (!waiting) return;
        waiting=false;
        stats.wake.record(returnedUs,now);
        ++(ok ? stats.wakeOk : stats.wakeFailed);
        if (ok) ready(now,station);
    }
};
#endif
}
