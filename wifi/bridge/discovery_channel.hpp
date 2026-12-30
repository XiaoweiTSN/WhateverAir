#pragma once
#include "discovery.hpp"
#include "direct_channel.hpp"
#ifdef WA_EVENT_PROBE
#include "discovery_trace.hpp"
#endif

namespace wa {
// Device lifetime. Borrow only the current plan and events at handoff. Exclude hardware handles and
// scheduler or task pointers.
struct DiscoveryChannel {
    DiscoveryPlan plan{};
    DirectChannel data;
    bool locked=false;
    uint64_t revision=0;
    bool fresh() const {
        return plan.generation && __atomic_load_n(&revision,__ATOMIC_ACQUIRE)==plan.generation;
    }
    struct Window {
        uint64_t start=0,end=0,key=0,session=0;
        ChannelSpec spec{};
        uint16_t number=0;
        uint8_t channel=0,master[6]{},root[6]{};
        // Clear at each logical window. Only the frontend sets this after successful opening notification.
        bool periodicSent=false,published=false,continued=false;
    } window{};
    struct Received {
        uint64_t session;
        RxMoment moment;
#ifdef WA_EVENT_PROBE
        uint32_t sample;
        uint8_t lane;
#endif
        unsigned size;
        int signal;
        uint8_t channel;
        uint8_t frame[2304];
    };
    static constexpr unsigned capacity=4;
    Received batch[capacity]{};
    unsigned count=0;
    uint64_t finished=0;
    bool opening=false;
    bool pending() const { return finished || opening || count || data.changed; }
    void consumed() {
        if (opening && window.published && window.continued) data.note(DirectChannel::ContinuedWindows);
        count=0;
        opening=false;
        finished=0;
    }
    uint64_t next=0;
    void schedule(uint64_t when) { if (!next || next>when) next=when; }
    enum Metric : unsigned {
        Idle, Visits, Ready, Missed, Busy, OffHome, Revoked, Returns, Psf, Mi, Sent, Failed,
        Rx, RxRejected, Aligned, AdjustUs, Drops, IdentityOnReplies, IdentityOnStatus,
        IdentityOffReplies, IdentityOffStatus, IdentityFailed, RxPadded, MetricCount
    };
#ifdef WA_EVENT_PROBE
    ClockTrace trace{};
    struct Rates {
        uint32_t ht=0,vht=0,neither=0;
        void observe(unsigned bits) {
            if (bits&1) ++ht;
            if (bits&2) ++vht;
            if (!bits) ++neither;
        }
    } txRates,rxRates;
    uint32_t counters[MetricCount]{};
    uint32_t alignRejected=0,sampleAgeUs=0;
    void note(Metric i) { ++counters[i]; }
#else
    void note(Metric) {}
#endif
};
}
