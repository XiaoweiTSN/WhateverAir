#pragma once
#include "access_point.hpp"

namespace {
struct Receiver : Host {
#if defined(WA_BA_PROBE) || defined(WA_EVENT_PROBE)
    DeliveryProbes diagnostics{};
    DeliveryProbes &probes() override { return diagnostics; }
#endif
    uint64_t link = 0, failed = 0, request = 0;
    unsigned received = 0, links = 0, endedCount = 0, replies = 0, terminals = 0;
    uint16_t reason = 0;
    bool stop = false;
    Cause cause = Cause::None;
    Result result = Result::Failed;
    Bytes lastIn;
    void joined(uint64_t id, const Profile &p, uint16_t aid, const LinkPhy & = {}) override {
        assert(!link && aid == 32 && p.length == 4);
        link = id;
        ++links;
    }
    void ended(uint64_t id, Cause c, uint16_t detail) override {
        assert(id && c!=Cause::None && (!link || link==id));
        failed = id;
        link = 0;
        cause = c;
        reason = detail;
        ++endedCount;
    }
    bool ethernet(uint64_t id, const uint8_t *p, unsigned n,Ac) override {
        assert(link && id==link && n>=14 && n<=1518);
        lastIn.assign(p,p+n);
        ++received;
        return true;
    }
    bool stopping() const override { return stop; }
    void found(uint64_t id, const Profile &, const uint8_t *, unsigned) override {
        assert(request == id); ++replies;
    }
    void scanned(uint64_t id, Result r) override {
        assert(id==request);
        result = r;
        ++terminals;
        request = 0;
    }
};

}
