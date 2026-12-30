#pragma once
#include "bridge/discovery.hpp"
#include "bridge/runtime.hpp"

namespace wa::tahoe {
// Preserve raw SET values for this ABI. Some internal requests leave the first word uninitialized. Always
// return version 1.
class DiscoverySettings {
    DiscoveryPlan plan{};
    struct Parameters {
        uint32_t timing[6]={1,16,16,16,110,0}, enabled[3]={1,0,0}, extensions[5]{};
        uint32_t election[2]{}, bssid[4]{}, metric[3]{}, channels[100]{};
        uint32_t primary[2]{}, sync[6]={1,1}, thresholds[5]{}, presence[2]={1,4};
        uint32_t electionParams[14]{}, secondary[2]{}, afTx[2]{}, rate[2]{};
    } values{};
    // Stage only the current candidate in 229. Confirm its parent via 134 and store the 155 root
    // separately.
    MacAddress advertised{};
#ifdef WA_EVENT_PROBE
    DiscoveryPlan::Selection proposed{};
#endif
    bool selected=false;
    enum class Refresh : uint8_t { None, Written, Paused, Mode };
    Refresh refresh=Refresh::None;
    bool schedule(const uint8_t *data,const Region &);
    uint32_t *entry(unsigned id);
    void resetTemplates(bool keepPsf=false);
    void advanceRefresh(unsigned id);
    void finishRefresh();
    void masters();
public:
    static unsigned size(unsigned id);
    bool address(const MacAddress &value);
    bool get(unsigned id,void *out,unsigned n);
    bool set(unsigned id,const void *data,unsigned n,const Region &,uint64_t now);
    bool payload(unsigned id,const uint8_t *bytes,unsigned n,const uint8_t *request=nullptr);
    // Control handoff ends this sync batch. Never carry a paused PSF into another batch.
    bool publish(DiscoveryPlan &out) {
        finishRefresh();
        if (out.generation==plan.generation) return false;
        out=plan;
        return true;
    }
    uint64_t generation() const { return plan.generation; }
    uint64_t session() const { return plan.session; }
    MacAddress local() const {
        MacAddress mac;
        __builtin_memcpy(mac.bytes,plan.air.local,6);
        return mac;
    }
    bool network(const uint8_t *address) const {
        return values.bssid[0] && !__builtin_memcmp(plan.air.bssid,address,6);
    }
    void touch() { ++plan.generation; }
    bool enabled() const { return plan.enabled; }
#ifdef WA_EVENT_PROBE
    bool elected() const { return selected; }
    bool unmatched() const;
#endif
    bool resumingPsf() const { return refresh==Refresh::Mode; }
    bool accepts(uint64_t session) const { return plan.enabled && plan.session==session; }
    bool configured() const {
        // 229 and 134 may precede enablement. Shutdown must clear them too.
        return plan.enabled || plan.psf.size || plan.once.size || plan.periodic.size ||
               advertised.valid() || selected;
    }
    void sleep();
};
}
