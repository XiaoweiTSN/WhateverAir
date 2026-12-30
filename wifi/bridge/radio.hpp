#pragma once
#include "runtime.hpp"
#include "description.hpp"
#ifdef WA_AWDL
#include "discovery_channel.hpp"
#endif

namespace wa {
// Construct state and counters before the abstract base so kernel builds avoid intermediate pure virtual
// tables during bulk zeroing.
struct RadioState {
private:
    Region effective;
    uint8_t regionalBands=0;
    RadioDescription info{};
public:
    // Store regional rules at construction and narrow in place at registration. Preserve backend,
    // coordinator and frontend references.
    const Region &region=effective;
    bool identify(RadioDescription next) {
        using D=RadioDescription;
        if (next.enabled.bands & ~(D::Ghz2|D::Ghz5)) return false;
        next.enabled.bands&=next.hardware.bands & regionalBands;
        if (!next.valid()) return false;
        if (info.identity.vendor) return info.same(next);
        info=next;
        constrain(effective);
        return true;
    }
    // After registration, apply the same hardware capabilities to current and queried regions.
    void constrain(Region &r) const {
        using D=RadioDescription;
        unsigned n=0;
        for (unsigned i=0;i<r.count;++i)
            if (D::bandOf(r.rules[i].primary)&info.enabled.bands) r.rules[n++]=r.rules[i];
        r.count=n;
        n=0;
        for (unsigned i=0;i<r.wideCount;++i) {
            const auto ch=r.wide[i];
            if (ch.widthMHz<=info.enabled.widthMHz && r.permits(ch)) r.wide[n++]=ch;
        }
        r.wideCount=n;
    }
    const RadioDescription &description() const { return info; }
    uint8_t address[6]{};
    bool blocked = false;
    SessionTrace metrics{};
#ifdef WA_AWDL
    DiscoveryChannel proximity;
#endif
    uint32_t publication = 0;
    explicit RadioState(const Region &r) : effective(r) {
        if (r.count>sizeof r.rules/sizeof *r.rules || r.wideCount>Region::maxWide) {
            effective.count=effective.wideCount=0;
            return;
        }
        for (unsigned i=0;i<r.count;++i) regionalBands|=RadioDescription::bandOf(r.rules[i].primary);
    }
    RadioState(const RadioState &)=delete;
protected:
    void commitRegion(const Region &next) { effective=next; }
};

// The device task owns control throughout service. Replace queues only after hardware quiesces.
struct Radio : RadioState {
    explicit Radio(const Region &r) : RadioState(r) {}
    virtual Runtime *boot(Host &listener) = 0;
    // Serialize on the device task. Update region in place on success and preserve it on failure.
    virtual bool updateRegion(const Region &next) = 0;
    virtual bool stop(Cause why) = 0;
    virtual void observe() = 0;
protected:
    ~Radio() = default;
};
}
