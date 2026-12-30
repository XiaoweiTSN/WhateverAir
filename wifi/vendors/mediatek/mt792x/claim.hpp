#pragma once

#include "attach.hpp"

namespace wa::mt792x {

// Synchronous operation without locks that block interrupts or system callbacks. Interrupts cannot switch
// this transaction's L1 page.
class Claim final : public Lease {
    Pci &bus;
    uint16_t originalCommand = 0xffff;
    uint32_t originalSelector = 0;
    bool mapped = false;
    bool lostAccess = false;
    bool touchedOwnership = false;
    bool touchedWindow = false;
    bool masterOn = false;
    bool inStage = false;
    uint32_t selectedPage = 0;
    uint32_t previousPage = 0;
#ifdef WA_EVENT_PROBE
    uint64_t beginUs = 0;
    uint32_t elapsedUs() const override {
        const auto us=bus.uptimeUs()-beginUs;
        return us<UINT32_MAX ? uint32_t(us) : UINT32_MAX-1;
    }
#endif
    bool present();
    // Power state may change while awaiting ownership. Recheck identity, D0 and command before restoring
    // pages or writing across hardware sessions.
    bool accessible();
    bool correctWindow(uint32_t offset);
    bool read(uint32_t offset, uint32_t &value, ReadFault *fault = nullptr) override;
    bool write(uint32_t offset, uint32_t value) override;
    void sleepMs(unsigned ms) override { bus.sleepMs(ms); }

    bool master(Transfer &io, bool enable) override;
    bool window(uint32_t next) override;
    bool ownerIsHost();
    Failure acquire();
    Failure requestHost();
    Failure verifyIdle();
    Failure cycleOwner();
    bool restoreOwner();
    bool pageIs(uint32_t value);
    bool restoreWindow();
    Failure identify();

public:
    Evidence evidence;
    explicit Claim(Pci &b);
    Claim(const Claim &) = delete;

    Failure run(Stage *stage, Origin origin);
    void finish();
};

} // namespace wa::mt792x
