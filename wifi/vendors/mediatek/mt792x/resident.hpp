#pragma once

#include "claim.hpp"
#include "firmware.hpp"

namespace wa::mt792x {

// One device task owns each instance from PCI takeover to full stop. Recreate on wake without reusing DMA
// descriptors, command sequences or interrupt references.
class Resident final : private Stage {
public:
    BootTrace boot{};
    AdapterAddress address{};
private:
    Claim lease;
    Transfer &transfer;
    Firmware fw;
    bool attempted = false, started = false, closed = false;
    const rom::Images &images;
    bool run(Lease &, Evidence &) override {
        started = true;
        return fw.start(images, true) && address.valid() && boot.msiProven &&
               (boot.bands & 1) && boot.streams == 2;
    }

public:
    Resident(Pci &pci, Transfer &io, const rom::Images &files)
        : lease(pci), transfer(io), fw(lease, io, boot, lease.evidence, address), images(files) {}
    Resident(const Resident &) = delete;
    const Evidence &result() const { return lease.evidence; }
    bool live() const { return started && !closed && result().failure == Failure::None; }
    bool start(Origin origin) {
        if (attempted || closed) return false;
        attempted = true;
        lease.evidence.failure = lease.run(this, origin);
        if (!live()) {
            stop(false);
            return false;
        }
        boot.step = "online";
        return true;
    }
    Lease &bus() { return lease; }
    void delayUs(unsigned us) { transfer.delayUs(us); }
    rom::Rings &queues() { return fw.queues(); }
    bool stop(bool healthy) {
        if (!closed) {
            closed = true;
            if (started) fw.stop(healthy);
            if (attempted) lease.finish();
        }
        const auto &e = result();
        return !e.rollback && !e.quarantined && (!e.opened || e.released) &&
               (!boot.msiProven || (boot.stopped && boot.unmapped));
    }
};

} // namespace wa::mt792x
