#pragma once

#include "platform/pci.hpp"
#include <IOKit/pci/IOPCIDevice.h>

namespace wa::darwin {

// The sole device task owns BAR access. Interrupts, system callbacks and other tasks never access BARs
// directly.
class PciDevice final : public Pci {
    IOPCIDevice &dev;
    IOService &client;
    IOMemoryMap *bar = nullptr;
    volatile void *base = nullptr;
    uint64_t length = 0;

    bool valid(uint32_t offset) const;

public:
    PciDevice(IOPCIDevice &device, IOService &owner) : dev(device), client(owner) {}
    PciDevice(const PciDevice &) = delete;
    PciDevice &operator=(const PciDevice &) = delete;
    bool open() override;
    bool close() override;
    uint32_t identity() override;
    bool active() override;
    bool powered() override;
    uint16_t command() override;
    void memory(bool enabled) override;
    uint64_t mapBar0() override;
    void unmap() override;
    bool read32(uint32_t offset, uint32_t &value) override;
    bool write32(uint32_t offset, uint32_t value) override;
    void sleepMs(unsigned ms) override;
#ifdef WA_EVENT_PROBE
    uint64_t uptimeUs() const override;
#endif
    int messageInterrupt() override;
    bool checkDma32() override;
};

} // namespace wa::darwin
