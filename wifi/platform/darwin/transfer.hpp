#pragma once

#include "platform/transfer.hpp"
#include <IOKit/pci/IOPCIDevice.h>

namespace wa::darwin {

struct Mapping;

// Interrupts reference only service counters and the signal entry. Retain all pages if safe exit fails.
struct TransferState {
    Mapping *maps;
    uint32_t count;
    uint32_t irqs;
    int source;
    bool bound;
    bool enabled;
    InterruptGate gate{};
};

class DmaTransfer final : public Transfer {
    IOPCIDevice &dev;
    IOService &client;
    TransferState &state;
public:
    DmaTransfer(IOPCIDevice &device, IOService &owner, TransferState &storage)
        : dev(device), client(owner), state(storage) {}
    DmaTransfer(const DmaTransfer &) = delete;
    DmaTransfer &operator=(const DmaTransfer &) = delete;
    bool reserve(unsigned pages) override;
    DmaPage page(unsigned index) const override;
    bool release() override;
    void master(bool enable) override;
    bool drained() override;
    bool bind(int index) override;
    uint32_t interrupts() const override;
    InterruptGate &interruptGate() override { return state.gate; }
    bool unbind() override;
    void delayUs(unsigned us) override;
};

} // namespace wa::darwin
