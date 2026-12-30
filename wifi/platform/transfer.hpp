#pragma once

#include <stdint.h>
#include "interrupt.hpp"

namespace wa {

// Pages occupied by this transfer only. io belongs to device address space and cannot be inferred from cpu.
struct DmaPage {
    uint8_t *cpu;
    uint32_t io;
};

class Transfer {
public:
    static constexpr unsigned pageBytes = 4096;
    // Pair every reserve with release, even on failure, to reclaim partial mappings.
    virtual bool reserve(unsigned pages) = 0;
    virtual DmaPage page(unsigned index) const = 0;
    virtual bool release() = 0;
    virtual void master(bool enable) = 0;
    virtual bool drained() = 0;
    virtual bool bind(int index) = 0;
    virtual uint32_t interrupts() const = 0;
    virtual InterruptGate &interruptGate() = 0;
    virtual bool unbind() = 0;
    virtual void delayUs(unsigned us) = 0;

protected:
    ~Transfer() = default;
};

} // namespace wa
