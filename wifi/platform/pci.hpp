#pragma once

#include <stdint.h>

namespace wa {

// One caller serializes mapping, page selection, access and teardown. End all borrows before close. Never
// reuse a previous register value after a failed read.
class Pci {
public:
    virtual bool open() = 0;
    virtual bool close() = 0;
    virtual uint32_t identity() = 0;
    virtual bool active() = 0;
    virtual bool powered() = 0;
    virtual uint16_t command() = 0;
    virtual void memory(bool enabled) = 0;
    virtual uint64_t mapBar0() = 0;
    virtual void unmap() = 0;
    virtual bool read32(uint32_t offset, uint32_t &value) = 0;
    virtual bool write32(uint32_t offset, uint32_t value) = 0;
    virtual void sleepMs(unsigned ms) = 0;
#ifdef WA_EVENT_PROBE
    virtual uint64_t uptimeUs() const = 0;
#endif
    virtual int messageInterrupt() = 0;
    // Verify address creation and release without exposing descriptors or starting transfers.
    virtual bool checkDma32() = 0;

protected:
    ~Pci() = default;
};

} // namespace wa
