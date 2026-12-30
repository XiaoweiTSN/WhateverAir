#pragma once

#include <stdint.h>

namespace wa {

// An interrupted scan requires separate backend confirmation of reset and resource recovery before
// takeover.
enum class ScanIssue : uint32_t { None, Timeout, Incomplete, Busy, Rejected, Delivery };

// Freeze channels at start. The requester may only set cancellation until completion. Bit zero denotes
// channel 1. Reject empty sets without widening explicit requests.
struct PassiveRequest {
    uint16_t channels = 0;
    bool stop = false;
    bool cancelled() const { return __atomic_load_n(&stop, __ATOMIC_ACQUIRE); }
    void cancel() { __atomic_store_n(&stop, true, __ATOMIC_RELEASE); }
};

// Serialized borrow of validated broadcasts belonging to this operation. Read synchronously without
// retaining pointers, waiting, calling the system or operating hardware. Final status does not imply RX
// queue release.
struct ScanOutput {
    virtual const PassiveRequest *request() const { return nullptr; }
    virtual void beacon(uint8_t tag, const uint8_t *frame, unsigned length,
                        uint8_t channel, int8_t signal) = 0;
    virtual void finish(uint8_t tag, bool cancelled) = 0;
protected:
    ~ScanOutput() = default;
};

} // namespace wa
