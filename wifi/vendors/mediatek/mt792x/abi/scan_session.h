#pragma once

#include <stddef.h>
#include <stdint.h>

// The driver owns opaque Rust storage exclusively. Serial, single-device cold-start checks only.
extern "C" uint8_t wa_scan_step(void *state, size_t length, uint8_t action, uint8_t tag);

namespace wa {
class ScanSession final {
    alignas(8) unsigned char storage[512];
    enum Action : uint8_t { Init, Begin, Accept, Complete, Cancel, Release, Stop };
    enum Result : uint8_t { Rejected, Applied, Busy };
    const bool initialized;
    uint8_t step(Action op, uint8_t tag) {
        return initialized ? wa_scan_step(storage, sizeof storage, op, tag) : Rejected;
    }
public:
    ScanSession() : initialized(wa_scan_step(storage, sizeof storage, Init, 0) == Applied) {}
    ScanSession(const ScanSession &) = delete;
    ScanSession &operator=(const ScanSession &) = delete;
    bool begin(uint8_t tag) { return step(Begin, tag) == Applied; }
    bool blocked(uint8_t next) { return step(Begin, next) == Busy; }
    bool accepts(uint8_t tag) { return step(Accept, tag) == Applied; }
    bool complete(uint8_t tag) { return step(Complete, tag) == Applied; }
    bool cancel(uint8_t tag) { return step(Cancel, tag) == Applied; }
    bool release(uint8_t tag) { return step(Release, tag) == Applied; }
    void stop() { step(Stop, 0); }
};
} // namespace wa
