#pragma once

#include <stdint.h>
#include "bridge/passive.hpp"
#include "bridge/description.hpp"

class IOService;
class IOWorkLoop;
class OSObject;
namespace wa { struct Radio; }

namespace wa::tahoe {

// Never create, destroy or wait for system objects on the control queue. Retain service and controller
// dependencies first. Unwind unpublished interfaces on partial registration failure. Preserve unsigned
// IOReturn bits.
struct NativeTrace {
    const char *step = "not-run";
    uint32_t layout = 0, queue = 0, capture = 0, controller = 0, gate = 0, gateChecks = 0;
    uint32_t infra = 0, pool = 0, queues = 0, registered = 0, linked = 0;
    uint32_t deregistered = 0, unlinked = 0, released = 0, held = 0;
    uint32_t pair = 0, registration = UINT32_MAX, removal = UINT32_MAX;
};

struct Native {
    NativeTrace trace{};
    IOWorkLoop *loop = nullptr;
    IOService *controller = nullptr;
    IOService *infra = nullptr, *bsd = nullptr;
    OSObject *pool = nullptr, *tx = nullptr, *rx = nullptr;

    IOWorkLoop *workLoop() const { return __atomic_load_n(&loop, __ATOMIC_ACQUIRE); }
    void run(IOService &owner, const uint8_t (&address)[6], const RadioDescription &info);
    void launch(IOService &owner, wa::Radio &radio);
};

} // namespace wa::tahoe
