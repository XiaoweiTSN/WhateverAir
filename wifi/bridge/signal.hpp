#pragma once

namespace wa {
// Signal one serial device task. The caller may run in interrupt context.
struct Signal {
    void *context;
    void (*invoke)(void *);
};
}
