#pragma once

#include "native.hpp"

namespace wa::tahoe {

template <typename Port>
bool prepareRegistration(Port &port, NativeTrace &trace) {
    trace.step = "template";
    if (!port.prepare()) return false;
    trace.step = "pool";
    if (!port.createPool()) return false;
    trace.pool = 1;
    trace.step = "tx-queue";
    if (!port.createTx()) return false;
    trace.queues = 1;
    trace.step = "rx-queue";
    if (!port.createRx()) return false;
    trace.queues = 2;
    return true;
}

// Failed registration can still install partial records. Require confirmed deregistration and drained
// borrows before release. Never unwind as unpublished after Glue startup, BSD pairing or data traffic.
template <typename Port>
void registerInterface(Port &port, NativeTrace &trace) {
    trace.step = "infra-init";
    if (!port.init()) {
        port.abandon();
        return;
    }
    trace.infra = 1;
    trace.step = "infra-state";
    if (!port.pristine()) {
        trace.held = 1;
        return;
    }
    if (prepareRegistration(port, trace)) {
        trace.step = "register";
        trace.registration = port.install();
        if (trace.registration == 0) {
            trace.registered = 1;
            trace.step = "pair";
            trace.linked = port.linked();
            if (trace.linked) {
                trace.step = "complete";
                return;
            }
        }
        trace.removal = port.remove();
        if (trace.removal != 0) {
            trace.step = "deregister";
            trace.held = 1;
            return;
        }
        trace.deregistered = 1;
        if (!port.isDetached()) {
            trace.step = "unlink";
            trace.held = 1;
            return;
        }
        trace.unlinked = 1;
    }
    port.release();
    trace.released = 1;
}

} // namespace wa::tahoe
