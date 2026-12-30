#pragma once

namespace wa::tahoe {

// Publish only after both queues register and Endpoint is ready. The host model shares this sequence. In
// 25G332 attach establishes IOService hierarchy and start sets the Skywalk controller.
inline bool publishInterface(IOService &owner, WhateverAirController &parent,
                             WhateverAirInfra &net, IOService *&bsd) {
    auto &e = parent.endpoint;
    const auto writable = [&] {
        return !owner.isInactive() && !e.queue->inGate() && !e.queue->onThread();
    };
    const auto active = [&] {
        return !e.closed() && !e.stopped() && !parent.isInactive() && !net.isInactive();
    };
    const auto stage = [&](const char *name) {
        if (!active() || !writable()) return false;
        owner.setProperty("WAPublishStep", name);
        return active() && writable();
    };
    const auto fail = [&](const char *name = nullptr) {
        // Startup and publication can synchronously trigger shutdown. Stop requests while retaining objects
        // still visible to the system.
        if (!active()) name = "closed";
        e.shutdown();
        if (name && writable()) owner.setProperty("WAPublishStep", name);
        return false;
    };
    const auto binding = [&](const char *key, bool required) {
        if (!active() || !writable()) return false;
        auto *controller = net.getController();
        const char *value = !controller ? "unbound" : controller == &parent ? "matched" : "foreign";
        owner.setProperty(key, value);
        return active() && writable() && (controller == &parent || (!required && !controller));
    };

    net.live = &e;
    if (!stage("attach") || !net.attach(&parent) || !active()) return fail();
    if (net.getProvider() != &parent) return fail("provider");
    if (net.getInterfaceRole() != 1) return fail("role");
    if (!binding("WAPublishBefore", false)) return fail("before-start");

    if (!stage("primary") || !parent.attachInterface(&net, &parent)) return fail();
    // attachInterface confirms object type only. Verify actual interface selection separately.
    if (!e.current()) return fail("primary-check");
    IONetworkInterface *link = nullptr;
    if (!stage("bsd-attach") || !parent.connect(&link) || !link) return fail();
    bsd = link;
    if (link->getController() != &parent) return fail("bsd-controller");

    if (!stage("infra-start") || !e.current()) return fail();
    __atomic_store_n(&e.routed, true, __ATOMIC_RELEASE);
    if (!net.start(&parent)) return fail();
    if (!binding("WAPublishAfter", true)) return fail("after-start");
    if (!e.current()) return fail("primary-started");
    if (net.getProvider() != &parent) return fail("provider-started");
    if (net.getInterfaceRole() != 1) return fail("role-started");
    if (net.getBSDInterface()) return fail("bsd-occupied");
    if (link->getController() != &parent) return fail("bsd-controller");

    if (!parent.disconnected()) return fail("carrier-down");
    if (!stage("bsd-publish")) return fail();
    if (!net.getProperty("IO80211InterfaceRole") &&
        !net.setProperty("IO80211InterfaceRole", "Infrastructure")) return fail("role-property");
    if (e.closed() || !e.current()) return fail();
    link->registerService();
    if (!stage("controller-publish") || !e.current()) return fail();
    parent.registerService();
    if (!stage("submitted")) return fail();
    e.update();
    return true;
}

} // namespace wa::tahoe
