#pragma once

#include "gate.hpp"
#include "menu.hpp"
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/thread_call.h>

namespace wa::tahoe {

// Native pairing, command gate and sleep acknowledgment share this interface's lifetime.
template <class Child, class Front>
struct EndpointBase {
    Child &derived() { return static_cast<Child &>(*this); }
    IO80211Controller *controller = nullptr;
    IO80211InfraProtocol *infra = nullptr;
    IOService *owner = nullptr;
    IO80211WorkQueue *queue = nullptr;
    void *gate = nullptr;
    IO80211PostOffice *office = nullptr;
    GateRun run = nullptr;
    Front menu{};

    thread_call_t device = nullptr, notification = nullptr;
    IONotifier *sleepObserver = nullptr;
    IOLock *lock = nullptr;
    // Access these three fields under lock. Never enter the gate, send messages or access devices while
    // locked.
    bool inHardware = false;
    void *pendingSleep = nullptr;
    bool deferred = false;
    uint32_t sleepEpoch = 0;
    bool closing = false, stopping = false, available = false, powered = true, routed = false;
    uint32_t link = 0, code = 0, queries = 0, channels = 0, wrongGate = 0, unhandled = 0;
    uint32_t seen[7]{};

    bool closed() const { return __atomic_load_n(&closing, __ATOMIC_ACQUIRE); }
    bool stopped() const { return __atomic_load_n(&stopping, __ATOMIC_ACQUIRE); }
    uint32_t epoch() const { return __atomic_load_n(&sleepEpoch, __ATOMIC_ACQUIRE); }
    bool awake() const { return !(epoch() & 1) && !closed(); }
    bool open() const { return __atomic_load_n(&available, __ATOMIC_ACQUIRE) && awake(); }
    bool commands() const { return __atomic_load_n(&routed, __ATOMIC_ACQUIRE) && awake(); }
    bool enabled() const { return __atomic_load_n(&powered, __ATOMIC_ACQUIRE) && !closed(); }
    void update() {
        derived().schedule();
    }
    void mark(uint32_t stage, IOReturn status = kIOReturnSuccess) {
        __atomic_store_n(&code, static_cast<uint32_t>(status), __ATOMIC_RELEASE);
        __atomic_store_n(&link, stage, __ATOMIC_RELEASE);
        update();
    }
    void shutdown() {
        __atomic_store_n(&closing, true, __ATOMIC_RELEASE);
        derived().interrupt();
        update();
    }
    // Stop borrowing the gate and submitting mail on base stop. No live unload here. Retain objects and
    // task storage.
    void seal() {
        __atomic_store_n(&stopping, true, __ATOMIC_RELEASE);
        shutdown();
    }
    bool gated() {
        if (queue && queue->inGate()) return true;
        __atomic_fetch_add(&wrongGate, 1u, __ATOMIC_RELAXED);
        update();
        return false;
    }
    void query(bool channel = false) {
        const bool first = !__atomic_fetch_add(&queries, 1u, __ATOMIC_RELAXED);
        const bool firstList = channel && !__atomic_fetch_add(&channels, 1u, __ATOMIC_RELAXED);
        if ((first || firstList) && open()) update();
    }
    void unsupported(unsigned id) {
        // Number all 199 pure virtual requests in declaration order for the pinned target. Record methods
        // only.
        if (id >= 199) return;
        derived().observeSlot(id);
        __atomic_fetch_add(&unhandled, 1u, __ATOMIC_RELAXED);
        const uint32_t bit = 1u << (id % 32);
        if (!(__atomic_fetch_or(&seen[id / 32], bit, __ATOMIC_RELAXED) & bit) && open()) update();
    }
    bool current() const {
        return !stopped() && controller && infra && !owner->isInactive() && !controller->isInactive() &&
               !infra->isInactive() && controller->getPrimarySkywalkInterface() == infra;
    }

    static IOReturn powerNotice(void *context, void *, UInt32 message, IOService *,
                               void *argument, vm_size_t length) {
        auto &self = *static_cast<Child *>(context);
        if (message == kIOMessageSystemWillPowerOff || message == kIOMessageSystemWillRestart) {
            self.shutdown();
            return kIOReturnSuccess;
        }
        const bool sleep = message == kIOMessageSystemWillSleep;
        if (!sleep && message != kIOMessageSystemHasPoweredOn &&
            message != kIOMessageSystemWillNotSleep) return kIOReturnUnsupported;
        // Separate sleep from device removal. Recheck PCI, DMA and firmware on wake.
        IOLockLock(self.lock);
        const auto before = self.epoch();
        const bool changed = bool(before & 1) != sleep;
        if (changed) {
            __atomic_store_n(&self.sleepEpoch, before + 1, __ATOMIC_RELEASE);
            if (sleep) self.interrupt();
        }
        if (sleep && self.inHardware && !self.deferred && argument &&
            length == sizeof(IOPowerStateChangeNotification)) {
            auto &note = *static_cast<IOPowerStateChangeNotification *>(argument);
            self.pendingSleep = note.powerRef;
            self.deferred = true;
            note.returnValue = 15000000; // Microseconds. Delay acknowledgment only while a device transaction is pending.
        }
        IOLockUnlock(self.lock);
        if (changed) self.update();
        return kIOReturnSuccess;
    }

    void leaveHardware() {
        IOLockLock(lock);
        inHardware = false;
        const bool ack = deferred;
        auto *token = pendingSleep;
        deferred = false;
        pendingSleep = nullptr;
        IOLockUnlock(lock);
        if (ack) acknowledgeSleepWakeNotification(token);
    }

    enum class Action { Take, Give, Notify, Pair, Unpair, Exchange, Address, Arp };
    struct Call {
        Child *self;
        Action op;
        void *value;
        bool ran, invoked = false;
        IOReturn result = kIOReturnError;
    };
    static IOReturn invoke(OSObject *owner, void *ctx, void *, void *, void *) {
        if (!ctx) return kIOReturnBadArgument;
        auto &c = *static_cast<Call *>(ctx);
        auto &e = *c.self;
        if (c.invoked || e.stopped() || owner != e.controller || !e.queue->inGate() || e.queue->onThread()) {
            c.result = kIOReturnNotPermitted;
            return kIOReturnNotPermitted;
        }
        c.invoked = true;
        c.result = e.handle(c);
        return kIOReturnSuccess;
    }
    IOReturn sync(Action op, void *value = nullptr, bool ran = false) {
        if (stopped() || !queue || queue->inGate() || queue->onThread() || !gate || !run)
            return kIOReturnNotPermitted;
        Call c{&derived(), op, value, ran};
        const auto status = run(gate, controller, invoke, &c, nullptr, nullptr, nullptr);
        if (status || !c.invoked || queue->inGate()) return kIOReturnError;
        return c.result;
    }
    IOReturn handle(Call &c) {
        if (c.op == Action::Pair || c.op == Action::Unpair) {
            auto net = static_cast<ifnet_t>(c.value);
            if (!net || !current() || infra->getController() != controller ||
                !infra->mExpansionData || !infra->mExpansionData2 ||
                !infra->mExpansionData->fRegistrationInfo || !infra->mExpansionData2->fRegistrationInfo)
                return kIOReturnNotReady;
            if (c.op == Action::Pair) {
                if (infra->getBSDInterface() || closed()) return kIOReturnBusy;
                auto result = infra->prepareBSDInterface(net, 0);
                if (result || infra->getBSDInterface() != net) {
                    if (infra->getBSDInterface() == net) infra->finalizeBSDInterface(net, 0);
                    return result ? result : kIOReturnError;
                }
                menu.trace.paired = 1;
                return kIOReturnSuccess;
            }
            if (infra->getBSDInterface() != net) return kIOReturnBadArgument;
            menu.close();
            menu.trace.paired = 0;
            infra->finalizeBSDInterface(net, 0);
            return infra->getBSDInterface() ? kIOReturnBusy : kIOReturnSuccess;
        }
        return derived().process(c);
    }

    bool bind(IOService &root, IO80211Controller &parent, IO80211InfraProtocol &net, GateRun entry) {
        owner = &root;
        controller = &parent;
        infra = &net;
        queue = parent.getWorkQueue();
        gate = parent.getIO80211CommandGate();
        office = controller->IO80211Controller::getPostOffice();
        run = entry;
        if (!queue || !gate || !office || !run) return false;
        lock = IOLockAlloc();
        return lock != nullptr;
    }
};
} // namespace wa::tahoe
