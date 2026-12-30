#include "interrupt.hpp"
#include "registers.hpp"

namespace wa::mt792x {
bool Interrupts::mask(uint32_t value) {
    auto &bus=device.bus();
    uint32_t actual;
    if (!bus.write(reg::interruptMask,value) || !bus.read(reg::interruptMask,actual) ||
        actual!=value) return fail("runtime-irq-mask");
    masked=!value;
    return true;
}

bool Interrupts::status(uint32_t &bits) {
    if (!device.bus().read(reg::interruptStatus,bits) || bits==UINT32_MAX)
        return fail("runtime-irq-read");
    bits&=reg::runtimeEvents;
    trace.causes|=bits;
    return true;
}

bool Interrupts::start(Signal signal) {
    if (trace.active || !device.live() || !device.boot.msiProven) return false;
    base=observed=io.interrupts();
    if (!io.interruptGate().open(signal)) return fail("runtime-irq-bind");
    trace.active=1;
    uint32_t actual;
    if (!device.bus().write(reg::interruptPcie,0xff) ||
        !device.bus().read(reg::interruptPcie,actual) || !(actual&1))
        return fail("runtime-irq-pcie");
    // Drain existing events on the first pass. end then enables the device mask.
    return true;
}

bool Interrupts::stop() {
    if (!trace.active) return true;
    auto &gate=io.interruptGate();
    gate.close();
    const bool ok=device.queues().mask();
    // Callbacks borrow no BAR, DMA pages or task locks. Retain the target until all active callbacks
    // return.
    while (!gate.quiet()) io.delayUs(1);
    trace.edges=io.interrupts()-base;
    trace.active=0;
    return ok;
}

bool Interrupts::begin() {
    if (!trace.active) return true;
    if (!masked && !mask(0)) return false;
    const auto count=io.interrupts();
    signalled=count!=observed;
    observed=count;
    trace.edges=count-base;
    ++trace.serviced;
    uint32_t bits;
    if (!status(bits)) return false;
    if (bits && !device.bus().write(reg::interruptStatus,bits)) return fail("runtime-irq-ack");
    notified=signalled && bits;
    recheck=false;
    if (signalled && !bits) ++trace.spurious;
    return true;
}

bool Interrupts::end(bool moreRx,bool progress,bool blocked,bool network) {
    if (!trace.active) return true;
    if (progress) {
        ++trace.work;
        if (!signalled && !continuation) ++trace.withoutEdge;
    }
    // RX tails may stay ready until the system accepts link-up. Await publication retry or control work
    // without repeatedly waking for one blocked descriptor.
    if (blocked) {
        continuation=false;
        return true;
    }
    if (moreRx) {
        ++trace.budget;
        continuation=true;
        return true;
    }
    // Unmask and read back. Check latched status then DMA tails and resume on progress. If status repeats
    // without descriptors, retain timed recovery to avoid spinning.
    uint32_t bits;
    if (!mask(reg::runtimeEvents) || !status(bits)) return false;
    // While awaiting PM0, avoid repeated wakeups on one deferred RX2 item. Recheck RX0/RX4 normally.
    continuation=device.queues().pendingRx(network) || (bits && (progress || !continuation));
    if (continuation) ++trace.again;
    // RX causes without progress may precede descriptor visibility. Keep interrupts enabled and recheck
    // once per fresh edge batch. Never reschedule absent edges, empty causes or blocked delivery.
    else if (notified && !progress) recheck=true;
    return true;
}
}
