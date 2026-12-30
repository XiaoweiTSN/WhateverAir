#include "boot.hpp"
#include "firmware.hpp"
#include "passive.hpp"
#include "registers.hpp"

namespace wa::mt792x {
using rom::Command;

bool Firmware::fail(const char *result) {
    t.result = result;
    return false;
}

bool Firmware::poll(uint32_t address, uint32_t mask, uint32_t value, unsigned limit) {
    for (unsigned n = 0; n <= limit; ++n) {
        uint32_t actual;
        if (!bus.read(address, actual)) return false;
        if ((actual & mask) == value) return true;
        if (n < limit) bus.sleepMs(1);
    }
    return false;
}

bool Firmware::change(uint32_t address, uint32_t clear, uint32_t set) {
    uint32_t old;
    return bus.read(address, old) && bus.write(address, (old & ~clear) | set);
}

bool Firmware::hostOwn() {
    uint32_t state;
    if (!bus.read(reg::power, state)) return false;
    if (!(state & reg::sync)) return true;
    return bus.write(reg::power, reg::host) && poll(reg::power, reg::sync, 0, 100);
}

bool Firmware::resetRadio() {
    if (!hostOwn() || !bus.window(reg::resetPage)) return false;
    uint32_t control;
    if (!bus.read(reg::reset, control)) return false;
    // Attempt reset release even on unconfirmed write if window ownership remains verifiable.
    resetHeld = true;
    const bool asserted = bus.write(reg::reset, control & ~reg::resetBit);
    uint32_t sample;
    const bool flushed = bus.read(reg::reset, sample);
    bus.sleepMs(50);
    // Confirm reset release before WFDMA access. Tolerate one transient I/O failure while reporting it.
    bool recovered = false;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        if (change(reg::reset, 0, reg::resetBit) &&
            poll(reg::reset, reg::resetBit, reg::resetBit, 0)) {
            resetHeld = false;
            recovered = attempt != 0;
            break;
        }
    }
    if (resetHeld || !poll(reg::reset, reg::initDone, reg::initDone, 2000)) return false;
    bus.sleepMs(50);
    return asserted && flushed && !recovered && hostOwn();
}

bool Firmware::stopped() {
    return change(reg::dma, reg::dmaDisable, 0) && poll(reg::dma, reg::active, 0, 100);
}

bool Firmware::resetDma() {
    return change(reg::cfgExtra, reg::scheduler, 0) &&
           change(reg::schedulerCtrl, 0, reg::bypass) &&
           change(reg::dmaReset, reg::dmaLogic, 0) &&
           change(reg::dmaReset, 0, reg::dmaLogic) &&
           poll(reg::dma, reg::active, 0, 10);
}

bool Firmware::prefetch() {
    // MT7922 leaves RX1 unused. Preserve required spacing between TX16/17 and the first seven queues.
    constexpr unsigned rx[] = {0, 2, 3, 4, 5};
    for (unsigned i = 0; i < 5; ++i)
        if (!bus.write(reg::rxPrefetch + 4 * rx[i], ((i * 0x40) << 16) | 4)) return false;
    for (unsigned i = 0; i < 7; ++i)
        if (!bus.write(reg::txPrefetch + 4 * i, ((0x140 + i * 0x40) << 16) | 4)) return false;
    return bus.write(reg::txPrefetch + 4 * 16, 0x03400004) &&
           bus.write(reg::txPrefetch + 4 * 17, 0x03800004) &&
           bus.write(reg::resetTx, UINT32_MAX) && bus.write(reg::delay, 0) &&
           change(reg::dma, reg::extended, reg::dmaOptions) &&
           poll(reg::dma, reg::active | reg::extended | reg::dmaOptions, reg::dmaOptions, 0);
}

bool Firmware::firmwareState(uint32_t &out) {
    uint32_t value;
    if (!bus.read(reg::firmwareStatus, value)) return false;
    out = value & reg::firmwareMask;
    return true;
}

bool Firmware::romState(uint32_t &out) {
    // Two known ROM values follow reset. Exclude an already-running N9.
    return firmwareState(out) && (out == 0 || out == reg::romReady);
}

bool Firmware::confirmResetRom() {
    // N9 may already be ready at startup. Require stable consecutive ROM reads after this WFSYS
    // initialization before DMA programming. Stop on device loss. Transient zero alone cannot prove reset.
    uint32_t previous = UINT32_MAX;
    for (unsigned i = 0; i <= 100; ++i) {
        uint32_t state;
        if (!firmwareState(state)) return false;
#ifdef WA_EVENT_PROBE
        e.probe.resetState = state;
#endif
        if ((state == 0 || state == reg::romReady) && state == previous) {
            if (!poll(reg::power, reg::sync, 0, 0) || !io.drained()) return false;
#ifdef WA_EVENT_PROBE
            e.probe.checkedUs = bus.elapsedUs();
#endif
            return true;
        }
        previous = state;
        if (i != 100) bus.sleepMs(1);
    }
    return false;
}

bool Firmware::prepare() {
    t.step = "pages";
    reserved = true;
    if (!rings.allocate()) return false;
    if (!io.drained() || !poll(reg::power, reg::sync, 0, 0)) return fail("not-idle");
    t.step = "reset";
    if (!rings.mask()) return fail("initial-mask");
    touched = true;
#ifdef WA_EVENT_PROBE
    e.probe.resetUs = bus.elapsedUs();
#endif
    if (!resetRadio()) return fail("wfsys-init");
#ifdef WA_EVENT_PROBE
    e.probe.resetDoneUs = bus.elapsedUs();
#endif
    if (e.requireRomCheck && !confirmResetRom()) return fail("reset-rom");
    // Linux 0c2bc7e77f8a drivers/net/wireless/mediatek/mt76/{mt7921/pci.c,mt792x_dma.c}.
    // After WFSYS reset disable TX/RX, wait for EN and BUSY to clear, then reset DMA logic and replace
    // rings.
    if (!rings.mask() || !stopped()) return fail("wfdma-stop");
    if (!resetDma()) return fail("wfdma-init");
    t.step = "rings";
    programmed = true;
    if (!rings.program()) return false;
    if (!prefetch()) return fail("dma-options");
    if (!rings.ready()) return false;
    t.step = "master";
    mastering = true;
    if (!bus.master(io, true)) return fail("master-enable");
#ifdef WA_EVENT_PROBE
    e.probe.masterUs = bus.elapsedUs();
#endif
    binding = true;
    if (!io.bind(e.msi)) return fail("msi-bind");
    if (!change(reg::dma, 0, reg::dmaEnable) ||
        !poll(reg::dma, reg::extended | reg::dmaEnable, reg::dmaEnable, 0)) return fail("dma-enable");
#ifdef WA_EVENT_PROBE
    e.probe.dmaUs = bus.elapsedUs();
#endif
    if (!change(reg::dummy, 0, reg::reinit)) return fail("dma-enable");
    if (!rings.kick()) return false;
    t.step = "rom";
    if (!bus.window(reg::topPage) || !bus.write(reg::lpcr, reg::driverOwn) ||
        !poll(reg::lpcr, reg::firmwareOwn, 0, 500)) return fail("driver-own");
    if (!bus.read(reg::pm, originalPm)) return fail("pcie-pm");
    pmChanged = true;
    if (!bus.write(reg::pm, originalPm | reg::disableL0s) ||
        !bus.write(reg::mode, 0)) return fail("normal-mode");
    bus.sleepMs(20);
    if (!romState(t.before)) return fail("rom-state");
#ifdef WA_EVENT_PROBE
    e.probe.romUs = bus.elapsedUs();
#endif
    return rings.arm();
}

bool Firmware::reply(const rom::Request &request) {
    if (!rings.send(request)) return false;
    return !t.status || fail("command-status");
}

bool Firmware::section(const rom::Images &fw, unsigned index) {
    const auto &r = fw.regions[index];
    const bool ram = index != 0;
    t.step = ram ? "ram-region" : "patch-region";
    if (!reply({ram ? Command::Download : Command::Patch, {r.address, r.length, r.mode}}))
        return false;
    t.step = ram ? "ram-data" : "patch-data";
    if (!rings.scatter((ram ? fw.ram : fw.patch) + r.offset, r.length,
                       ram ? t.ramBlocks : t.patchBlocks)) return false;
    ++t.sections;
    return true;
}

bool Firmware::releasePatch() {
    t.step = "patch-release";
    if (!rings.send({Command::Semaphore, {0}})) return false;
    if (t.status != 3) return fail("release-status");
    t.released = 1;
    return true;
}

bool Firmware::patch(const rom::Images &fw) {
    t.step = "patch-acquire";
    for (unsigned attempt = 0; attempt < 5; ++attempt) {
        ++t.attempts;
        if (!rings.send({Command::Semaphore, {1}})) return false;
        t.semaphore = t.status;
        if (!attempt && !rings.proof()) {
            // Wi-Fi patch download ownership confirmed. Retry release only over reliable transport.
            if (t.semaphore == 2 && rings.mask()) unwindPatch();
            return false;
        }
        if (t.semaphore == 1) return true;
        if (t.semaphore == 2) break;
        if (t.semaphore != 0) return fail("semaphore-status");
        if (attempt < 4) bus.sleepMs(100);
    }
    if (t.semaphore != 2) return fail("semaphore-busy");
    if (!section(fw, 0)) {
        if (t.status != 0 && t.status != UINT32_MAX && t.replies == t.sequence)
            unwindPatch();
        return false;
    }
    t.step = "patch-finish";
    if (!reply({Command::Finish, {0}})) {
        if (t.replies == t.sequence) unwindPatch();
        return false;
    }
    return releasePatch();
}

void Firmware::unwindPatch() {
    // Preserve the first protocol error. Stop transmission on command timeout, DMA loss or unmatched
    // replies.
    const auto first = t;
    if (releasePatch()) {
        t = first;
        t.released = 1;
    }
}

bool Firmware::download(const rom::Images &fw) {
    if (!patch(fw)) return false;
    for (unsigned region = 1; region < 6; ++region)
        if (!section(fw, region)) return false;
    t.step = "start";
    if (!reply({Command::Start, {1, fw.entry}})) return false;
    t.startAck = t.sequence;
    t.step = "n9";
    bool previous = false;
    for (unsigned i = 0; i <= 1500; ++i) {
        if (!firmwareState(t.ready)) return fail("n9-read");
        const bool now = (t.ready & reg::n9Ready) == reg::n9Ready;
        if (now && previous) {
#ifdef WA_EVENT_PROBE
            e.probe.readyUs = bus.elapsedUs();
#endif
            t.step = "nic";
            if (!hostOwn()) return fail("nic-owner");
            return rings.send({Command::Capability, {}});
        }
        previous = now;
        if (i != 1500) bus.sleepMs(1);
    }
    return fail("n9-timeout");
}

bool Firmware::drain() {
    bool previous = false;
    for (unsigned i = 0; i <= 100; ++i) {
        const bool now = io.drained();
        if (now && previous) return true;
        previous = now;
        if (i != 100) bus.sleepMs(1);
    }
    return false;
}

void Firmware::finish() {
    auto &errors = e.rollback;
    if (resetHeld) {
        errors |= ResetUnconfirmed;
        // Unconfirmed reset release bars further access to this domain. Keep resources in isolation.
        e.quarantined = true;
        return;
    }
    if (touched && !rings.mask()) errors |= InterruptUnconfirmed;
    if (binding) {
        if (!io.unbind()) errors |= InterruptUnconfirmed;
        if (!t.irqs) t.irqs = io.interrupts();
    }
    // Stop the device before disabling bus mastering. Attempt disablement even with unreadable status.
    if (touched && !stopped()) errors |= EngineUnconfirmed;
    if (mastering) {
        if (!bus.master(io, false)) errors |= MasterUnconfirmed;
        if (!drain()) errors |= PendingUnconfirmed;
    }
    const auto unsafe = EngineUnconfirmed | MasterUnconfirmed | PendingUnconfirmed;
    if (touched && !(errors & unsafe)) {
        // Reset only when idle. Unmap only after confirming reset left queues disabled.
        if (!resetDma() || !resetRadio() || !romState(t.after)) errors |= ResetUnconfirmed;
        if (resetHeld) {
            e.quarantined = true;
            return;
        }
        if (!rings.mask() || !bus.write(reg::interruptStatus, UINT32_MAX))
            errors |= InterruptUnconfirmed;
        if (!poll(reg::dma, reg::active, 0, 100)) errors |= EngineUnconfirmed;
        if (programmed && !(errors & EngineUnconfirmed) && !rings.clear())
            errors |= RingUnconfirmed;
        if (pmChanged && (!change(reg::pm, reg::disableL0s, originalPm & reg::disableL0s) ||
            !poll(reg::pm, reg::disableL0s, originalPm & reg::disableL0s, 0)))
            errors |= PowerPolicyUnconfirmed;
        if (mastering && !drain()) errors |= PendingUnconfirmed;
    }
    if (programmed && !(errors & (unsafe | RingUnconfirmed))) t.stopped = 1;
    if ((programmed && !t.stopped) || (binding && (errors & InterruptUnconfirmed))) {
        e.quarantined = true;
        return;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (reserved) {
        if (io.release()) t.unmapped = 1;
        else {
            errors |= MappingUnconfirmed;
            e.quarantined = true;
        }
    }
}

bool Firmware::start(const rom::Images &fw, bool data) {
    t.step = "images";
    if (!rom::valid(fw)) return fail("invalid-images");
    if (data) rings.enableData();
    return prepare() && download(fw);
}

void Firmware::stop(bool ok) {
    if (!ok && mastering) {
        // Collect only status bits and indices before masking and resetting. Exclude DMA addresses and raw
        // frames.
        uint32_t value;
        if (bus.read(reg::interruptStatus, value))
            t.pendingIrq = value & (reg::events | reg::commandDone | reg::scatterDone);
        if (bus.read(reg::dma, value)) t.engine = value & reg::active;
        if (bus.read(reg::rx + 12, value)) t.rx0Index = value & 0xffff;
        if (bus.read(reg::rx + 4 * 16 + 12, value)) t.rx4Index = value & 0xffff;
        firmwareState(t.failedState);
    }
    finish();
    if (ok) {
        t.step = e.rollback ? "shutdown" : "complete";
        t.result = e.rollback ? "shutdown-failed" : "ok";
    }
}

bool Firmware::run(const rom::Images &fw, ScanTrace *scan, ScanOutput *sink) {
    const bool ok = start(fw, false) && (!scan || runtime::listen(bus, rings, t, *scan, sink));
    stop(ok);
    return ok;
}

bool Boot::run(Lease &access, Evidence &result) {
    if (trace.pages || trace.sequence) return false;
    return Firmware(access, io, trace, result, address).run(images, scan, output);
}

} // namespace wa::mt792x
