#include "claim.hpp"
#include "registers.hpp"

namespace wa::mt792x {
Claim::Claim(Pci &b) : bus(b), selectedPage(reg::page), previousPage(reg::page) {}

bool Claim::present() {
    return bus.active() && supportedPci(bus.identity());
}

bool Claim::accessible() {
    if (!lostAccess && present() && bus.powered()) {
        const uint16_t expected = originalCommand | 2 | (masterOn ? 4 : 0);
        // PCI may disable legacy INTx during MSI registration. Recheck each original command bit on exit.
        const uint16_t changed = bus.command() ^ expected;
        if (!changed || (inStage && changed == 0x400)) return true;
    }
    lostAccess = true;
    return false;
}

bool Claim::correctWindow(uint32_t offset) {
    if (!inStage || (offset >> 16) != 4) return true;
    if (offset == reg::reset) return selectedPage == reg::resetPage && pageIs(selectedPage);
    if (offset == reg::lpcr) return selectedPage == reg::topPage && pageIs(selectedPage);
    return false;
}

bool Claim::read(uint32_t offset, uint32_t &value, ReadFault *fault) {
    auto result = ReadFault::None;
    if (!correctWindow(offset) || !accessible() || !bus.read32(offset, value))
        result = ReadFault::Unavailable;
    else if (value == UINT32_MAX) result = ReadFault::AllOnes;
    else if (value == 0xdeadfeed) result = ReadFault::DeadFeed;
    else if (value == 0xdeadbeef) result = ReadFault::DeadBeef;
    if (fault) *fault = result;
    return result == ReadFault::None;
}

bool Claim::write(uint32_t offset, uint32_t value) {
    return correctWindow(offset) && accessible() && bus.write32(offset, value);
}

bool Claim::master(Transfer &io, bool enable) {
    if (enable) {
        uint32_t dma;
        if (masterOn || !ownerIsHost() || !read(reg::dma, dma) ||
            (dma & (reg::active | reg::extended)))
            return false;
    } else if (!present() || !bus.powered() || bus.command() == 0xffff) {
        return false;
    }
    io.master(enable);
    if (!present() || !bus.powered()) return false;
    const uint16_t actual = bus.command();
    if (actual == 0xffff) return false;
    masterOn = (actual & 4) != 0;
    if (masterOn != enable) return false;
    return !enable || accessible();
}

bool Claim::window(uint32_t next) {
    if (!inStage || (next != reg::resetPage && next != reg::topPage)) return false;
    uint32_t current;
    if (!ownerIsHost() || !read(reg::selector, current) ||
        (current & reg::mask) != selectedPage) return false;
    if (next == selectedPage) return true;
    previousPage = selectedPage;
    selectedPage = next;
    touchedWindow = true;
    if (!write(reg::selector, (current & ~reg::mask) | next) || !pageIs(next)) return false;
    previousPage = next;
    return true;
}

bool Claim::ownerIsHost() {
    uint32_t control;
    return read(reg::power, control) && !(control & reg::sync);
}

Failure Claim::acquire() {
    uint32_t control;
    if (!read(reg::power, control)) return Failure::Ownership;
    evidence.startedAsFirmware = (control & reg::sync) != 0;
#ifdef WA_EVENT_PROBE
    evidence.probe.owner = evidence.startedAsFirmware ? 1 : 2;
    evidence.probe.sampleUs = elapsedUs();
#endif
    if (!evidence.startedAsFirmware) return Failure::None;
    return requestHost();
}

Failure Claim::requestHost() {
    uint32_t control;
    // Follow mt792x_core.c polling budgets and allow PCIe to leave power saving after power-up.
    for (unsigned retry = 0; retry < 10; ++retry) {
        if (!accessible()) return Failure::Inactive;
        ++evidence.attempts;
        touchedOwnership = true;
        if (!write(reg::power, reg::host)) return Failure::Ownership;
        bus.sleepMs(3);
        for (unsigned wait = 0; wait < 50; ++wait) {
            ++evidence.polls;
            if (!read(reg::power, control)) return Failure::Ownership;
            if (!(control & reg::sync)) return Failure::None;
            if (wait != 49) bus.sleepMs(1);
        }
    }
    return Failure::Timeout;
}

bool Claim::restoreOwner() {
    // Timeout may hide late ownership transfer. Explicitly return ownership and verify with two consecutive
    // reads.
    for (unsigned retry = 0; retry < 2; ++retry) {
        if (!write(reg::power, reg::firmware)) return false;
        bool observed = false;
        for (unsigned wait = 0; wait < 50; ++wait) {
            bus.sleepMs(1);
            uint32_t value;
            if (!read(reg::power, value)) return false;
            if ((value & reg::sync) && observed) return true;
            observed = (value & reg::sync) != 0;
        }
    }
    return false;
}

bool Claim::pageIs(uint32_t value) {
    uint32_t actual;
    return read(reg::selector, actual) && (actual & reg::mask) == (value & reg::mask);
}

bool Claim::restoreWindow() {
    uint32_t current;
    if (!ownerIsHost() || !read(reg::selector, current)) return false;
    const uint32_t saved = originalSelector & reg::mask;
    // Restore only the page field set here. Preserve externally changed upper bits and unknown pages.
    if ((current & reg::mask) == saved) return true;
    if ((current & reg::mask) != selectedPage && (current & reg::mask) != previousPage)
        return false;
    return write(reg::selector, (current & ~reg::mask) | saved) && pageIs(saved);
}

Failure Claim::identify() {
    if (!read(reg::selector, originalSelector)) return Failure::Window;
    if ((originalSelector & reg::mask) != reg::page) {
        touchedWindow = true;
        const auto page = (originalSelector & ~reg::mask) | reg::page;
        if (!write(reg::selector, page)) return Failure::Window;
    }
    // Read back the selector before accessing the window to flush writes. Require matching samples.
    if (!pageIs(reg::page)) return Failure::Window;
    uint32_t id, revision, id2, revision2;
    if (!read(reg::chip, id) || !read(reg::revision, revision)) return Failure::ChipRead;
    evidence.chip = id & 0xffff;
    evidence.revision = revision & 0xff;
    if (evidence.chip != 0x7922) return Failure::ChipId;
    if (!ownerIsHost() || !pageIs(reg::page) ||
        !read(reg::chip, id2) || !read(reg::revision, revision2) ||
        id != id2 || revision != revision2) return Failure::Unstable;
    evidence.identified = true;
    return Failure::None;
}

Failure Claim::verifyIdle() {
    uint32_t dma;
    if (!ownerIsHost() || !read(reg::dma, dma)) return Failure::DmaState;
    evidence.dmaFlags = dma & reg::active;
    return evidence.dmaFlags ? Failure::DmaActive : Failure::None;
}

// Follow Linux 0c2bc7e77f8a drivers/net/wireless/mediatek/mt76/mt7921/pci.c ownership handoff order. On
// warm reboot return host-held windows and ownership before reacquiring. Subsequent reset stops old WFDMA.
Failure Claim::cycleOwner() {
    if (touchedWindow && !restoreWindow()) return Failure::Window;
    touchedWindow = false;
    touchedOwnership = true;
    if (!restoreOwner()) return Failure::Ownership;
#ifdef WA_EVENT_PROBE
    evidence.probe.giveUs = elapsedUs();
#endif
    auto result = requestHost();
    if (result != Failure::None) return result;
#ifdef WA_EVENT_PROBE
    evidence.probe.takeUs = elapsedUs();
#endif
    if (!pageIs(originalSelector)) return Failure::Window;
    result = identify();
    if (result != Failure::None) return result;
    return evidence.revision == 0x10 ? Failure::None : Failure::Unstable;
}

Failure Claim::run(Stage *stage, Origin origin) {
#ifdef WA_EVENT_PROBE
    beginUs = bus.uptimeUs();
#endif
    if (!bus.active()) return Failure::Inactive;
    if (!bus.open()) return Failure::Busy;
    evidence.opened = true;
    if (!supportedPci(bus.identity())) return Failure::Identity;
    if (!bus.powered()) return Failure::Power;
    originalCommand = bus.command();
    if (originalCommand == 0xffff) return Failure::Command;
    evidence.masterEnabled = (originalCommand & 4) != 0;
    evidence.msi = bus.messageInterrupt();
    if (!present() || !bus.powered()) return Failure::Inactive;
    evidence.dmaMapped = bus.checkDma32();
    if (evidence.msi < 0) return Failure::Msi;
    if (!evidence.dmaMapped) return Failure::Mapping;
    if (!present() || !bus.powered()) return Failure::Inactive;
    if (bus.command() != originalCommand) return Failure::Command;
    if (!(originalCommand & 2)) {
        evidence.memoryChanged = true;
        bus.memory(true);
    }
    if (!accessible()) return Failure::Memory;
    evidence.length = bus.mapBar0();
    mapped = evidence.length != 0;
    if (evidence.length < minBar0) return Failure::Bar;
    Failure result = acquire();
    if (result != Failure::None) return result;
    evidence.acquired = true;
#ifdef WA_EVENT_PROBE
    evidence.probe.hostUs = elapsedUs();
#endif
    // Sample firmware state before any page switch. Startup state cannot confirm this download.
    uint32_t status;
    if (!read(reg::firmwareStatus, status)) return Failure::FirmwareStatus;
    evidence.fwState = status & reg::firmwareMask;
#ifdef WA_EVENT_PROBE
    evidence.probe.fwUs = elapsedUs();
#endif
    uint32_t dma;
    if (!read(reg::dma, dma)) return Failure::DmaState;
    evidence.dmaFlags = dma & reg::active;
#ifdef WA_EVENT_PROBE
    evidence.probe.dmaFlags = evidence.dmaFlags;
#endif
    // Initial takeover permits inherited WFDMA state. Keep PCI bus mastering disabled through takeover,
    // reset and ring replacement.
    if (stage && evidence.masterEnabled) return Failure::Baseline;
    const bool attach = stage && origin == Origin::Attach;
    if (!attach && evidence.dmaFlags) return Failure::DmaActive;
    if (!ownerIsHost()) return Failure::Ownership;
    result = identify();
    if (result != Failure::None) return result;
#ifdef WA_EVENT_PROBE
    evidence.probe.identityUs = elapsedUs();
#endif
    if (!attach) {
        result = verifyIdle();
        if (!stage || result != Failure::None) return result;
    }
    if (evidence.revision != 0x10) return Failure::Baseline;
    if (attach) {
        evidence.requireRomCheck = !evidence.startedAsFirmware || evidence.fwState != reg::romReady ||
                                   evidence.dmaFlags;
        if (!evidence.startedAsFirmware) {
            result = cycleOwner();
            if (result != Failure::None) return result;
        }
    } else {
        const bool knownRom = evidence.fwState == reg::romReady ||
                              (origin == Origin::AfterReset && !evidence.fwState);
        if (!evidence.startedAsFirmware || !knownRom) return Failure::Baseline;
    }
    inStage = true;
    const bool ok = stage->run(*this, evidence);
    // Allow PCI to maintain INTx until ownership returns. Recheck the full command word before closing.
    return ok ? Failure::None : Failure::Transfer;
}

void Claim::finish() {
    if (!evidence.opened) return;
    auto &errors = evidence.rollback;
    if (evidence.quarantined) {
        // Without confirmed interrupt removal or DMA stop, retain exclusive ownership and pages to prevent
        // reuse.
        if (mapped) bus.unmap();
        errors |= CloseUnconfirmed | OwnershipUnconfirmed | CommandUnconfirmed;
        if (touchedWindow) errors |= WindowUnconfirmed;
        if (evidence.failure == Failure::None) evidence.failure = Failure::Restore;
        return;
    }
    if (touchedWindow && !restoreWindow()) errors |= WindowUnconfirmed;
    if (touchedOwnership) {
        if (!restoreOwner()) errors |= OwnershipUnconfirmed;
    } else if (evidence.acquired && !ownerIsHost()) {
        errors |= OwnershipUnconfirmed;
    }
    if (mapped) bus.unmap();
    if (evidence.memoryChanged && accessible()) bus.memory(false);
    if (originalCommand != 0xffff &&
        ((lostAccess && mapped) || !present() || !bus.powered() || bus.command() != originalCommand))
        errors |= CommandUnconfirmed;
    evidence.released = bus.close();
    if (!evidence.released) errors |= CloseUnconfirmed;
    if (errors && evidence.failure == Failure::None) evidence.failure = Failure::Restore;
}

Evidence inspect(Pci &bus, Stage *stage, Origin origin) {
    Claim trial(bus);
    trial.evidence.failure = trial.run(stage, origin);
    trial.finish();
    return trial.evidence;
}

const char *reason(Failure failure) {
    switch (failure) {
    case Failure::None: return "ok";
    case Failure::Busy: return "pci-busy";
    case Failure::Identity: return "pci-id";
    case Failure::Inactive: return "inactive";
    case Failure::Power: return "not-d0";
    case Failure::Command: return "pci-command";
    case Failure::Memory: return "memory-enable";
    case Failure::Bar: return "bar0";
    case Failure::Msi: return "no-msi";
    case Failure::Mapping: return "dma32-map";
    case Failure::Ownership: return "ownership";
    case Failure::Timeout: return "own-timeout";
    case Failure::Window: return "l1-window";
    case Failure::ChipRead: return "chip-read";
    case Failure::ChipId: return "chip-id";
    case Failure::Unstable: return "unstable";
    case Failure::DmaState: return "dma-unreadable";
    case Failure::DmaActive: return "dma-active";
    case Failure::FirmwareStatus: return "fw-unreadable";
    case Failure::Restore: return "restore";
    case Failure::Baseline: return "cold-baseline";
    case Failure::Transfer: return "transfer";
    }
    return "unknown";
}
} // namespace wa::mt792x
