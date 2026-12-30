// Host only. Define hardware constants independently to check register translation.
#include "vendors/mediatek/mt792x/attach.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

using namespace wa::mt792x;
using F = Failure;

struct Card final : wa::Pci {
    uint32_t pci = 0x792214c3;
    uint16_t cmd = 0x404;
    uint32_t lp = 4, page = 0xaa551234, chip = 0x7922, rev = 0x8a00, dma = 0;
    uint32_t fwStatus = 0xa001;
    uint64_t size = 0x100000;
    int msi = 1;
    unsigned opened = 0, closed = 0, maps = 0, unmaps = 0, memoryWrites = 0;
    unsigned accesses = 0, writes = 0, elapsed = 0, requests = 0, returns = 0;
    unsigned selectorWrites = 0, attemptsBeforeReady = 0, lag = 0, samples = 0;
    unsigned failAt = 0, disappearAt = 0;
    bool online = true, held = false, d0 = true, available = true, mapped = false;
    bool alloc = true, rejectEnable = false, rejectDisable = false, stuck = false;
    bool badPage = false, badReturn = false, badRestore = false, unsteady = false;
    bool closeError = false, invalidDma = false, laterBusy = false;
    bool losePower = false, loseCommand = false, loseIdentity = false, transient = false;
    bool commandDrift = false;

    bool open() override {
        assert(!held);
        ++opened;
        return held = available;
    }
    bool close() override {
        assert(held && !mapped);
        ++closed;
        held = false;
        return !closeError;
    }
    uint32_t identity() override { assert(held); return pci; }
    bool active() override { return online; }
    bool powered() override {
        assert(held);
        if (!d0 && transient) {
            d0 = true;
            return false;
        }
        return d0;
    }
    uint16_t command() override { assert(held); return cmd; }
    void memory(bool enabled) override {
        assert(held && online && d0 && !mapped);
        ++memoryWrites;
        if (enabled && !rejectEnable) cmd |= 2;
        if (!enabled && !rejectDisable) cmd &= ~2u;
    }
    int messageInterrupt() override { assert(held); return msi; }
    bool checkDma32() override {
        assert(held);
        if (commandDrift) cmd ^= 4;
        return alloc;
    }
    uint64_t mapBar0() override {
        assert(held && (cmd & 2) && !mapped);
        if (size) { mapped = true; ++maps; }
        return size;
    }
    void unmap() override { assert(mapped); mapped = false; ++unmaps; }
#ifdef WA_EVENT_PROBE
    uint64_t uptimeUs() const override { return uint64_t(elapsed)*1000; }
#endif
    void sleepMs(unsigned ms) override {
        assert(ms > 0 && ms <= 3 && elapsed < 650);
        elapsed += ms;
        if (losePower) d0 = false;
        if (loseCommand) cmd ^= 4;
        if (loseIdentity) pci = 0xffffffff;
    }
    bool access(uint32_t off) {
        assert(online && d0 && held && mapped && (cmd & 2) && !(off & 3) && off + 4 <= size);
        ++accesses;
        if (accesses == disappearAt) { online = false; return false; }
        return accesses != failAt;
    }
    bool read32(uint32_t off, uint32_t &out) override {
        if (!access(off)) return false;
        switch (off) {
        case 0xe0010:
            if (lag && !--lag) lp = 0;
            out = lp;
            break;
        case 0xe00f0: assert(!lp); out = fwStatus; break;
        case 0xd4208:
            assert(!lp);
            out = invalidDma ? 0xdeadfeed : (laterBusy && samples == 2 ? 8 : dma);
            break;
        case 0xfe24c: assert(!lp); out = page; break;
        case 0x40200:
            assert(!lp && (page & 0xffff) == 0x7001);
            ++samples;
            out = unsteady && samples > 1 ? chip + 1 : chip;
            break;
        case 0x40204: assert(!lp && (page & 0xffff) == 0x7001); out = rev; break;
        default: assert(false);
        }
        return true;
    }
    bool write32(uint32_t off, uint32_t value) override {
        if (!access(off)) return false;
        ++writes;
        if (off == 0xe0010 && value == 2) {
            assert(lp == 4);
            ++requests;
            if (!stuck && requests > attemptsBeforeReady) lag = 3;
        } else if (off == 0xe0010 && value == 1) {
            ++returns;
            lag = 0;
            if (!badReturn) lp = 4;
        } else if (off == 0xfe24c) {
            assert(!lp && (value >> 16) == 0xaa55);
            assert(value == 0xaa557001 || value == 0xaa551234);
            ++selectorWrites;
            if (!(badPage || (badRestore && selectorWrites == 2))) page = value;
        } else {
            assert(false);
        }
        return true;
    }
};

static Evidence check(Card &b, F expected, uint32_t rollback = 0) {
    const auto old = b.cmd;
    const auto saved = b.page;
    const auto lp = b.lp;
    auto e = inspect(b);
    assert(e.failure == expected && e.rollback == rollback);
    assert(!b.mapped && !b.held && b.maps == b.unmaps);
    assert(e.opened == (b.closed == 1));
    assert(!e.opened || e.released == !b.closeError);
    if (!(rollback & WindowUnconfirmed)) assert(saved == b.page);
    if (!(rollback & OwnershipUnconfirmed)) assert(lp == b.lp);
    if (!(rollback & CommandUnconfirmed)) assert(old == b.cmd);
    if (expected == F::None) {
        assert(e.acquired && e.identified && e.released && e.dmaMapped && !e.dmaFlags);
        assert(e.fwState == (b.fwStatus & 7));
        assert(e.chip == 0x7922 && e.revision == (b.rev & 0xff) && b.samples == 2);
    }
    assert(!strcmp(reason(e.failure), "ok") == (expected == F::None));
    return e;
}

int main() {
    Card b;
    for (auto id : {0x792214c3u,0x061614c3u,0x79220b48u}) {
        b = {}; b.pci = id; check(b, F::None);
        b = {}; b.pci = id; b.chip = 0x7961; check(b, F::ChipId);
    }
    b = {};
    auto e = check(b, F::None);
    assert(e.attempts == 1 && e.polls == 3 && b.writes == 4 && b.memoryWrites == 2 && e.masterEnabled);
    const unsigned count = b.accesses;
    b = {}; b.cmd = 0; e = check(b, F::None); assert(!e.masterEnabled && b.cmd == 0);
    b = {}; b.lp = 0; b.cmd |= 2; b.page = 0xaa557001; b.rev = 0;
    e = check(b, F::None);
    assert(!e.attempts && !b.writes && !b.memoryWrites && !b.elapsed);
    b = {}; b.attemptsBeforeReady = 9; check(b, F::None); assert(b.requests == 10);
    b = {}; b.available = false; check(b, F::Busy); assert(!b.accesses && !b.closed);
    b = {}; b.online = false; check(b, F::Inactive); assert(!b.opened);
    b = {}; b.pci = 0x796114c3; check(b, F::Identity); assert(!b.accesses);
    b = {}; b.d0 = false; check(b, F::Power); assert(!b.memoryWrites);
    b = {}; b.cmd = 0xffff; check(b, F::Command);
    b = {}; b.msi = -1; check(b, F::Msi); assert(!b.memoryWrites);
    b = {}; b.alloc = false; check(b, F::Mapping); assert(!b.memoryWrites);
    b = {}; b.commandDrift = true;
    e = inspect(b);
    assert(e.failure == F::Command && e.rollback == CommandUnconfirmed &&
           !b.memoryWrites && !b.maps && b.closed == 1);
    for (int scenario = 0; scenario < 4; ++scenario) {
        b = {};
        b.losePower = scenario < 2;
        b.transient = scenario == 1;
        b.loseCommand = scenario == 2;
        b.loseIdentity = scenario == 3;
        check(b, F::Ownership, CommandUnconfirmed | OwnershipUnconfirmed);
        assert(b.writes == 1 && b.accesses == 2 && !b.returns && b.memoryWrites == 1);
    }
    b = {}; b.rejectEnable = true; check(b, F::Memory);
    b = {}; b.size = 0; check(b, F::Bar);
    b = {}; b.size--; check(b, F::Bar); assert(!b.accesses);
    b = {}; b.lp = UINT32_MAX; check(b, F::Ownership); assert(!b.writes);
    b = {}; b.lp = 0xdeadfeed; check(b, F::Ownership); assert(!b.writes);
    b = {}; b.stuck = true; check(b, F::Timeout);
    assert(b.requests == 10 && b.returns == 1 && !b.selectorWrites && b.elapsed <= 525);
    b = {}; b.badPage = true; check(b, F::Window); assert(!b.samples);
    b = {}; b.fwStatus = 0xdeadfeed; e = check(b, F::FirmwareStatus);
    assert(!b.selectorWrites && !b.samples && e.fwState == UINT32_MAX);
    b = {}; b.fwStatus = 0x13; e = check(b, F::None); assert(e.fwState == 3 && b.writes == 4);
    b = {}; b.invalidDma = true; check(b, F::DmaState); assert(!b.selectorWrites);
    b = {}; b.laterBusy = true; e = check(b, F::DmaActive);
    assert(e.dmaFlags == 8 && e.identified && !e.rollback);
    for (unsigned mask = 1; mask <= 15; ++mask) {
        b = {}; b.dma = mask; check(b, F::DmaActive); assert(!b.selectorWrites);
    }
    b = {}; b.chip = 0; check(b, F::ChipId);
    b = {}; b.chip = 0x7961; check(b, F::ChipId);
    b = {}; b.rev = UINT32_MAX; check(b, F::ChipRead);
    b = {}; b.unsteady = true; check(b, F::Unstable);
    b = {}; b.badRestore = true; check(b, F::Restore, WindowUnconfirmed);
    b = {}; b.badReturn = true; check(b, F::Restore, OwnershipUnconfirmed);
    b = {}; b.rejectDisable = true; check(b, F::Restore, CommandUnconfirmed);
    b = {}; b.closeError = true; check(b, F::Restore, CloseUnconfirmed);
    b = {}; b.chip = 0; b.badReturn = b.badRestore = true;
    check(b, F::ChipId, OwnershipUnconfirmed | WindowUnconfirmed);
    for (unsigned i = 1; i <= count; ++i) {
        // Inject a failed access and then an offline device separately at each normal read and write.
        for (unsigned gone = 0; gone < 2; ++gone) {
            b = {};
            if (gone) b.disappearAt = i; else b.failAt = i;
            auto r = inspect(b);
            assert(r.failure != F::None);
            assert(!b.held && !b.mapped && b.maps == b.unmaps && b.closed == 1);
            if (gone) assert(!b.online && b.accesses == i);
            if (b.page != 0xaa551234) assert(r.rollback & WindowUnconfirmed);
            if (b.lp != 4) assert(r.rollback & OwnershipUnconfirmed);
            if (b.cmd != 0x404) assert(r.rollback & CommandUnconfirmed);
        }
    }
    printf("PCI takeover, identification and recovery passed with errors and disconnects injected at %u accesses\n", count * 2);
}
