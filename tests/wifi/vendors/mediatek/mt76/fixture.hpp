#pragma once
#include "card.hpp"
#include "vendors/mediatek/mt792x/boot.hpp"
#include "vendors/mediatek/mt792x/passive.hpp"
#include <cstdio>
#include <functional>

namespace {
using namespace wa;
using namespace wa::mt792x;
using Error = Card::Error;
constexpr unsigned unused[] = {0xd4310, 0xd4320, 0xd4330, 0xd4340, 0xd4350, 0xd4360,
                                0xd4530, 0xd4550};

struct Fixture final : Pci, Transfer {
    Card card;
    InterruptGate gate{};
    InterruptGate &interruptGate() override { return gate; }
    unsigned dataPages = 0;
    BootTrace trace{};
    unsigned accesses = 0, fail = 0, remove = 0;
    unsigned masterAttempts = 0;
    unsigned injectAt = 0, injectSample = 0, samples = 0, replacement = 0;
    bool failMaskOnce = false;
    unsigned rejectWrite = 0, rejectRead = 0;
    uint32_t lateDmaBits = 0;
    uint16_t config = 0;
    bool live = true, held = false, mapped = false, pinned = false, released = false;
    unsigned elapsed = 0;
    std::function<void(unsigned)> onSleep;
#ifdef WA_EVENT_PROBE
    uint64_t uptimeUs() const override { return 5000000000ull+elapsed*1000ull; }
#endif
    // Observe ARB_SCR independently via PCI writes. With TX/RX disabled, allow only a 1 µs delay before the first timing write.
    unsigned timingWindows = 0;
    uint64_t *timingClock = nullptr;
    bool radioPaused = false, timingSettled = false;
    bool open() override { return held = true; }
    bool close() override {
        assert(held && !mapped && !pinned && !card.bound);
        held = false;
        return true;
    }
    uint32_t identity() override { return live ? 0x792214c3 : UINT32_MAX; }
    bool active() override { return live; }
    bool powered() override { return live; }
    uint16_t command() override { return config; }
    void memory(bool on) override {
        assert(live && !mapped);
        config = on ? config | 2 : config & ~2;
    }
    uint64_t mapBar0() override { mapped = true; return 0x100000; }
    void unmap() override { mapped = false; }
    bool access(uint32_t address) {
        assert(live && held && mapped && (config & 2) && !(address & 3) && address < 0x100000);
        if (++accesses == remove) live = false;
        return live && accesses != fail;
    }
    bool read32(uint32_t off, uint32_t &value) override {
        if (!access(off) || off == rejectRead) return false;
        value = card.read(off);
        if (off == injectAt && ++samples == injectSample) value = replacement;
        if (off == 0xd4208 && trace.idleChecked == 8 && lateDmaBits) {
            value |= lateDmaBits;
            lateDmaBits = 0;
        }
        return true;
    }
    bool write32(uint32_t off, uint32_t value) override {
        for (auto base : unused) assert(off < base || off >= base + 16);
        if (!access(off) || off == rejectWrite) return false;
        if (failMaskOnce && off==0xd4204 && value) {
            failMaskOnce=false;
            return false;
        }
        if (off==0x20c80) {
            const auto disable=value&0x300u;
            if (disable) {
                assert(disable==0x300 && !radioPaused);
                radioPaused=true;
                timingSettled=false;
            } else {
                assert(radioPaused && timingSettled);
                radioPaused=false;
                ++timingWindows;
            }
        }
        if (off==0x21090 || off==0x21094 || off==0x210a4 || off==0x20884)
            assert(radioPaused && timingSettled);
        card.write(off, value);
        if (off==0xd4204 && value && card.onRearm) card.onRearm();
        return true;
    }
    void sleepMs(unsigned ms) override {
        assert(!radioPaused && "No millisecond sleeps while TX/RX is paused.");
        elapsed += ms;
        assert(ms <= 100 && elapsed < 16000);
        if (onSleep) onSleep(ms);
        card.tick();
    }
    int messageInterrupt() override { return 1; }
    bool checkDma32() override { return true; }
    bool reserve(unsigned count) override {
        const unsigned expected = dataPages ? 246 + rom::Rings::rxExtraPages + dataPages : 246;
        assert(count == expected && !pinned && !card.master && !card.bound);
        pinned = true;
        if (card.error == Error::NoMapping) return false;
        static std::vector<uint32_t> ram;
        ram.resize(count * 1024);
        for (unsigned i = 0; i < count; ++i)
            card.pages.push_back(reinterpret_cast<uint8_t *>(&ram[1024*i]));
        return true;
    }
    DmaPage page(unsigned index) const override {
        assert(pinned);
        return {card.pages.at(index), Card::first + 4096 * index};
    }
    bool release() override {
        assert(pinned && !released && !card.master && !card.bound);
        if (card.error == Error::NoUnmap) return false;
        assert(!(card.bar[0xd4208] & 5));
        for (unsigned base : {0xd4300, 0xd4400, 0xd4410, 0xd4500, 0xd4540, 0xd4520})
            assert(!card.bar[base]);
        released = true;
        pinned = false;
        return true;
    }
    void master(bool on) override {
        assert(live && pinned);
        if (on) ++masterAttempts;
        if (on && card.error == Error::NoMaster) return;
        if (!on && card.error == Error::MasterStuck) return;
        if (on) {
            assert(card.bar[0xd4400] && card.bar[0xd4500] && !(card.bar[0xd4208] & 15));
        }
        config = on ? config | 4 : config & ~4;
        card.master = on;
    }
    bool drained() override { return live && !(card.error == Error::Pending && card.started); }
    bool bind(int index) override {
        assert(index == 1 && !card.bound && !card.bar[0xd4204]);
        card.onEdge=[this]{ gate.raise(); };
        return card.bound = card.error != Error::NoBinding;
    }
    uint32_t interrupts() const override { return card.deliveries; }
    bool unbind() override {
        assert(gate.quiet());
        if (card.error == Error::NoUnbind) return false;
        card.bound = false;
        return true;
    }
    void delayUs(unsigned us) override {
        assert(us <= 10);
        if (radioPaused) {
            assert(us==1 && !timingSettled);
            if (timingClock) *timingClock+=us;
            timingSettled=true;
        }
        card.tick();
    }

    Evidence run(const rom::Images &images = rom::images(), ScanTrace *scan = nullptr, ScanOutput *out = nullptr) {
        Boot stage(*this, images, trace, scan, out);
        auto e = inspect(*this, &stage);
        assert(!mapped);
        assert(held == e.quarantined && pinned == held);
        if (held) assert(e.rollback && !e.released && !released && !trace.unmapped);
        if (!e.rollback) {
            assert(e.released && !card.bound);
            assert(card.bar[0xfe24c] == Card::original);
            assert(card.bar[0xe0010] == 4 && card.bar[0x10194] == 0x11);
        }
        if (e.failure == Failure::None) {
            assert(!e.rollback && !config && !held && !pinned && released);
            assert(trace.msiProven && trace.irqs && trace.stopped && trace.unmapped);
            assert(trace.idleChecked == 8 && masterAttempts == 1);
            assert(card.resets == 2 && !card.acquired && card.trace.size() == trace.txDone);
            assert(trace.sections == (card.grant == 1 ? 5 : 6));
            assert(trace.ramBlocks == 190 && trace.patchBlocks == (card.grant == 1 ? 0 : 34));
            assert(trace.sequence == trace.replies && trace.replies == card.replies);
            assert(trace.ready == 3 && trace.after < 2 && !strcmp(trace.result, "ok"));
            assert(trace.startAck + 1 == trace.sequence && trace.capabilities == 22);
            assert(trace.event == 0xec && trace.bytes == 536 && trace.body == 512);
            assert(trace.bands == 7 && trace.streams == 2 && trace.he && trace.hasAddress);
        }
        return e;
    }
};

} // namespace
