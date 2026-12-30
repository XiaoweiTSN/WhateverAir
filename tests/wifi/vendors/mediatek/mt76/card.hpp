#pragma once
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif

#include "vendors/mediatek/mt792x/boot_wire.hpp"
#include "radio_card.hpp"
#include <array>
#include <cassert>
#include <cstring>
#include <map>
#include <vector>
#include <functional>

// The device model observes PCI writes, device addresses and descriptors independently of production I/O.
// Record bytes consumed at the doorbell for comparison against both upstream command traces by the builder.
struct Card {
    enum class Error {
        None, NoReset, NoExitReset, ResetOwned, NoMaster, MasterStuck, Pending, Busy,
        NoMapping, NoBinding, NoUnbind, NoUnmap, NoIrq, NoStatus, WrongSeq, WrongEvent,
        BadBody, Short, Long, Split, BadAddress, Silent, NoTx, NoIndex, BadIndex, NoStart,
        NoReady, Flicker, Reorder, Flood, RomZero, Stale, Release, Rejected, Oversize, LostPage
    };
    static constexpr unsigned first = 0x1000000;
    static constexpr unsigned original = 0x12347890;
    std::map<uint32_t, uint32_t> bar{{0xe0010,4}, {0xe00f0,1}, {0xfe24c,original},
        {0x40200,0x7922}, {0x40204,0x10}, {0x40140,17}, {0x10194,0x11}, {0xd4100,0x30}};
    std::vector<uint8_t *> pages;
    std::vector<std::array<uint32_t,4>> trace;
    Error error = Error::None;
    RadioCard radio{};
    unsigned deliveries = 0, replies = 0, resets = 0, requests = 0, releases = 0;
    unsigned dmaResets = 0;
    unsigned sequence = 0, region = 0, sent = 0, busy = 0, grant = 2;
    // Record LPCTL writes before the first reset only. Firmware replies can be lost independently and stale N9 state can survive reset.
    std::vector<unsigned> ownership;
    bool ignoreGive=false,ignoreTake=false,staleN9=false,disturbDma=false;
    unsigned failTx = 0, failReply = 0, reject = 0, delay = 0, delayedIrq = 0;
    uint32_t wtblClearedMask = 0;
    unsigned wtblBusyEach = 0, wtblBusyLeft = 0;
    bool bound = false, master = false, started = false, acquired = false;
    void (*fire)() = nullptr;
    std::function<void()> onEdge,onRearm;
    bool loseEdge=false;
    unsigned runtimeEdges=0;
    void receiveEvent(unsigned lane) {
        if (!started || !peer) return;
        const uint32_t bits=lane==0 ? 1 : lane==2 ? 4 : 0x400000;
        // Send one MSI on a rising edge. Events arriving while masked are never replayed on unmask.
        const auto old=bar[0xd4200];
        bar[0xd4200]|=bits;
        if (!(old&bits) && bound && bar[0x10188] && (bar[0xd4204]&bits) && !loseEdge) {
            ++deliveries;
            ++runtimeEdges;
            if (onEdge) onEdge();
            if (fire) fire();
        }
    }
    struct Peer {
        virtual void command(Card &, const uint8_t *, unsigned) = 0;
        virtual void transmit(Card &, unsigned) = 0;
    protected:
        ~Peer() = default;
    };
    Peer *peer = nullptr;

    uint8_t *resolve(unsigned address) {
        assert(address >= first && !(address & 4095));
        auto *page = pages.at((address - first) / 4096);
        assert(page);
        return page;
    }

    void tick() {
        radio.tick(*this);
        if (delayedIrq && !--delayedIrq) {
            ++deliveries;
            if (fire) fire();
        }
    }

    uint32_t read(uint32_t off) {
        // Scanning must not access the timing register ARB_SCR and must work when it is unreadable.
        assert(off != 0x20c80 || (peer && started));
        if (started && radio.commands == (radio.demand ? 6u : 10u) && off == 0xd454c) {
            using Mode = RadioCard::Mode;
            ++radio.drainReads;
            if (radio.mode == Mode::DrainRead) return UINT32_MAX;
            if (radio.mode == Mode::DrainIndex) return 64;
            if (radio.mode == Mode::DrainHeld ||
                (radio.mode == Mode::DrainDelayed && radio.drainReads <= 4))
                return (bar[off] + 1) % 64;
        }
        if (started && radio.commands == 13 && radio.mode == RadioCard::Mode::ReopenLost &&
            off == 0x21e00) return 0xdeadfeed;
        if (started && radio.commands == 5) {
            using Mode = RadioCard::Mode;
            if (radio.mode == Mode::TxRead && off == 0xd4308) return UINT32_MAX;
            if (radio.mode == Mode::RxUnreadable && off == 0xf000) return 0xdeadfeed;
            if (off == 0xf004 && radio.limitWrites) {
                if (radio.mode == Mode::RxLost) return 0xdeadbeef;
                if (radio.mode == Mode::RxDelayed && radio.delayedReads < 4) {
                    ++radio.delayedReads;
                    return 0;
                }
            }
        }
        if (off == 0x40200 || off == 0x40204) assert((bar[0xfe24c] & 65535) == 0x7001);
        if (off == 0x40140) assert((bar[0xfe24c] & 65535) == 0x1800);
        if (off == 0x40010) assert((bar[0xfe24c] & 65535) == 0x1806);
        if (off == 0xe00f0 && started && error == Error::Flicker) {
            const auto sample = bar[off];
            bar[off] = 1;
            return sample;
        }
        if (off == 0x34230 && wtblBusyLeft) {
            if (wtblBusyLeft != UINT32_MAX) --wtblBusyLeft;
            return bar[off] | 0x80000000u;
        }
        if (off == 0xd4208 && error == Error::Busy && started) return bar[off] | 2;
        return bar[off];
    }

    void emit(uint8_t event, unsigned seq, unsigned status, bool aux, bool management = false) {
        const unsigned reg = aux ? 0xd4540 : 0xd4500;
        const auto count = bar[reg + 4];
        const auto index = bar[reg + 12];
        assert(count && index < count && index != bar[reg + 8]);
        auto *d = reinterpret_cast<uint32_t *>(resolve(bar[reg]) + 16 * index);
        assert(d[1] == 0x10000000 && !d[2] && !d[3]);
        auto *p = resolve(d[0]);
        std::memset(p, 0, 536);
        p[0] = 36;
        p[2] = management ? 1 : 0;
        p[3] = 7 << 3;
        p[24] = error == Error::BadBody ? 14 : 12;
        p[26] = 0x00;
        p[27] = 0xe0;
        p[28] = error == Error::WrongEvent ? 10 : event;
        p[29] = error == Error::WrongSeq ? 0 : seq;
        p[32] = status;
        d[1] = 0xc0240000;
        if (event == 0xec) {
            // Match only measured event IDs, lengths and counts. Synthetic data exercises skipping 19 unknown TLVs.
            p[0] = 24; p[1] = 2;
            p[24] = 0; p[25] = 2;
            p[36] = status ? 0 : 22;
            p[40] = 8;
            p[44] = 12;
            p[52] = radio.mode == RadioCard::Mode::OneStream ? 1 : 2;
            p[58] = radio.mode == RadioCard::Mode::NoBand ? 2 : 3;
            p[59] = 1;
            p[60] = radio.mode == RadioCard::Mode::NoAddress ? 9 : 7;
            p[64] = 8;
            std::memset(p + 68, 0xaa, 6);
            p[76] = 24;
            p[80] = 4;
            p[84] = 1;
            for (unsigned k = 0; k < 19; ++k) {
                p[88 + 24*k] = 0x80 + k;
                p[92 + 24*k] = k == 18 ? 8 : 16;
            }
            d[1] = 0xc2180000;
        }
        if (error == Error::Short) d[1] = 0xc0200000;
        if (error == Error::Long) d[1] = 0xd0010000;
        if (error == Error::Split) d[1] &= ~0x40000000u;
        if (error == Error::BadAddress) d[0] += 4096;
        if (error == Error::Oversize) p[0] = 50;
        bar[reg + 12] = (index + 1) % count;
        const auto bits = aux ? 0x400000u : 1u;
        if (error != Error::NoStatus) bar[0xd4200] |= bits;
        if (bound && error != Error::NoIrq && (bar[0xd4204] & bits) && bar[0x10188]) {
            delayedIrq = delay + 1;
            tick();
        }
    }

    void command(uint8_t *p, unsigned bytes) {
        assert(bytes >= 64 && bytes <= 76);
        auto *words = reinterpret_cast<uint32_t *>(p);
        assert(words[0] == (0x41000000 | bytes) && words[1] == 0x80010000);
        assert(words[8] == (0x80000000 | (bytes - 32)));
        assert(p[37] == 0xa0 && p[38] == (p[36] == 0x8a ? 1 : 3) && p[39] == sequence + 1);
        ++sequence;
        const auto id = p[36];
        const unsigned op = bytes >= 68 ? words[16] : 0, length = bytes >= 72 ? words[17] : 0;
        trace.push_back({id, op, length, bytes >= 76 ? words[18] : 0});
        unsigned status = 0;
        switch (id) {
        case 0x8a:
            assert(started && bytes == 64 && bar[0xe00f0] == 3);
            break;
        case 16:
            assert(bytes == 68);
            if (op == 1) {
                status = ++requests <= busy ? 0 : grant;
                acquired = status == 2;
            } else {
                assert(!op && acquired && !releases);
                ++releases;
                status = error == Error::Release ? 0 : 3;
                acquired = false;
            }
            break;
        case 5: case 1: {
            assert(bytes == 76);
            if (id == 5) assert(acquired && region == 0);
            else assert(!acquired && region++ < 5);
            const auto &r = wa::mt792x::rom::images().regions[region];
            assert(op == r.address && length == r.length && words[18] == r.mode);
            sent = 0;
            break;
        }
        case 7:
            assert(bytes == 68 && !op && acquired && sent == 137472);
            break;
        case 2:
            assert(bytes == 72 && op == 1 && region == 5);
            assert(length == wa::mt792x::rom::images().entry && !acquired && sent == 116816);
            started = true;
            if (error != Error::NoReady) bar[0xe00f0] = 3;
            if (error == Error::NoStart) return;
            break;
        default: assert(false);
        }
        if (error == Error::Silent || sequence == failReply) return;
        if (error == Error::Rejected && reject == sequence) status = 9;
        if (error == Error::Reorder) {
            emit(1, 0, 8, false);
            emit(1, sequence, 8, false, true);
        }
        if (error == Error::Flood && sequence == 1) {
            for (unsigned i = 0; i < 33; ++i) emit(1, 0, 10, true);
        }
        emit(id == 16 ? 4 : (id == 0x8a ? 0xec : 1), sequence, status, started || error == Error::Flood);
        ++replies;
    }

    void doorbell(unsigned reg, unsigned next) {
        assert(bound && master && (bar[0xd4208] & 5) == 5);
        const auto count = bar[reg + 4];
        const auto index = bar[reg + 12];
        assert(count == 64 && index < count && next == (index + 1) % count);
        auto *d = reinterpret_cast<uint32_t *>(resolve(bar[reg]) + 16 * index);
        assert((d[1] >> 30) == 1 && !(d[1] & 65535) && !d[2] && !d[3]);
        unsigned bytes = (d[1] >> 16) & 0x3fff;
        assert(bytes && bytes <= 4096);
        auto *packet = resolve(d[0]);
        if (error == Error::NoTx || trace.size() + 1 == failTx) return;
        if (reg == 0xd4410) {
            if (started && packet[36] != 0x8a) {
                if (peer) peer->command(*this, packet, bytes);
                else if (!radio.receive(*this, packet, bytes)) return;
            } else command(packet, bytes);
        } else {
            assert(reg == 0xd4400 && region < 6 && deliveries && !bar[0xd4204]);
            const auto &fw = wa::mt792x::rom::images();
            const auto &r = fw.regions[region];
            assert(sent <= r.length && bytes == (r.length - sent > 4096 ? 4096 : r.length - sent));
            const auto offset = r.offset + sent;
            assert(!memcmp(packet, (region ? fw.ram : fw.patch) + offset, bytes));
            trace.push_back({238, region ? 1u : 0u, offset, bytes});
            sent += bytes;
        }
        d[1] |= 0x80000000;
        if (error != Error::NoIndex) bar[reg+12] = error == Error::BadIndex ? 65 : next;
        bar[0xd4200] |= reg == 0xd4410 ? 0x8000000 : 0x4000000;
    }

    // Cover fixed and L1 mappings. Remember bands with changed bits even after restoring the original values.
    unsigned ptaChanges=0;
    void write(uint32_t off, uint32_t value) {
        if (off==0x2086c || off==0xa086c || off==0x4206c) {
            const auto page=off==0x4206c ? bar[0xfe24c]&65535 : off==0x2086c ? 0x820eu : 0x820fu;
            if ((value^bar[off]) & (1u<<15)) {
                if (page==0x820e) ptaChanges|=1;
                if (page==0x820f) ptaChanges|=2;
            }
        }
        assert(off != 0x20c80 || (peer && started));
        if (off == 0xd4308) {
            if (master && peer) peer->transmit(*this,value);
            else assert(!master && !value);
        }
        if (off == 0x34230) {
            assert(!(value & 0x80000000u));
            if ((value & 0x1000u) && (value & 0x3ffu) < 32)
                wtblClearedMask |= 1u << (value & 0x3ffu);
            wtblBusyLeft = wtblBusyEach;
        }
        if (off == 0xf004) ++radio.limitWrites;
        if (off == 0x21e00 && radio.mode == RadioCard::Mode::RxStuck) return;
        if (off == 0x21400 && radio.mode == RadioCard::Mode::FilterStuck) return;
        switch (off) {
        case 0xe0010:
            assert(value == 1 || value == 2);
            if (!resets) {
                ownership.push_back(value);
                if ((value==1 && ignoreGive) || (value==2 && ignoreTake)) return;
                if (value==2 && disturbDma) bar[0xd4208]|=2;
            }
            bar[off] = value == 1 ? 4 : 0;
            return;
        case 0x40140:
            assert(!master && (bar[0xfe24c] & 65535) == 0x1800);
            if (!(value & 1)) { bar[off] = 0; return; }
            ++resets;
            started = false;
            radio.listening = false;
            bar[off] = error == Error::NoReset || (resets == 2 && error == Error::NoExitReset) ? 1 : 17;
            bar[0xe00f0] = staleN9 && resets==1 ? 3 : error == Error::RomZero ? 0 : 1;
            if (error == Error::ResetOwned) bar[0xe0010] = 4;
            if (error == Error::LostPage) bar[0xfe24c] = 0xabc;
            return;
        case 0x40010:
            assert((bar[0xfe24c] & 65535) == 0x1806 && value == 2);
            break;
        case 0xd4200:
            bar[off] &= ~value;
            if (error == Error::Stale) bar[off] |= 1;
            return;
        case 0xd4100:
            if (!(bar[off] & 0x30) && (value & 0x30) == 0x30) {
                assert(!master && !(bar[0xd4208] & 15));
                ++dmaResets;
            }
            break;
        case 0xd4300: case 0xd4400: case 0xd4410:
        case 0xd4500: case 0xd4520: case 0xd4540:
            if (value) assert(resets && dmaResets && !master && !(bar[0xd4208] & 15));
            break;
        case 0xd4208:
            // The device clears BUSY. Software writes to GLO_CFG change only configuration bits such as enables.
            value = (value & ~0xau) | (bar[off] & 0xau);
            if (value & 5) {
                assert(master && bound && (value & 5) == 5 && !(value & 0x4000000));
                assert(bar[0xd4640] == 0x03400004 && bar[0xd4644] == 0x03800004);
                assert(bar[0xd4690] == 0x00c00004 && bar[0xd6004] & (1u << 28));
            }
            break;
        case 0xd4408: case 0xd4418:
            if (bar[0xd4208] & 5) doorbell(off - 8, value);
            break;
        }
        bar[off] = value;
    }
};
