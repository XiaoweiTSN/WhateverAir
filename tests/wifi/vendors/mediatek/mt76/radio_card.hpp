#pragma once
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include <cassert>
#include <cstdint>
#include <cstring>

// The simulator uses doorbells, descriptors, DMA pages and simulated time, independently of driver encoders and parsers.
struct RadioCard {
    enum class Mode {
        Normal, ShortDone, StaleThenValid, Flood, LargeBurst, LateBeacon, LegacyAck,
        DropAck, BadAck, Reject, Coredump, EarlyDone, StaleOnly, NoDone, Malformed,
        Partial, Cancelled, Duplicate, NoFrames, BadBeacon, NoSignal, Fcs, WrongChannel,
        WrongQueue, Address, Split, NoBand, NoAddress, OneStream, MalformedAck, AtClose,
        AfterAck, ConflictingAck, TxBefore, TxDuring, TxAfter, TxRead, TxLayout,
        RxUnreadable, RxLost, RxDelayed, RxStuck, FilterStuck, Deadline,
        Baseline, Lower, EmptyFirst, Reconfigure, RejectReasons, CancelRace, CancelDone,
        CancelLate, CancelFrames, CancelOnClose, NoRescan, OnlyOverlap, RepeatTimeout, FutureDone,
        DrainDelayed, DrainHeld, DrainIndex, DrainRead, ReopenLost, Budget, Orphan,
        DelayedReject, DelayedMismatch, LateCloseAck, CancelComplete
    };
    Mode mode = Mode::Normal;
    unsigned round = 0, drainReads = 0, commands = 0, failTx = 0, failAck = 1, ticks = 0;
    unsigned limitWrites = 0, delayedReads = 0;
    bool listening = false;
    unsigned demand = 0;
    bool cancelDemand = false;
    static void put16(uint8_t *p, unsigned v) { p[0] = v & 255; p[1] = (v >> 8) & 255; }

    template <class Device>
    uint8_t *record(Device &d, unsigned lane, unsigned size) {
        const unsigned base = 0xd4500 + 16 * lane;
        auto &index = d.bar[base + 12];
        const unsigned count = d.bar[base + 4];
        assert(d.master && d.bound && count && index < count && index != d.bar[base + 8]);
        auto *desc = reinterpret_cast<uint32_t *>(d.resolve(d.bar[base]) + 16 * index);
        assert(desc[1] == 0x10000000 && !desc[2] && !desc[3] && size <= 4096);
        auto *p = d.resolve(desc[0]);
        memset(p, 0, size);
        put16(p, size);
        desc[1] = 0xc0000000u | (size << 16);
        if (listening && lane == 2 && mode == Mode::Address) desc[0] += 4096;
        if (listening && lane == 2 && mode == Mode::Split) desc[1] &= ~0x40000000u;
        index = (index + 1) % count;
        d.receiveEvent(lane);
        return p;
    }

    template <class Device>
    uint8_t *event(Device &d, unsigned lane, unsigned eid, unsigned seq, unsigned len) {
        auto *p = record(d, lane, 36 + len);
        p[3] = 7 << 3;
        put16(p + 24, len + 12);
        p[27] = 0xe0;
        p[28] = eid;
        p[29] = seq;
        return p + 36;
    }

    template <class Device>
    void done(Device &d, unsigned token) {
        const auto len = mode == Mode::ShortDone ? 348 : mode == Mode::Malformed ? 350 : 476;
        auto *p = event(d, mode == Mode::WrongQueue ? 2 : 4, 0x0d, 0, len);
        p[0] = token;
        const bool interrupted = token == 3 && mode != Mode::CancelRace && mode != Mode::CancelComplete;
        p[4] = token == 3 ? (interrupted ? 1 : 5) : mode == Mode::Partial ? 5 : 11;
        if (demand && mode != Mode::Partial) p[4] = __builtin_popcount(demand);
        p[5] = mode == Mode::Cancelled || interrupted ? 6 : 7;
        p[6] = mode == Mode::Baseline ? 4 : 3;
        p[8] = mode == Mode::Baseline ? 6 : 9;
        p[16] = 11;
        for (unsigned i = 0; i < 11; ++i) p[20 + i] = i + 1;
        p[212] = mode == Mode::Baseline ? 5 : 8;
        p[217] = 1;
    }

    template <class Device>
    void beacon(Device &d, unsigned lane, unsigned channel = 6, unsigned reject = 0) {
        auto *p = record(d, lane, 76);
        p[2] = lane == 2 ? 0 : 1;
        p[3] = (lane == 2 ? 2 : 7) << 3;
        p[5] = 0x20;
        if (mode == Mode::Fcs) p[7] = 8;
        p[13] = mode == Mode::WrongChannel ? 36 : channel;
        p[28] = mode == Mode::NoSignal ? 0 : 122;
        p += 32;
        p[0] = 0x80;
        memset(p + 4, 0xff, 6);
        p[10] = p[16] = 2;
        p[32] = 100;
        p[37] = mode == Mode::BadBeacon ? 40 : 3;
        p[38] = 1; p[39] = 2; p[40] = 3;
        p[41] = 3; p[42] = 1; p[43] = channel;
        if (reject == 1) p[43] = 5;
        if (reject == 2) p[16] = 1;
        if (reject == 3) p[37] = 40;
        if (reject == 4) p[36] = 2;
    }

    template <class Device>
    void tick(Device &d) {
        if (d.master && d.bound && (d.bar[0xd4208] & 4) && commands == 10 && drainReads == 1 &&
            (mode == Mode::DelayedReject || mode == Mode::DelayedMismatch || mode == Mode::LateCloseAck)) {
            // A second reply with the same sequence arrives during drain after the initial MAC shutdown ACK.
            auto *a = event(d, 4, 0xed, (d.sequence + 9) % 15 + 1, 8);
            a[0] = mode == Mode::DelayedMismatch ? 0x4e : 0x46;
            a[4] = mode == Mode::DelayedReject;
        }
        if (!listening || !d.master || !d.bound || !(d.bar[0xd4208] & 4)) return;
        ++ticks;
        if (round == 3) {
            if (ticks == 4 && mode == Mode::CancelRace) done(d, 3);
            if (ticks == 6 && mode == Mode::CancelFrames) beacon(d, 4, 1);
            return;
        }
        if (round == 1 && (mode == Mode::Flood || (mode == Mode::LargeBurst && ticks <= 300))) {
            for (unsigned i = 0; i < 14; ++i) beacon(d, 2);
            return;
        }
        if (ticks == 1 && mode == Mode::TxDuring) d.bar[0xd430c] = 1;
        if (round == 4 && ticks == 1 && mode == Mode::CancelLate) {
            done(d, 3);
            beacon(d, 4, 1);
            done(d, 1);
            done(d, 2);
        }
        if (ticks == 1 && mode != Mode::NoFrames && mode != Mode::LateBeacon && mode != Mode::AtClose &&
            !(round == 4 && mode == Mode::NoRescan) && !(round == 1 && mode == Mode::EmptyFirst)) {
            if (mode == Mode::Baseline) {
                // RX4 distribution from the first hardware run. Frame six simulates rejection only. No rejection type was recorded.
                for (unsigned i = 0; i < 5; ++i) beacon(d, 4);
                beacon(d, 4, 6, 1);
            } else if (mode == Mode::RejectReasons) {
                for (unsigned i = 1; i <= 4; ++i) beacon(d, 4, 6, i);
                beacon(d, 4);
            } else {
                const bool low = mode == Mode::Lower || (mode == Mode::OnlyOverlap && round == 4);
                beacon(d, 2, low ? 1 : 6);
            }
        }
        if (ticks == 8 && mode == Mode::LateBeacon) {
            beacon(d, 0);
            listening = false;
            return;
        }
        unsigned when = 4;
        if (round == 1 && mode == Mode::LargeBurst) when = 301;
        if ((round == 1 && mode == Mode::Deadline) || mode == Mode::Budget) when = 4000;
        if (ticks != when || mode == Mode::NoDone || mode == Mode::TxDuring ||
            (round == 2 && mode == Mode::RepeatTimeout)) return;
        if (round == 1 && mode == Mode::StaleThenValid) {
            done(d, 0x81);
            event(d, 0, 0x23, 0, 348);
            beacon(d, 4);
        }
        if (round == 2 && mode == Mode::FutureDone) done(d, 4);
        done(d, mode == Mode::StaleOnly ? 0x81 : round);
        if (mode == Mode::Duplicate) done(d, round);
        if (mode != Mode::LateBeacon) listening = false;
    }

    template <class Device>
    bool receive(Device &d, const uint8_t *p, unsigned bytes) {
        assert(commands < 15 && d.started && d.deliveries && !d.bar[0xd4204]);
        constexpr uint8_t ids[] = {0xed,0xca,0xed,0x0f,0xed,3,3,3,0x1b,0xed,0xed,0x0f,0xed,3,0xed};
        constexpr uint8_t exts[] = {0x21,0,0x46,0,0x4e,0,0,0,0,0x46,0x46,0,0x4e,0,0x46};
        constexpr unsigned sizes[] = {4,328,4,100,76,1186,1186,1186,4,4,4,100,76,1186,4};
        const unsigned index = commands++;
        const unsigned k = !demand || index < 6 ? index : index == 6 && cancelDemand ? 8 : 14;
        const auto seq = (d.sequence + index) % 15 + 1;
        assert(bytes == sizes[k] + 64 && p[36] == ids[k] && p[37] == 0xa0 && p[38] == 1);
        assert(p[39] == seq && p[41] == exts[k] && p[43] == (exts[k] != 0));
        assert((p[0] | (unsigned(p[1]) << 8)) == bytes && p[3] == 0x41);
        assert(p[6] == 1 && p[7] == 0x80 && p[35] == 0x80);
        uint8_t expected[1186]{};
        if (k == 0) expected[1] = 1;
        if (k == 1) memcpy(expected + 8, "KeepFullPwr 1", 13);
        if (k == 2 || k == 10) expected[0] = 1;
        if (k == 3 || k == 11) {
            expected[0] = expected[1] = '0';
            expected[4] = 1;
            expected[8] = 11;
            for (unsigned i = 0; i < 11; ++i) {
                expected[12 + 8*i] = i + 1;
                expected[16 + 8*i] = 2;
            }
        }
        if (k == 4 || k == 12) {
            expected[0] = expected[1] = 1;
            expected[3] = 2;
            expected[4] = 3;
        }
        if (ids[k] == 3) {
            assert(!d.bar[0xd4308] && !d.bar[0xd430c]);
            const auto *tx = reinterpret_cast<const uint32_t *>(d.resolve(d.bar[0xd4300]));
            for (unsigned slot = 0; slot < 16; ++slot) {
                const auto *desc = tx + 4 * slot;
                assert(!desc[0] && desc[1] == 0x80000000 && !desc[2] && !desc[3]);
            }
            assert(!(d.bar[0x0f000] & 0x88000) && (d.bar[0x0f004] & 0xfff8) == 3840);
            assert((d.bar[0x21e00] & 0x80fff8) == 3840 && !(d.bar[0x21400] & 0x20800));
            expected[0] = ++round;
            expected[3] = expected[7] = 1;
            expected[6] = 0x20;
            expected[158] = 4;
            expected[159] = round == 3 ? 5 : 11;
            const unsigned first = round == 3 && mode == Mode::Lower ? 7 : 1;
            if (demand) {
                expected[159] = 0;
                for (unsigned ch = 1; ch <= 11; ++ch) {
                    if (!(demand & (1u << (ch - 1)))) continue;
                    const auto j = expected[159]++;
                    expected[160 + 2*j] = 1;
                    expected[161 + 2*j] = ch;
                }
            } else for (unsigned i = 0; i < expected[159]; ++i) {
                expected[160 + 2*i] = 1;
                expected[161 + 2*i] = i + first;
            }
            memset(expected + 1110, 0xff, 6);
        }
        if (k == 8) {
            assert((demand ? round == 1 : round == 3 && ticks >= 8) && listening);
            expected[0] = demand ? 1 : 3;
        }
        assert(!memcmp(p + 64, expected, sizes[k]));
        if (commands == failTx) return false;
        // Both indices must stay at the origin even if equal. Confirm empty descriptors again on shutdown.
        if (k == 4 && mode == Mode::TxBefore) d.bar[0xd4308] = d.bar[0xd430c] = 2;
        if (k == 4 && mode == Mode::TxLayout) d.bar[0xd4304] = 15;
        if (k == 14 && mode == Mode::TxAfter) {
            auto *tx = reinterpret_cast<uint32_t *>(d.resolve(d.bar[0xd4300]));
            tx[15 * 4 + 1] = 0;
        }
        if (ids[k] == 3) {
            listening = true;
            ticks = 0;
        }
        if (k == 8 || k == 9 || k == 14) listening = false;
        if (k == 8 && (mode == Mode::CancelDone || mode == Mode::CancelFrames ||
                       mode == Mode::CancelComplete)) done(d, demand ? 1 : 3);
        if (k == 9 && mode == Mode::CancelOnClose) done(d, 3);
        if (k == 9 && mode == Mode::Orphan) {
            const auto hole = (d.bar[0xd454c] + 3) % 64;
            auto *p = reinterpret_cast<uint32_t *>(d.resolve(d.bar[0xd4540]) + 16 * hole);
            p[1] |= 0x80000000;
        }
        if (k == 9 && mode == Mode::Reconfigure) {
            d.bar[0xf004] = 0;
            d.bar[0x21e00] = 0;
        }
        if (k == 14 && mode == Mode::AtClose) beacon(d, 2);
        if (!exts[k]) return true;
        if (k == 4 && mode == Mode::EarlyDone) done(d, 1);
        if (k == 0 && mode == Mode::Coredump) {
            event(d, 4, 0xf0, 0, 4);
            return true;
        }
        if (commands == failAck && mode == Mode::DropAck) {
            event(d, 4, 1, seq, 8);
            event(d, 4, 0xed, seq == 1 ? 15 : seq - 1, 8);
            event(d, 2, 0xed, seq, 8);
            return true;
        }
        const unsigned len = mode == Mode::LegacyAck ? 0 : mode == Mode::MalformedAck ? 3 : 8;
        // All three configuration ACKs arrived on RX4 in the first hardware run. Also cover mixed RX0/RX4 returns.
        const unsigned lane = k == 2 && mode != Mode::Normal && mode != Mode::Baseline ? 0 : 4;
        auto *a = event(d, lane, 0xed, seq, len);
        if (len == 8) {
            a[0] = mode == Mode::BadAck ? 0x61 : exts[k];
            a[4] = mode == Mode::Reject ? 1 : 0;
        }
        if (demand && k == 4 && mode == Mode::LargeBurst)
            for (unsigned i = 0; i < 34; ++i) beacon(d, 4);
        if (k == 14 && mode == Mode::AfterAck) {
            event(d, 4, 0x06, 0, 4);
            event(d, 4, 0xed, seq, 0);
        }
        if (k == 14 && mode == Mode::ConflictingAck) {
            auto *rejected = event(d, 4, 0xed, seq, 8);
            rejected[0] = exts[k];
            rejected[4] = 1;
        }
        return true;
    }
};
