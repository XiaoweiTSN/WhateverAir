#include "fixture.hpp"

namespace {
void success(bool skip, Error error = Error::None, unsigned busy = 0) {
    Fixture f;
    f.card.grant = skip ? 1 : 2;
    f.card.error = error;
    f.card.busy = busy;
    f.card.delay = 2;
    assert(f.run().failure == Failure::None);
    assert(f.trace.attempts == busy + 1 && f.trace.released == !skip);
    // The last two replies arrive on RX4. Reset discards unrelated events left on RX0.
    if (error == Error::Reorder) assert(f.trace.skipped + 2 == f.trace.replies * 2);
    if (error == Error::None && !busy) {
        for (const auto &row : f.card.trace)
            printf("%u %u %u %u\n", row[0], row[1], row[2], row[3]);
    }
}

void faults() {
    for (auto origin : {Origin::Cold, Origin::AfterReset}) {
        for (unsigned state = 0; state < 8; ++state) {
            Fixture f;
            f.card.bar[0xe00f0] = state;
            Boot stage(f, rom::images(), f.trace);
            const bool allowed = state == 1 || (!state && origin == Origin::AfterReset);
            const auto e = inspect(f, &stage, origin);
            assert(e.fwState == state && e.released && !e.rollback);
            assert(e.failure == (allowed ? Failure::None : Failure::Baseline));
            assert(f.masterAttempts == unsigned(allowed) && f.released == allowed);
        }
    }
    for (auto error : {Error::NoReset, Error::NoExitReset, Error::NoMaster, Error::NoMapping,
            Error::NoBinding, Error::NoIrq, Error::NoStatus, Error::WrongSeq, Error::WrongEvent,
            Error::BadBody, Error::Short, Error::Long, Error::Split, Error::BadAddress,
            Error::Silent, Error::NoTx, Error::NoIndex, Error::BadIndex, Error::NoStart,
            Error::NoReady, Error::Flicker, Error::Flood, Error::Stale, Error::Release,
            Error::Oversize, Error::LostPage}) {
        Fixture f;
        f.card.error = error;
        auto e = f.run();
        assert(e.failure != Failure::None);
        if (!f.trace.msiProven) assert(!f.trace.ramBlocks && !f.trace.patchBlocks);
        if (error == Error::NoIrq || error == Error::NoStatus)
            assert(!f.card.acquired && f.card.releases == 1 && !f.trace.msiProven);
        if (error == Error::NoExitReset) assert(e.rollback & ResetUnconfirmed);
        if (error == Error::LostPage) assert(f.card.bar[0xfe24c] == 0xabc);
    }
    for (auto error : {Error::MasterStuck, Error::Pending, Error::Busy, Error::NoUnbind,
                       Error::NoUnmap}) {
        Fixture f;
        f.card.error = error;
        assert(f.run().quarantined && !f.released);
    }
    for (unsigned nth = 1; nth <= 11; ++nth) {
        Fixture f;
        f.card.failReply = nth;
        assert(f.run().failure == Failure::Transfer && f.card.sequence == nth);
        Fixture g;
        g.card.error = Error::Rejected;
        g.card.reject = nth;
        assert(g.run().failure == Failure::Transfer);
        if (nth == 2 || nth == 3) assert(g.card.releases == 1);
    }
    for (unsigned nth = 1; nth <= 235; ++nth) {
        Fixture f;
        f.card.failTx = nth;
        assert(f.run().failure == Failure::Transfer && f.card.trace.size() == nth - 1);
    }
    for (unsigned op = 0; op < 6; ++op) {
        Fixture f;
        if (op == 0) f.card.busy = 5;
        if (op == 1) f.card.grant = 3;
        if (op == 2) f.card.bar[0xe00f0] = 3;
        if (op == 3) f.card.bar[0x40204] = 0x11;
        if (op == 4) f.config = 4;
        if (op == 5) f.card.bar[0xd4208] = 1;
        assert(f.run().failure != Failure::None && !f.card.releases && !f.trace.ramBlocks);
        if (op >= 2) assert(!f.card.resets && !f.trace.pages);
    }
    // After queue verification, the last read before bus mastering detects a change in address mode or engine state.
    for (auto bits : {1u << 26, 1u, 2u, 4u, 8u}) {
        Fixture f;
        f.lateDmaBits = bits;
        const auto e = f.run();
        assert(e.failure == Failure::Transfer && !e.rollback && !f.lateDmaBits);
        assert(!strcmp(f.trace.result, "master-enable") && !f.masterAttempts && f.released);
    }
    // Initial configuration reads back correctly, but readback after TX fails. Never store the offline sentinel as a signed index.
    for (auto invalid : {UINT32_MAX, 0xdeadfeedu, 0xdeadbeefu, 0x80000001u}) {
        Fixture f;
        f.injectAt = 0xd441c;
        f.injectSample = 2;
        f.replacement = invalid;
        assert(f.run().failure == Failure::Transfer);
        assert(!strcmp(f.trace.result, "tx-index") && f.trace.dmaIndex == UINT32_MAX);
        assert(!f.trace.txDone && f.released);
    }
    Fixture bad;
    auto images = rom::images();
    images.regions[3].length = UINT32_MAX;
    assert(bad.run(images).failure == Failure::Transfer && !bad.trace.pages);
}

void idleRings() {
    unsigned cases = 0;
    for (unsigned i = 0; i < 8; ++i) {
        const unsigned base = unused[i];
        // Nonzero capacity, nonzero reserved bits and both together each triggered the previous build's error path.
        for (auto count : {16u, 0x1000u, 0x8fffu}) {
            Fixture f;
            f.card.bar[base + 4] = count;
            assert(f.run().failure == Failure::None);
            assert(f.card.bar[base + 4] == count);
            assert(f.trace.idleSized == ((count & 0xfff) ? 1u << i : 0));
            assert(f.trace.idleReserved == ((count & 0xf000) ? 1u << i : 0));
            assert(f.trace.idleSlots == (count & 0xfff));
            ++cases;
        }
        for (unsigned sample : {1u, 2u}) {
            for (unsigned word = 0; word < 4; ++word) {
                for (unsigned replacement : {0xffffffffu, 0xdeadfeedu, 0xdeadbeefu, 1u}) {
                    Fixture f;
                    f.injectAt = base + word * 4;
                    f.injectSample = sample;
                    f.replacement = replacement;
                    const auto e = f.run();
                    assert(e.failure == Failure::Transfer && !e.rollback && e.released);
                    assert(!f.masterAttempts && !f.card.master && !f.trace.txDone);
                    assert(f.released && !f.trace.irqs && f.trace.stopped && f.trace.unmapped);
                    const auto &q = f.trace.queue;
                    assert(q.number == ((base >> 4) & 15) && q.rx == (i >= 6));
                    if (replacement != 1) {
                        assert(!strcmp(f.trace.result, "ring-read") && q.words == word);
                    } else if (word == 1) {
                        assert(!strcmp(f.trace.result, "ring-drift") && q.words == 4);
                    } else {
                        assert(!strcmp(f.trace.result, "ring-stale") && q.words == 4);
                        assert(q.baseSet == (word == 0) && q.cpu == (word == 2) && q.device == (word == 3));
                    }
                    ++cases;
                }
            }
        }
        Fixture stale;
        stale.card.bar[base] = 0x500000;
        stale.card.bar[base + 4] = 16;
        assert(stale.run().failure == Failure::Transfer && !stale.masterAttempts);
        assert(stale.trace.queue.baseSet == 1 && stale.trace.queue.slots == 16);
        ++cases;
    }
    Fixture all;
    for (auto base : unused) all.card.bar[base + 4] = 0x1010;
    assert(all.run().failure == Failure::None && all.trace.idleSized == 255 &&
           all.trace.idleReserved == 255 && all.trace.idleSlots == 16);
    fprintf(stderr, "Idle queues passed %u double-sampling, address, capacity, index and read failure checks\n", cases + 1);
}

struct Demand final : ScanOutput {
    PassiveRequest plan{};
    bool cancelOnFrame = false, cancelled = false;
    unsigned frames = 0, terminal = 0;
    const PassiveRequest *request() const override { return &plan; }
    void beacon(uint8_t tag, const uint8_t *, unsigned, uint8_t ch, int8_t) override {
        assert(tag == 1 && ch == 6 && (plan.channels & 32) && !terminal);
        ++frames;
        if (cancelOnFrame) plan.cancel();
    }
    void finish(uint8_t tag, bool stopped) override {
        assert(tag == 1 && ++terminal == 1);
        cancelled = stopped;
    }
};

void onDemand() {
    using Mode = RadioCard::Mode;
    for (unsigned mask : {0u, 1u, 32u, 0x421u, 0x7ffu, 0x800u}) {
        for (unsigned action = 0; action < 6; ++action) {
            Fixture f;
            Demand sink;
            sink.plan.channels = mask;
            auto &radio = f.card.radio;
            radio.demand = mask;
            if (action == 1) sink.plan.cancel();
            if (action == 2 && (mask & 32)) {
                radio.cancelDemand = sink.cancelOnFrame = true;
                radio.mode = Mode::CancelDone;
            }
            if (action == 3) radio.mode = Mode::NoFrames;
            if (action == 4) radio.mode = Mode::Partial;
            if (action == 5) radio.mode = Mode::NoDone;
            ScanTrace s{};
            const auto e = f.run(rom::images(), &s, &sink);
            assert(!e.rollback && e.released && f.trace.stopped && f.trace.unmapped);
            if (action < 4 || !mask || mask > 0x7ff) assert(s.issue == ScanIssue::None);
            if (!mask || mask > 0x7ff) {
                assert(!strcmp(f.trace.result, "scan-policy") && !s.op);
            } else if (action == 1) {
                assert(e.failure == Failure::None && !s.op && !sink.terminal);
            } else if (action >= 4) {
                assert(e.failure != Failure::None && !sink.terminal);
                assert(!strcmp(f.trace.result, action == 4 ? "scan-incomplete" : "scan-timeout"));
                assert(s.issue == (action == 4 ? ScanIssue::Incomplete : ScanIssue::Timeout));
            } else {
                assert(e.failure == Failure::None && s.off == 1 && s.acks == 4 && s.sent == 1);
                assert(sink.frames == ((mask & 32) && action != 3));
                assert(sink.terminal == 1 && sink.cancelled == radio.cancelDemand);
                assert(s.released == 1 && s.cancelTx == radio.cancelDemand && s.done == !s.cancelTx);
                assert(s.cancelEvent == radio.cancelDemand);
            }
        }
    }
    fprintf(stderr, "Single listen passed 36 subset, cancellation, late event, refusal and timeout cleanup checks\n");
}

void survey() {
    using Mode = RadioCard::Mode;
    unsigned cases = 0;
    for (auto mode : {Mode::Normal, Mode::ShortDone, Mode::LegacyAck, Mode::LateBeacon,
                      Mode::LargeBurst, Mode::StaleThenValid, Mode::AfterAck, Mode::RxDelayed,
                      Mode::Deadline, Mode::Baseline, Mode::Lower, Mode::EmptyFirst, Mode::Reconfigure,
                      Mode::RejectReasons, Mode::CancelDone, Mode::CancelOnClose, Mode::CancelLate,
                      Mode::CancelFrames, Mode::DrainDelayed, Mode::LateCloseAck, Mode::CancelComplete}) {
        for (auto grant : {1u, 2u}) {
            for (auto busy : {0u, 4u}) {
                Fixture f;
                f.card.grant = grant;
                f.card.busy = busy;
                f.card.radio.mode = mode;
                f.card.bar[0x21400] = 0x20840;
                f.card.bar[0xf000] = 0x88000;
                f.card.bar[0x21e00] = 0x80fff8;
                f.card.bar[0x20c80] = UINT32_MAX;
                ScanTrace s{};
                const auto e = f.run(rom::images(), &s);
                assert(e.failure == Failure::None && f.released && !f.card.radio.listening);
                assert(f.trace.txDone == (grant == 1 ? 198 : 235) + busy);
                assert(f.card.radio.commands == 15 && s.op == 15 && s.txDone == 15 && s.acks == 7);
                assert(s.txReturned && s.txIndex == f.trace.txIndex + 15 && s.dmaIndex == s.txIndex);
                assert(s.seq == f.trace.sequence && s.lastSequence == s.seq);
                assert(s.lastEvent == 0xed && !s.lastExt);
                assert(s.lastSize == (mode == Mode::LegacyAck ? 0u : 8u));
                assert(s.lastCommand == (mode == Mode::LegacyAck ? 0u : 0x46u));
                assert(s.sent == 4 && s.done == 3 && s.token == 4 && s.passive == 3 && s.off == 2);
                assert(s.cancelTx == 1 && s.blocked == 1 && s.released == 4 && s.drains == 5);
                assert(s.cancelFirst == (mode == Mode::Lower ? 7u : 1u));
                const bool cancelledEvent = mode == Mode::CancelDone || mode == Mode::CancelFrames ||
                                            mode == Mode::CancelLate || mode == Mode::CancelOnClose ||
                                            mode == Mode::CancelComplete;
                assert(s.cancelEvent == cancelledEvent);
                assert(s.cancelChannels == (mode == Mode::CancelComplete ? 5u : unsigned(cancelledEvent)));
                assert(s.cancelState == (mode == Mode::CancelComplete ? 7u : cancelledEvent ? 6u : 0u));
                assert(s.cancelSize == (cancelledEvent ? 476u : 0u));
                if (mode == Mode::DrainDelayed) assert(f.card.radio.drainReads >= 9);
                const auto firstTicks = mode == Mode::Deadline ? 4000u : mode == Mode::LargeBurst ? 301u : 4u;
                assert(s.tx0Checks == 23 + firstTicks / 16);
                assert(s.configured == 8 && f.card.radio.limitWrites == (mode == Mode::Reconfigure ? 2u : 1u));
                assert(s.retries == (mode == Mode::RxDelayed ? 4u : 0u));
                assert(s.completed == 11 && s.state == 7 && s.version == (mode == Mode::Baseline ? 4u : 3u));
                assert(s.firmwareBeacons == (mode == Mode::Baseline ? 18u : 27u));
                assert(s.firmwareProbes == s.firmwareBeacons);
                assert(s.size == (mode == Mode::ShortDone ? 348 : 476));
                assert(s.firstBeacons == (mode == Mode::LargeBurst ? 4200u : mode == Mode::EmptyFirst ? 0u :
                       mode == Mode::StaleThenValid ? 2u : mode == Mode::Baseline ? 5u : 1u));
                assert(s.repeatBeacons == (mode == Mode::Baseline ? 5u : 1u));
                assert(s.rescanBeacons == s.repeatBeacons && s.beacons == s.firstBeacons + s.repeatBeacons + s.rescanBeacons);
                assert(s.rx0 + s.rx2 + s.rx4 == 10 + s.beacons + s.discarded + s.badBeacons);
                if (mode == Mode::Normal) assert(!s.rx0 && s.rx4 == 10 && s.rx2 == 3);
                if (mode == Mode::Baseline)
                    assert(!s.rx0 && s.rx4 == 28 && !s.rx2 && s.badBeacons == 3 && s.channelMismatch == 3);
                if (mode == Mode::RejectReasons)
                    assert(s.badBeacons == 12 && s.badHeader == 3 && s.badElements == 3 && s.badSsid == 3 &&
                           s.channelMismatch == 3);
                assert(s.excluded == (mode == Mode::CancelFrames || mode == Mode::CancelLate ? 1u : 0u));
                assert(s.discarded == (mode == Mode::StaleThenValid || mode == Mode::AfterAck ? 2u :
                       mode == Mode::CancelLate ? 4u : mode == Mode::CancelFrames ? 2u :
                       mode == Mode::LateCloseAck ? 1u : unsigned(cancelledEvent)));
                ++cases;
            }
        }
    }
    struct FailureCase { Mode mode; const char *reason; };
    constexpr FailureCase failures[] = {
        {Mode::BadAck,"radio-cid"}, {Mode::Reject,"radio-reject"},
        {Mode::MalformedAck,"radio-format"}, {Mode::Coredump,"radio-fault"},
        {Mode::EarlyDone,"scan-order"}, {Mode::StaleOnly,"scan-timeout"},
        {Mode::NoDone,"scan-timeout"}, {Mode::Malformed,"radio-format"},
        {Mode::Partial,"scan-incomplete"}, {Mode::Cancelled,"scan-incomplete"},
        {Mode::Duplicate,"scan-order"}, {Mode::WrongQueue,"scan-timeout"},
        {Mode::NoFrames,"scan-empty"}, {Mode::BadBeacon,"scan-empty"},
        {Mode::NoSignal,"scan-empty"}, {Mode::Fcs,"scan-empty"},
        {Mode::WrongChannel,"scan-empty"}, {Mode::Address,"rx-descriptor"},
        {Mode::Split,"rx-descriptor"}, {Mode::TxBefore,"tx0-index"}, {Mode::TxDuring,"tx0-index"},
        {Mode::TxAfter,"tx0-slot"}, {Mode::TxRead,"tx0-read"}, {Mode::TxLayout,"tx0-config"},
        {Mode::RxUnreadable,"rx-read"}, {Mode::RxLost,"rx-readback"},
        {Mode::RxStuck,"rx-mismatch"}, {Mode::FilterStuck,"rx-mismatch"},
        {Mode::Flood,"scan-timeout"}, {Mode::OneStream,"radio-capability"},
        {Mode::NoBand,"radio-capability"}, {Mode::NoAddress,"radio-capability"},
        {Mode::AtClose,"scan-empty"}, {Mode::ConflictingAck,"radio-reject"},
        {Mode::CancelRace,"cancel-race"}, {Mode::OnlyOverlap,"rescan-empty"},
        {Mode::NoRescan,"rescan-empty"}, {Mode::RepeatTimeout,"scan-timeout"},
        {Mode::DrainHeld,"drain-timeout"}, {Mode::DrainRead,"drain-read"},
        {Mode::DrainIndex,"drain-index"}, {Mode::ReopenLost,"rx-read"},
        {Mode::FutureDone,"scan-order"}, {Mode::Budget,"radio-budget"},
        {Mode::DelayedReject,"radio-reject"}, {Mode::DelayedMismatch,"radio-cid"},
        {Mode::Orphan,"drain-timeout"}
    };
    for (const auto &fault : failures) {
        Fixture f;
        ScanTrace s{};
        f.card.radio.mode = fault.mode;
        const auto e = f.run(rom::images(), &s);
        if (e.failure != Failure::Transfer || strcmp(f.trace.result, fault.reason))
            fprintf(stderr, "Simulation %u expected %s, got %s/%s at operation %u\n", unsigned(fault.mode),
                    fault.reason, f.trace.step, f.trace.result, s.op);
        assert(e.failure == Failure::Transfer && !strcmp(f.trace.result, fault.reason));
        assert(!e.rollback && e.released && !e.quarantined && f.trace.stopped && f.trace.unmapped);
        if (!strcmp(fault.reason, "scan-empty"))
            assert(s.sent && s.done && s.off && !s.beacons && s.firmwareBeacons);
        if (!strcmp(fault.reason, "radio-capability")) assert(!f.card.radio.commands);
        if (fault.mode == Mode::TxBefore || fault.mode == Mode::TxRead || fault.mode == Mode::TxLayout)
            assert(!s.sent && s.tx0Checks == 5 && s.passive == 1);
        if (fault.mode == Mode::TxDuring) assert(s.sent && !s.off && s.tx0Checks == 8);
        if (fault.mode == Mode::TxAfter) assert(s.sent == 4 && s.off == 2 && s.tx0Checks == 22);
        if (fault.mode == Mode::CancelRace) assert(s.sent == 3 && s.txDone == 8 && !s.cancelTx && !s.off);
        if (fault.mode == Mode::OnlyOverlap)
            assert(s.firstBeacons && s.repeatBeacons && !s.rescanBeacons && s.excluded == 1);
        if (fault.mode == Mode::DrainHeld || fault.mode == Mode::DrainRead || fault.mode == Mode::DrainIndex)
            assert(s.sent == 3 && s.cancelTx && s.off == 1 && s.released == 2 && s.progress.lane == 4);
        if (fault.mode == Mode::ReopenLost) assert(s.sent == 3 && s.configured == 6 && s.released == 3);
        if (fault.mode == Mode::Orphan)
            assert(s.progress.available && s.progress.device == s.progress.tail && s.released == 2);
        if (fault.mode == Mode::DelayedReject || fault.mode == Mode::DelayedMismatch)
            assert(s.txDone == 10 && s.acks == 4 && s.off == 1 && s.released == 2);
        if (fault.mode == Mode::RxUnreadable) assert(s.readFault == ReadFault::DeadFeed);
        if (fault.mode == Mode::RxLost) assert(s.readFault == ReadFault::DeadBeef);
        if (fault.mode == Mode::RxStuck || fault.mode == Mode::FilterStuck)
            assert(s.samples == 5 && s.retries == 4 && s.readback != s.wanted && !s.sent);
        ++cases;
    }
    for (unsigned op : {1u, 3u, 5u, 10u, 11u, 13u, 15u}) {
        Fixture f;
        ScanTrace s{};
        f.card.radio.mode = Mode::DropAck;
        f.card.radio.failAck = op;
        assert(f.run(rom::images(), &s).failure == Failure::Transfer && f.released);
        assert(!strcmp(f.trace.result, "radio-timeout") && s.op == op && s.discarded == 3);
        ++cases;
    }
    for (unsigned op = 1; op <= 15; ++op) {
        Fixture f;
        ScanTrace s{};
        f.card.radio.failTx = op;
        assert(f.run(rom::images(), &s).failure == Failure::Transfer && f.released);
        assert(!strcmp(f.trace.result, "tx-timeout") && s.op == op && s.txDone == op - 1);
        ++cases;
    }
    // Fail the initial read, write and readback of each configuration register separately. Retries must not mask bus failures.
    constexpr unsigned regs[] = {0xf000, 0xf004, 0x21e00, 0x21400};
    constexpr const char *steps[] = {"rx-mdp", "rx-limit", "rx-dma", "rx-filter"};
    for (unsigned i = 0; i < 4; ++i) {
        Fixture unavailable;
        ScanTrace blocked{};
        unavailable.rejectRead = regs[i];
        const auto failed = unavailable.run(rom::images(), &blocked);
        assert(failed.failure == Failure::Transfer && !failed.rollback && failed.released);
        assert(blocked.readFault == ReadFault::Unavailable && !blocked.sent);
        assert(!strcmp(unavailable.trace.result, "rx-read") && !strcmp(unavailable.trace.step, steps[i]));
        ++cases;
        for (unsigned fault = 0; fault < 3; ++fault) {
            Fixture f;
            ScanTrace s{};
            f.card.bar[0xf000] = 0x88000;
            if (fault == 1) f.rejectWrite = regs[i];
            else {
                f.injectAt = regs[i];
                f.injectSample = fault == 0 ? 1 : 2;
                f.replacement = UINT32_MAX;
            }
            auto e = f.run(rom::images(), &s);
            assert(e.failure == Failure::Transfer && !e.rollback && e.released && !e.quarantined);
            assert(f.trace.unmapped && f.trace.stopped && !s.sent && !s.off && s.configured == i);
            assert(s.op == 5 && s.acks == 3 && s.seq == 1 && s.passive == 1 && !s.samples && !s.retries);
            // Match the last hardware snapshot before RX setup, including TX17 sequence wrap.
            assert(s.txDone == 5 && s.txRing == 17 && s.txIndex == 16 && s.dmaIndex == 16 && s.txReturned);
            assert(!s.rx0 && !s.rx2 && s.rx4 == 3 && s.lastEvent == 0xed && !s.lastExt);
            assert(s.lastSequence == 1 && s.lastCommand == 0x4e && s.lastSize == 8 &&
                   s.lastBytes == 44 && s.lastFrame == 44 && s.lastBody == 20);
            assert(!strcmp(f.trace.step, steps[i]));
            assert(s.readFault == (fault == 1 ? ReadFault::None : ReadFault::AllOnes));
            assert(!strcmp(f.trace.result, fault == 0 ? "rx-read" : fault == 1 ? "rx-write" : "rx-readback"));
            ++cases;
        }
    }
    for (auto error : {Error::MasterStuck, Error::Pending, Error::Busy,
                       Error::NoUnbind, Error::NoUnmap}) {
        Fixture f;
        ScanTrace s{};
        f.card.error = error;
        const auto e = f.run(rom::images(), &s);
        assert(s.done && s.off && e.quarantined && !f.released && e.rollback);
        ++cases;
    }
    fprintf(stderr, "Passive scan simulation passed %u command, wrap, queue, completion, listen and teardown cases\n", cases);
}

void sweep(bool withScan) {
    Fixture baseline;
    ScanTrace clear{};
    assert(baseline.run(rom::images(), withScan ? &clear : nullptr).failure == Failure::None);
    for (unsigned n = 1; n <= baseline.accesses; ++n) {
        Fixture gone;
        ScanTrace a{}, b{};
        gone.remove = n;
        assert(gone.run(rom::images(), withScan ? &a : nullptr).failure != Failure::None);
        Fixture fault;
        fault.fail = n;
        const auto e = fault.run(rom::images(), withScan ? &b : nullptr);
        if (e.failure == Failure::None) {
            // A transient read error requires a subsequent real reply or proof of full shutdown.
            assert(!e.rollback && fault.trace.msiProven && fault.trace.txDone == 235);
            if (withScan) assert(b.done == 3 && b.rescanBeacons && b.off == 2 && b.acks == 7);
        }
    }
    fprintf(stderr, "WFDMA %s simulation checked %u access errors or disconnects\n",
            withScan ? "with scan" : "boot only", baseline.accesses * 2);
}
} // namespace

int main() {
    success(false);
    success(true);
    success(false, Error::Reorder);
    success(false, Error::RomZero, 4);
    success(true, Error::ResetOwned, 4);
    faults();
    idleRings();
    onDemand();
    survey();
    sweep(false);
    sweep(true);
}
