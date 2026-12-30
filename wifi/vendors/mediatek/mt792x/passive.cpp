#include "passive.hpp"
#include "registers.hpp"
#include "abi/scan_session.h"

namespace wa::mt792x::runtime {
namespace {

// The four-round host regression and individual system requests each own a device session without
// association, network TX or concurrency. Completion ends listening only. Release after disabling bus
// mastering, draining and resetting.
class Survey final : private rom::Receiver {
    Lease &bus;
    rom::Rings &rings;
    BootTrace &boot;
    ScanTrace &s;
    ScanOutput *sink;
    const PassiveRequest *request;
    ScanSession session;
    unsigned lower = 0, upper = 0;
    bool collecting = false, finished = false;
    uint8_t confirmed[16]{};

    bool fail(const char *why, ScanIssue issue = ScanIssue::None) {
        boot.result = why;
        s.issue = issue;
        return false;
    }

    bool bits(unsigned addr, uint32_t mask, uint32_t required) {
        uint32_t value;
        return bus.read(addr, value) && (value & mask) == required;
    }

    bool configure(const char *step, unsigned addr, uint32_t mask, uint32_t value) {
        boot.step = step;
        s.before = s.readback = s.samples = 0;
        s.wanted = value;
        uint32_t old;
        if (value & ~mask) return fail("rx-mask");
        if (!bus.read(addr, old, &s.readFault)) return fail("rx-read");
        s.before = old & mask;
        if (s.before != value && !bus.write(addr, (old & ~mask) | value)) return fail("rx-write");
        // Write once. Exit on bus failure. Wait briefly only for valid reads preceding application.
        for (;;) {
            uint32_t current;
            if (!bus.read(addr, current, &s.readFault)) return fail("rx-readback");
            ++s.samples;
            s.readback = current & mask;
            if (s.readback == value) {
                ++s.configured;
                return true;
            }
            if (s.samples >= 5) return fail("rx-mismatch");
            if (!sleep()) return false;
            ++s.retries;
        }
    }

    bool dataIdle() {
        if (!rings.dataIdle()) return false;
        ++s.tx0Checks;
        return true;
    }

    bool ready() {
        if (!bits(reg::power, reg::sync, 0) ||
            !bits(reg::firmwareStatus, reg::n9Ready, reg::n9Ready) ||
            !bits(reg::dma, reg::dmaEnable | reg::extended, reg::dmaEnable))
            return fail("radio-state");
        return dataIdle();
    }

    bool rxSetup() {
        boot.step = "rx-setup";
        // Maximum length uses eight-byte units. Allow room for descriptor and padding on 4 KiB pages.
        constexpr uint32_t limit = 480u << 3;
        if (!ready()) return false;
        // Upstream uses ARB_SCR for MAC timing. Domain, scan request and empty TX0 constrain passive
        // scanning.
        return configure("rx-mdp", reg::mdp, reg::translation, 0) &&
               configure("rx-limit", reg::mdpSize, reg::rxLength, limit) &&
               configure("rx-dma", reg::wfDma, reg::rxLength | reg::group5, limit) &&
               configure("rx-filter", reg::filter, reg::admit | reg::reject, reg::reject);
    }

    bool ack(const WaMtkRx &r, uint8_t expected, bool &matched) {
        // Later refusal of the same sequence supersedes earlier success.
        if (!r.seq || r.seq >= sizeof(confirmed)) {
            ++s.discarded;
            return true;
        }
        if (confirmed[r.seq]) {
            if (r.command && r.command != confirmed[r.seq]) return fail("radio-cid");
            if (r.kind == WaRxKind::Rejected) return fail("radio-reject", ScanIssue::Rejected);
            ++s.discarded;
            return true;
        }
        if (!expected || r.seq != s.seq) {
            ++s.discarded;
            return true;
        }
        // Require both the distinct extended event type and this round's unique nonzero sequence.
        if (r.command && r.command != expected) return fail("radio-cid");
        if (r.kind == WaRxKind::Rejected) return fail("radio-reject", ScanIssue::Rejected);
        confirmed[r.seq] = expected;
        matched = true;
        ++s.acks;
        return true;
    }

    bool complete(const WaMtkRx &r) {
        // Cancellation has no synchronous response. Late third-round events serve diagnostics only and
        // cannot release the next round.
        if (r.token == (request ? 1 : 3) && s.cancelTx) {
            ++s.discarded;
            if (!s.cancelEvent) {
                s.cancelEvent = 1;
                s.cancelChannels = r.completed;
                s.cancelState = r.state;
                s.cancelSize = r.size;
            }
            return true;
        }
        if (!r.token || r.token > 4 || r.token < s.round) {
            ++s.discarded;
            return true;
        }
        if (r.token != s.round || !collecting || finished || !session.accepts(r.token))
            return fail("scan-order");
        s.token = r.token;
        s.size = r.size;
        s.completed = r.completed;
        s.state = r.state;
        s.version = r.version;
        // Skip cancellation after completion. Reclaim as failed while preserving actual progress.
        if (s.round == 3) return fail("cancel-race");
        const unsigned channels = request ? static_cast<unsigned>(__builtin_popcount(request->channels)) : 11u;
        if (r.completed != channels || r.state != 7)
            return fail("scan-incomplete", r.completed <= 11 ? ScanIssue::Incomplete : ScanIssue::None);
        s.firmwareBeacons += r.beacons;
        s.firmwareProbes += r.probes;
        finished = true;
        ++s.done;
        return true;
    }

    bool beacon(const rom::Packet &packet, const uint8_t *data) {
        const auto &r = packet.message;
        const uint8_t channel = r.channel;
        // Broadcasts lack scan sequences. Round three tests cancellation without delivery. Round four
        // counts only channels untouched by round three to establish fresh reception.
        if (!collecting || s.round == 3 ||
            (request && (!channel || channel > 11 || !(request->channels & (1u << (channel - 1))) ||
                         request->cancelled())) ||
            (s.round == 4 && channel >= s.cancelFirst && channel < s.cancelFirst + 5)) {
            ++s.excluded;
            ++s.discarded;
            return true;
        }
        if (!session.accepts(s.round)) return fail("scan-session");
        if (r.offset > packet.bytes || r.length < 36 || r.length > packet.bytes - r.offset ||
            r.signal >= 0 || r.signal < -110 || !channel || channel > 11)
            return fail("radio-format");
        if (sink) sink->beacon(s.round, data + r.offset, r.length, channel, r.signal);
        ++s.beacons;
        if (s.round == 4) {
            ++s.rescanBeacons;
        } else {
            if (s.round == 1) ++s.firstBeacons;
            else ++s.repeatBeacons;
            if (channel <= 5) ++lower;
            if (channel >= 7) ++upper;
        }
        return true;
    }

    bool control(const WaMtkRx &r, uint8_t expected, bool &matched) {
        switch (r.kind) {
        case WaRxKind::FirmwareFault: return fail("radio-fault");
        case WaRxKind::BadEvent: return fail("radio-format");
        case WaRxKind::Ack: case WaRxKind::Rejected: return ack(r, expected, matched);
        case WaRxKind::Done: return complete(r);
        default: ++s.discarded; return true;
        }
    }

    bool consume(unsigned ring, const rom::Packet &packet, const uint8_t *data,
                 uint8_t expected, bool &matched) override {
        const auto &r = packet.message;
        if (ring == 0) ++s.rx0;
        if (ring == 2) ++s.rx2;
        if (ring == 4) ++s.rx4;
        switch (r.kind) {
        case WaRxKind::Invalid: ++s.badFrames; return true;
        case WaRxKind::Other: ++s.discarded; return true;
        case WaRxKind::NoSignal: ++s.noSignal; return true;
        case WaRxKind::BadHeader: ++s.badHeader; ++s.badBeacons; return true;
        case WaRxKind::BadElements: ++s.badElements; ++s.badBeacons; return true;
        case WaRxKind::BadSsid: ++s.badSsid; ++s.badBeacons; return true;
        case WaRxKind::ChannelMismatch: ++s.channelMismatch; ++s.badBeacons; return true;
        case WaRxKind::Beacon: return beacon(packet, data);
        default: break;
        }
        // Data queue bytes cannot acknowledge commands. Scan broadcasts may arrive on any of three queues.
        if (ring == 2) {
            ++s.discarded;
            return true;
        }
        // Check the full batch for errors after acknowledgment. Preserve matched results across unrelated
        // events, especially MAC shutdown replies.
        const bool hadAck = matched;
        const bool ok = control(r, expected, matched);
        if ((hadAck || s.off == 2) && ok) return true;
        s.lastEvent = r.event;
        s.lastExt = r.ext;
        s.lastSequence = r.seq;
        s.lastSize = r.size;
        s.lastBytes = packet.bytes;
        s.lastFrame = packet.frame;
        s.lastBody = packet.body;
        s.lastCommand = r.command;
        return ok;
    }

    // Rotate across three queues to keep broadcasts from starving RX4 completions. Bound each poll and
    // total wait.
    bool pump(uint8_t expected, bool &matched, bool &empty) {
        constexpr unsigned lanes[] = {0, 4, 2};
        empty = false;
        for (unsigned round = 0; round < 16; ++round) {
            bool any = false;
            for (auto ring : lanes) {
                bool received;
                if (!rings.observe(ring, *this, expected, matched, received)) {
                    // Descriptor return can fail after callback. Report as transport failure.
                    if (!received) s.issue = ScanIssue::None;
                    return false;
                }
                if (!received) continue;
                any = true;
            }
            if (!any) {
                empty = true;
                break;
            }
        }
        return true;
    }

    bool sleep() {
        if (s.waits >= 7000) return fail("radio-budget", ScanIssue::Timeout);
        ++s.waits;
        bus.sleepMs(1);
        return true;
    }

    bool send(Op op, const char *step) {
        boot.step = step;
        if (s.txDone >= 15) return fail("scan-policy");
        s.op = s.txDone + 1;
        if (!ready()) return false;
        // Sequences 1..15 wrap after boot. Never reuse among the fifteen runtime commands. Match extended
        // events and check the independent payload token for scans.
        s.seq = (boot.sequence + s.txDone) % 15 + 1;
        const uint16_t channels = request && (op == Op::Listen || op == Op::Cancel) ? request->channels : 0;
        if (!rings.issue(op, static_cast<uint8_t>(s.seq), s, channels)) return false;
        if (op == Op::Domain) s.passive |= 1;
        if (scanning(op)) {
            s.passive |= 2;
            ++s.sent;
        }
        const auto ext = extension(op);
        if (!ext) return true;
        for (unsigned n = 0; n <= 1000; ++n) {
            bool matched = false, empty;
            if (!pump(ext, matched, empty)) return false;
            if (matched) return true;
            if (n != 1000 && !sleep()) return false;
        }
        return fail("radio-timeout", ScanIssue::Timeout);
    }

    // Consume delayed records and check descriptors and both indices. Elapsed time cannot establish
    // drainage.
    bool drain(bool disabled) {
        boot.step = "drain";
        unsigned stable = 0;
        for (unsigned n = 0; n <= 100; ++n) {
            const auto before = s.rx0 + s.rx2 + s.rx4;
            bool ignored = false, empty, synced = false;
            if (!pump(0, ignored, empty)) return false;
            if (!rings.drained(s.progress, synced)) return false;
            if (!empty || !synced || before != s.rx0 + s.rx2 + s.rx4) stable = 0;
            else if (++stable == (disabled ? 5u : 2u)) {
                ++s.drains;
                return true;
            }
            if (n != 100 && !sleep()) return false;
        }
        return fail("drain-timeout", ScanIssue::Busy);
    }

    bool begin(Op op, const char *step) {
        boot.step = step;
        const auto tag = scanNumber(op);
        if (!tag || !(s.passive & 1) || tag != s.sent + 1 ||
            s.configured != (tag == 4 ? 8u : 4u)) return fail("scan-policy");
        bool ignored = false, empty;
        if (!pump(0, ignored, empty)) return false;
        // Drain pending batches within existing deadlines. Exclude broadcasts preceding listening.
        if (!empty && !drain(false)) return false;
        if (!session.begin(tag)) return fail("scan-session");
        s.round = tag;
        finished = false;
        if (!send(op, step)) return false;
        collecting = true;
        return true;
    }

    bool release() {
        if (!session.release(s.round)) return fail("scan-session");
        ++s.released;
        return true;
    }

    bool sample(Op op, const char *step) {
        if (!begin(op, step)) return false;
        bool ignored = false, empty;
        for (unsigned n = 0; n <= 4000; ++n) {
            if (!(n % 16) && !ready()) return false;
            if (!pump(0, ignored, empty)) return false;
            if (finished) {
                // Completion may arrive before the final broadcast batch on another queue.
                for (unsigned tail = 0; tail < 10; ++tail)
                    if (!sleep() || !pump(0, ignored, empty)) return false;
                collecting = false;
                if (!session.complete(s.round)) return fail("scan-session");
                if (sink) sink->finish(s.round, false);
                return drain(false) && release();
            }
            if (request && request->cancelled()) {
                // Consume available completions before canceling. Confirm shutdown, drain and reset after
                // submission.
                collecting = false;
                if (!session.cancel(1)) return fail("scan-session");
                sink->finish(1, true);
                if (!send(Op::Cancel, "cancel")) return false;
                s.cancelTx = 1;
                return true;
            }
            if (n != 4000 && !sleep()) return false;
        }
        return fail("scan-timeout", ScanIssue::Timeout);
    }

    bool open() {
        return send(Op::MacOn, "mac-on") && send(Op::Domain, "domain") &&
               send(Op::RxPath, "rx-path") && rxSetup();
    }

    bool close() {
        if (!send(Op::MacOff, "mac-off")) return false;
        ++s.off;
        return dataIdle() && drain(true);
    }

    bool interruptScan() {
        // Separate canceled and rescanned channels. Prefer the busier previous broadcast group and always
        // retain channel 6.
        s.cancelFirst = lower > upper ? 7 : 1;
        const auto plan = s.cancelFirst == 1 ? Op::BriefLow : Op::BriefHigh;
        if (!begin(plan, "brief") || !ready()) return false;
        bool ignored = false, empty = false;
        for (unsigned n = 0; n <= 8; ++n) {
            if (!pump(0, ignored, empty)) return false;
            if (n != 8 && !sleep()) return false;
        }
        if (!empty) return fail("scan-backlog", ScanIssue::Busy);
        boot.step = "cancel";
        collecting = false;
        if (!session.cancel(3) || session.accepts(3) || !session.blocked(4))
            return fail("scan-session");
        s.blocked = 1;
        if (sink) sink->finish(s.round, true);
        if (!send(Op::Cancel, "cancel")) return false;
        s.cancelTx = 1;
        // Observe possible completions. Neither event presence, command writeback nor timeout proves
        // quiescence.
        for (unsigned n = 0; n < 20; ++n) {
            if (!sleep() || !pump(0, ignored, empty)) return false;
        }
        // No associated home channel. Confirm shutdown and empty TX0, then drain RX before release.
        return close() && release();
    }

    bool series() {
        if (!boot.msiProven || !boot.capabilities || !(boot.bands & 1) ||
            boot.streams != 2 || !boot.hasAddress || s.op) return fail("radio-capability");
        if (request) {
            if (!request->channels || request->channels > 0x7ff) return fail("scan-policy");
            if (request->cancelled()) return true;
        }
        if (!send(Op::Calibration, "calibration") || !send(Op::Awake, "awake") || !open()) return false;
        if (request) {
            if (request->cancelled()) return close();
            return sample(Op::Listen, "listen") && close() && (!s.cancelTx || release());
        }
        if (!sample(Op::Listen, "listen") || !sample(Op::Repeat, "repeat") ||
            !interruptScan() || !open() || !sample(Op::Rescan, "rescan") || !close())
            return false;
        boot.step = "survey";
        if (!s.firstBeacons && !s.repeatBeacons) return fail("scan-empty");
        if (!s.rescanBeacons) return fail("rescan-empty");
        return true;
    }

public:
    Survey(Lease &lease, rom::Rings &transport, BootTrace &fw, ScanTrace &trace, ScanOutput *output)
        : bus(lease), rings(transport), boot(fw), s(trace), sink(output),
          request(output ? output->request() : nullptr) {}

    bool run() {
        boot.step = "radio";
        const bool ok = series();
        session.stop();
        return ok;
    }
};

} // namespace

bool listen(Lease &bus, rom::Rings &rings, BootTrace &boot, ScanTrace &scan, ScanOutput *sink) {
    return Survey(bus, rings, boot, scan, sink).run();
}

} // namespace wa::mt792x::runtime
