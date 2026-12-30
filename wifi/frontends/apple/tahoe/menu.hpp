#pragma once

#include "bridge/passive.hpp"
#include "abi/tahoe.h"

namespace wa::tahoe {

// Copy bounded 201 messages before returning DMA pages. Queue mail after the device transaction. Keep one
// pending batch to avoid waiting on Apple's control queue with borrowed RX pages.
struct Batch final : ScanOutput {
    // Store actual lengths instead of reserving 2 KiB per short broadcast. Derive offset capacity from
    // storage.
    static constexpr unsigned header = 0x44, storage = 50 * 1024;
    struct Message { uint16_t offset, size; };
    static_assert(storage < 65536);
    alignas(4) uint8_t bytes[storage]{};
    Message messages[storage / header]{};
    WaInventory inventory{};
    WaFilter filter{};
    PassiveRequest plan{};
    unsigned used = 0, duplicates = 0;
    unsigned count = 0, filtered = 0, omitted = 0, invalid = 0, finished = 0;

    static void wipe(void *data, unsigned bytes) {
        auto *p = static_cast<volatile uint8_t *>(data);
        while (bytes--) *p++ = 0;
    }
    void clear() {
        wipe(bytes, sizeof bytes);
        wipe(messages, sizeof messages);
        wipe(&inventory, sizeof inventory);
        wipe(&filter, sizeof filter);
        used = duplicates = count = filtered = omitted = invalid = finished = 0;
        plan.channels = 0;
        __atomic_store_n(&plan.stop, false, __ATOMIC_RELEASE);
    }
    const PassiveRequest *request() const override { return &plan; }
    // Merge only same-scan channel, BSSID and name matches. Preserve distinct same-name APs and later name
    // disclosures.
    bool repeated(const uint8_t *next) const {
        for (unsigned i = 0; i < count; ++i) {
            const auto *prev = bytes + messages[i].offset;
            if (prev[0x27] == next[0x27] && prev[0x26] == next[0x26] &&
                !__builtin_memcmp(prev + 0x29, next + 0x29, 6) &&
                !__builtin_memcmp(prev + 6, next + 6, next[0x26])) return true;
        }
        return false;
    }
    void beacon(uint8_t tag, const uint8_t *frame, unsigned length,
                uint8_t channel, int8_t signal) override {
        if (plan.cancelled()) return;
        if (tag != 1 || finished || !frame || length < 36) { ++invalid; return; }
        encode(frame,length,channel,signal,&filter);
    }
    void encode(const uint8_t *frame, unsigned length, uint8_t channel, int8_t signal,
                const WaFilter *criteria) {
        if (length < 36 || length > 36 + 0x800) { ++omitted; return; }
        const unsigned sizeNeeded = header + (length - 36);
        const unsigned stride = (sizeNeeded + 3) & ~3u;
        if (stride > storage - used) { ++omitted; return; }
        auto *slot = bytes + used;
        const auto size = wa_tahoe_result(frame, length, channel, signal, slot, sizeNeeded, &inventory, criteria);
        if (size == 1) { ++filtered; return; }
        if (size != sizeNeeded || slot[0x26] > 32) { ++invalid; return; }
        if (repeated(slot)) { ++duplicates; return; }
        messages[count++] = {static_cast<uint16_t>(used), static_cast<uint16_t>(size)};
        used += stride;
    }
    void finish(uint8_t tag, bool cancelled) override {
        if (tag != 1 || finished) { ++invalid; return; }
        finished = cancelled ? 2 : 1;
    }
};

// Publish one atomic snapshot without names, addresses, pointers or uninitialized padding.
struct MenuTrace {
    uint32_t format = 2, paired = 0, power = 1, off = 0, on = 0, requests = 0;
    uint32_t refused = 0, cached = 0, empty = 0, busy = 0, accepted = 0, aborts = 0;
    uint32_t started = 0, returned = 0, clean = 0, failed = 0, cancellations = 0;
    uint32_t completed = 0, posted = 0, received = 0, terminals = 0, delivered = 0;
    uint32_t visible = 0, afterOn = 0, afterCancel = 0, errors = 0, phase = 0, halted = 0;
    uint32_t mask = 0, radio = 0, done = 0, channels = 0, cancelTx = 0, exit = 0;
    uint32_t beacons = 0, rejected = 0, encoded = 0, filtered = 0, omitted = 0;
    uint32_t bss = 0, names = 0, hidden = 0, rollback = 0, isolated = 0;
    uint32_t link = 0, linkCode = 0, reads = 0, channelReads = 0, wrongGate = 0;
    uint32_t unhandled = 0, lastMode = 0, lastCount = 0, status = 0;
    uint32_t seen[7]{};
    uint32_t duplicates = 0, limited = 0;
    uint32_t sleepEpoch = 0, afterWake = 0;
    uint32_t issue = 0, scanErrors = 0, afterError = 0;
    uint32_t powerErrors = 0, unrelated = 0;
};
static_assert(sizeof(MenuTrace) == 69 * sizeof(uint32_t));

enum class Admission { Yes, Busy, Bad, Refused, Unavailable };

// Serialize state on the control queue. The device task writes batch only. Cancellation sets plan.stop
// only. Reuse short firmware sequences only after reclamation and native forwarding of 237.
class Menu final {
    enum : uint32_t { Idle, Queued, Running, Returned };
    bool cancelled = false, sent = false, consumed = false;
    uint32_t results = 0, returnedResults = 0, requestOn = 0, priorCancel = 0;
    uint32_t terminal = 0, requestEpoch = 0;
    bool sendPower = false;

    static uint32_t word(const uint8_t *p) {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    }

    void fault() {
        ++trace.errors;
        trace.halted = 1;
    }

    void retire() {
        if (trace.phase == Returned && consumed) {
            trace.phase = Idle;
            batch.clear();
        }
    }
public:
    MenuTrace trace{};
    Batch batch{};

    Admission submit(const uint8_t *raw, size_t length) {
        ++trace.requests;
        if (!trace.paired || !trace.power || (trace.sleepEpoch & 1) || trace.halted) {
            ++trace.refused;
            return Admission::Unavailable;
        }
        if (trace.phase != Idle) {
            ++trace.busy;
            return Admission::Busy;
        }
        if (raw && length == 0x1550) {
            // Retain mode and count only. Use one sentinel for out-of-range values.
            auto mode = word(raw + 0x40), count = word(raw + 0x54);
            trace.lastMode = mode <= 4 ? mode : 5;
            trace.lastCount = count <= 400 ? count : 401;
        }
        const auto decode = wa_tahoe_request(raw, length, &batch.filter);
        if (decode != 1) {
            if (decode == 3) ++trace.empty;
            else ++trace.refused;
            Batch::wipe(&batch.filter, sizeof batch.filter);
            return decode ? Admission::Refused : Admission::Bad;
        }
        batch.plan.channels = batch.filter.mask;
        cancelled = sent = consumed = false;
        terminal = results = returnedResults = 0;
        requestOn = trace.on;
        requestEpoch = trace.sleepEpoch;
        priorCancel = trace.cancellations;
        ++trace.accepted;
        trace.phase = Queued;
        return Admission::Yes;
    }

    bool abort() {
        ++trace.aborts;
        if (trace.phase == Idle || consumed) return false;
        // Queued 237 cannot be recalled. Await it rather than returning an error that advances the manager
        // separately.
        if (sent) return trace.terminals != trace.delivered;
        if (!cancelled) {
            cancelled = true;
            ++trace.cancellations;
            trace.afterCancel = 0;
            batch.plan.cancel();
        }
        return true;
    }

    void power(bool enable) {
        if (trace.power == enable) return;
        trace.power = enable;
        trace.afterOn = 0;
        sendPower = true;
        if (enable) ++trace.on;
        else {
            ++trace.off;
            if (trace.phase && !sent) abort();
        }
    }

    // Odd means sleep pending, even awake. Coalesced notifications still cancel old requests.
    void sleepChanged(uint32_t epoch) {
        if (trace.sleepEpoch == epoch) return;
        trace.sleepEpoch = epoch;
        trace.afterWake = 0;
        if (trace.phase && !sent) abort();
        if (!trace.phase && !(epoch & 1) && !trace.halted)
            __atomic_store_n(&batch.plan.stop, false, __ATOMIC_RELEASE);
    }

    bool claim() {
        if (trace.phase != Queued) return false;
        trace.phase = Running;
        ++trace.started;
        return true;
    }

    void close() {
        trace.halted = 1;
        if (trace.phase && !sent) abort();
    }

    void returned(const RadioResult &r, bool ran) {
        if (trace.phase != Running) { fault(); return; }
        ++trace.returned;
        trace.phase = Returned;
        trace.mask = batch.plan.channels;
        trace.radio = r.sent;
        trace.done = r.done;
        trace.channels = r.channels;
        trace.cancelTx = r.cancelled;
        trace.exit = r.stopped | (r.unmapped << 1) | (r.released << 2) | (r.off << 3);
        trace.beacons = r.beacons;
        trace.rejected = r.rejected;
        trace.rollback = r.rollback;
        trace.isolated = r.isolated;
        trace.encoded = batch.count;
        trace.duplicates = batch.duplicates;
        trace.limited = batch.inventory.limited;
        trace.filtered = batch.filtered;
        trace.omitted = batch.omitted;
        trace.bss = batch.inventory.bss;
        trace.names = batch.inventory.visible;
        trace.hidden = batch.inventory.hiddenFrames;
        trace.issue = static_cast<uint32_t>(r.issue);
        const bool safe = (bool(r.ok) != bool(trace.issue)) && r.opened && r.ready && !r.rollback && !r.isolated &&
                          (trace.exit & 7) == 7;
        if (ran && safe) ++trace.clean;
        if ((ran && !safe) || (!ran && !cancelled) || batch.invalid ||
            (!cancelled && !trace.issue && (!r.done || !r.sent || r.cancelled || r.off != 1 ||
                            r.channels != static_cast<unsigned>(__builtin_popcount(trace.mask)) ||
                            batch.finished != 1 ||
                            batch.count + batch.duplicates + batch.filtered + batch.omitted != r.beacons))) {
            ++trace.failed;
            trace.halted = 1;
        }
        retire();
    }

    // Run only after the notification task enters the gate. sendMail copies arguments. received confirms
    // forwarding.
    template<class Mail>
    void dispatch(Mail &mail) {
        if (sendPower) {
            sendPower = false;
            if (!mail.power()) ++trace.powerErrors;
        }
        if (!trace.phase || sent || (!cancelled && trace.phase != Returned)) return;
        sent = true;
        if (!cancelled && !trace.halted && !trace.issue) {
            for (unsigned i = 0; i < batch.count; ++i) {
                auto &msg = batch.messages[i];
                if (!mail.send(201, batch.bytes + msg.offset, msg.size)) {
                    // Revalidate queued results individually. End this scan with error and wait for 237
                    // before accepting another.
                    trace.issue = static_cast<uint32_t>(ScanIssue::Delivery);
                    break;
                }
                ++trace.posted;
                ++results;
            }
        }
        // Honor valid cancellation first. Report one error for interruption and let the system start the
        // next scan.
        uint8_t code = 0;
        if (cancelled) code = 1;
        else if (trace.halted) code = 2;
        else if (trace.issue) code = trace.issue == static_cast<uint32_t>(ScanIssue::Timeout) ? 3 : 2;
        terminal = wa_tahoe_status(code);
        trace.status = terminal;
        if (!mail.send(237, &terminal, sizeof terminal)) { fault(); return; }
        ++trace.terminals;
    }

    // Count only this submission. Equal-length reordered or duplicate results cannot stand in for it.
    void received(unsigned id, const void *data, unsigned long length) {
        if (id != 201 && id != 237) return;
        if (!sent || consumed || !trace.phase) { ++trace.unrelated; return; }
        if (!data) { fault(); return; }
        const auto *p = static_cast<const uint8_t *>(data);
        if (id == 201) {
            if (returnedResults >= results || length != batch.messages[returnedResults].size) {
                fault();
                return;
            }
            const auto &message = batch.messages[returnedResults];
            for (unsigned i = 0; i < message.size; ++i) {
                if (p[i] != batch.bytes[message.offset + i]) { fault(); return; }
            }
            ++returnedResults;
            ++trace.received;
            return;
        }
        if (length != 4 || results != returnedResults || word(p) != terminal) {
            fault();
            return;
        }
        ++trace.delivered;
        consumed = true;
        if (!terminal) {
            ++trace.completed;
            if (results && batch.inventory.visible) {
                ++trace.visible;
                // In-flight messages cannot prove recovery after later toggles.
                if (trace.power && requestOn == trace.on && requestEpoch == trace.sleepEpoch) {
                    if (requestOn) ++trace.afterOn;
                    if (priorCancel) ++trace.afterCancel;
                    if (requestEpoch) ++trace.afterWake;
                    if (trace.scanErrors) ++trace.afterError;
                }
            }
        } else if (!cancelled && trace.issue && !trace.halted) {
            ++trace.scanErrors;
            trace.afterError = 0;
        }
        retire();
    }
};
} // namespace wa::tahoe
