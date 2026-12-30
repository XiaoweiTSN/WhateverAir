#include "boot_rings.hpp"
#include "registers.hpp"
#include "abi/mt7922.h"

namespace wa::mt792x::rom {
namespace {

constexpr uint32_t done = 1u << 31;
constexpr uint32_t last = 1u << 30;
constexpr unsigned pageSize = Transfer::pageBytes;

struct Descriptor {
    uint32_t first;
    uint32_t control;
    uint32_t second;
    uint32_t info;
};
static_assert(sizeof(Descriptor) == 16 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);

struct Queue {
    unsigned number;
    unsigned slots;
    unsigned firstPage;
    bool rx;
    constexpr uint32_t base() const { return (rx ? reg::rx : reg::tx) + number * 16; }
};

// Six descriptor pages. Passive scans leave TX0 empty, reserve RX2 and inspect broadcasts without
// delivering traffic. Each active slot owns a page even across wrap.
enum QueueId : unsigned { Data, Scatter, Mcu, Event, Aux, Network, Count };
constexpr Queue queues[] = {
    {0, 16, 0, false}, {16, 64, Count, false}, {17, 64, Count + 64, false},
    {0, 16, Count + 128, true}, {4, 64, Count + 144, true}, {2, 32, Count + 208, true}
};
constexpr unsigned pageCount = Count + 240;
constexpr bool layout() {
    unsigned next = Count;
    for (unsigned id = 0; id < Count; ++id) {
        const auto &q = queues[id];
        if (q.slots < 2 || q.slots * sizeof(Descriptor) > pageSize) return false;
        if (id != Data) {
            if (q.firstPage != next) return false;
            next += q.slots;
        }
    }
    return next == pageCount;
}
static_assert(layout());
static_assert(pageCount == 246 && Rings::dataPages * sizeof(Descriptor) <= pageSize);
static_assert(Rings::rxDataPages >= queues[Network].slots &&
              Rings::rxExtraPages == Rings::rxDataPages - queues[Network].slots &&
              Rings::rxDataPages * sizeof(Descriptor) <= pageSize &&
              !(Rings::rxDataPages & (Rings::rxDataPages - 1)));
constexpr unsigned dataFirstPage = pageCount + Rings::rxExtraPages;
static_assert(queues[Network].firstPage + Rings::rxDataPages == dataFirstPage &&
              dataFirstPage + Rings::dataPages == Rings::residentPages &&
              Rings::residentPages == 470 && Rings::residentPages <= 512);

constexpr unsigned queueSlots(unsigned id, bool dataEnabled) {
    if (!dataEnabled) return queues[id].slots;
    if (id == Data) return Rings::dataPages;
    if (id == Network) return Rings::rxDataPages;
    return queues[id].slots;
}

// Observe remaining MT7922 prefetch queues without writing bases, capacities or doorbells. CNT/CIDX/DIDX
// occupy low 12 bits. Global control confirms 32-bit addresses.
constexpr uint32_t indexMask = 0xfff;
constexpr Queue idle[] = {
    {1, 0, 0, false}, {2, 0, 0, false}, {3, 0, 0, false}, {4, 0, 0, false},
    {5, 0, 0, false}, {6, 0, 0, false}, {3, 0, 0, true}, {5, 0, 0, true}
};

// Capacity alone cannot prove inactivity. Require zero device base and reset indices. Stop on unreadable
// registers without reusing all ones or previous values.
bool sampleIdle(Lease &bus, const Queue &q, QueueSample &out, bool &reserved) {
    out = {q.number, q.rx};
    const auto base = q.base();
    uint32_t word;
    if (!bus.read(base, word)) return false;
    out.baseSet = word != 0;
    ++out.words;
    if (!bus.read(base + 4, word)) return false;
    out.slots = word & indexMask;
    reserved = (word & 0xf000) != 0;
    ++out.words;
    if (!bus.read(base + 8, word)) return false;
    out.cpu = word & indexMask;
    ++out.words;
    if (!bus.read(base + 12, word)) return false;
    out.device = word & indexMask;
    ++out.words;
    return true;
}

Descriptor *descriptors(Transfer &io, unsigned id) {
    return reinterpret_cast<Descriptor *>(io.page(id).cpu);
}

void publish(Descriptor &d, uint32_t address, uint32_t control) {
    d.first = address;
    d.second = 0;
    d.info = 0;
    __atomic_store_n(&d.control, control, __ATOMIC_RELEASE);
}

bool check(Lease &bus, uint32_t reg, uint32_t expected) {
    uint32_t actual;
    return bus.read(reg, actual) && actual == expected;
}

bool set(Lease &bus, uint32_t reg, uint32_t value) {
    return bus.write(reg, value) && check(bus, reg, value);
}

} // namespace

bool Rings::fail(const char *result) {
    t.result = result;
    return false;
}

bool Rings::pause(unsigned iteration) {
    if (iteration < 20) {
        io.delayUs(10);
        return true;
    }
    if (!waits) return fail("wait-budget");
    --waits;
    bus.sleepMs(1);
    return true;
}

bool Rings::allocate() {
    const auto pages = dataEnabled ? residentPages : pageCount;
    if (!io.reserve(pages)) return fail("dma-reserve");
    for (unsigned i = 0; i < pages; ++i) {
        const auto p = io.page(i);
        if (!p.cpu || !p.io || (p.io & (pageSize - 1)) ||
            (reinterpret_cast<uintptr_t>(p.cpu) & (alignof(Descriptor) - 1)))
            return fail("dma-page");
        ++t.pages;
    }
    for (unsigned id = 0; id < Count; ++id) {
        const auto &q = queues[id];
        const auto slots = queueSlots(id, dataEnabled);
        auto *ring = descriptors(io, id);
        for (unsigned i = 0; i < slots; ++i) {
            if (q.rx) publish(ring[i], io.page(q.firstPage + i).io, pageSize << 16);
            else publish(ring[i], 0, done);
        }
    }
    return true;
}

bool Rings::program() {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (unsigned id = 0; id < Count; ++id) {
        const auto &q = queues[id];
        const auto slots = queueSlots(id, dataEnabled);
        const uint32_t base = q.base();
        if (!set(bus, base, io.page(id).io) || !set(bus, base + 4, slots) ||
            !set(bus, base + 8, 0) || !bus.write(base + 12, 0))
            return fail("ring-config");
    }
    return true;
}

bool Rings::ready() {
    // Keep bus mastering off through pointer reset and prefetch configuration to isolate old queues.
    for (unsigned id = 0; id < Count; ++id) {
        const auto &q = queues[id];
        const auto slots = queueSlots(id, dataEnabled);
        const auto base = q.base();
        if (!check(bus, base, io.page(id).io) || !check(bus, base + 4, slots) ||
            !check(bus, base + 8, 0) || !check(bus, base + 12, 0)) return fail("ring-state");
    }
    // Read other queues between complete samples. Stable capacity is diagnostic only.
    constexpr unsigned total = sizeof(idle) / sizeof(idle[0]);
    uint32_t sizes[total]{};
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (unsigned i = 0; i < total; ++i) {
            bool reserved = false;
            if (!sampleIdle(bus, idle[i], t.queue, reserved)) return fail("ring-read");
            if (t.queue.baseSet || t.queue.cpu || t.queue.device) return fail("ring-stale");
            if (pass) {
                if (sizes[i] != t.queue.slots) return fail("ring-drift");
                ++t.idleChecked;
            } else {
                sizes[i] = t.queue.slots;
                if (t.queue.slots) t.idleSized |= 1u << i;
                if (!t.idleSlots) t.idleSlots = t.queue.slots;
            }
            if (reserved) t.idleReserved |= 1u << i;
        }
    }
    t.queue = {};
    return true;
}

bool Rings::dataIdle() {
    // TX0 owns no data pages during this transaction. Both indices must be at reset even when equal.
    const auto &q = queues[Data];
    const auto expectedSlots = queueSlots(Data, dataEnabled);
    const auto base = q.base();
    uint32_t address, slots, cpu, device;
    if (!bus.read(base, address) || !bus.read(base + 4, slots) ||
        !bus.read(base + 8, cpu) || !bus.read(base + 12, device))
        return fail("tx0-read");
    if (address != io.page(Data).io || (slots & indexMask) != expectedSlots) return fail("tx0-config");
    if ((cpu | device) & indexMask) return fail("tx0-index");
    const auto *ring = descriptors(io, Data);
    for (unsigned i = 0; i < expectedSlots; ++i) {
        const auto &d = ring[i];
        if (__atomic_load_n(&d.control, __ATOMIC_ACQUIRE) != done ||
            d.first || d.second || d.info) return fail("tx0-slot");
    }
    return true;
}

// Check DDONE before RX. Require CIDX and DIDX to converge across all three queues at handoff to exclude
// gaps before descriptor visibility. After MSI reenablement inspect only the next entry per ring without
// borrowing pages or changing ownership.
bool Rings::pendingRx(bool network) const {
    for (unsigned id=Event;id<(network ? Count : Network);++id) {
        const auto *ring=descriptors(io,id);
        if (__atomic_load_n(&ring[tails[id-Event]].control,__ATOMIC_ACQUIRE)&done) return true;
    }
    return false;
}

#if defined(WA_AWDL) || defined(WA_RADIO_PROBE)
// Count consecutive host-owned descriptors from the tail without borrowing pages or changing ownership.
unsigned Rings::prefix(unsigned id) const {
    const auto slots=queueSlots(id, dataEnabled), tail=tails[id-Event];
    const auto *ring=descriptors(io,id);
    unsigned n=0;
    while (n<slots && (__atomic_load_n(&ring[(tail+n)%slots].control,__ATOMIC_ACQUIRE)&done)) ++n;
    return n;
}
#endif

#ifdef WA_AWDL
unsigned Rings::networkPrefix() const { return prefix(Network); }
#endif

#ifdef WA_RADIO_PROBE
// Sample once on cancellation. Count visible DDONE in RX order without touching payload, doorbells or
// indices. Hardware writes continue. Each queue's sample falls between terminalUs and checkedUs.
Rings::ReadyRx Rings::readyPrefix() const {
    return {prefix(Event),prefix(Network),prefix(Aux)};
}
#endif

bool Rings::drained(RxProgress &progress, bool &empty) {
    empty = false;
    for (unsigned id = Event; id < Count; ++id) {
        const auto &q = queues[id];
        const auto slots = queueSlots(id, dataEnabled);
        const auto tail = tails[id - Event];
        progress = {q.number, tail};
        uint32_t cpu, device;
        if (!bus.read(q.base() + 8, cpu)) return fail("drain-read");
        progress.cpu = cpu & indexMask;
        if (!bus.read(q.base() + 12, device)) return fail("drain-read");
        progress.device = device & indexMask;
        if (progress.cpu >= slots || progress.device >= slots) return fail("drain-index");
        // An incomplete tail cannot precede isolated completed descriptors.
        const auto *ring = descriptors(io, id);
        for (unsigned slot = 0; slot < slots; ++slot) {
            if (__atomic_load_n(&ring[slot].control, __ATOMIC_ACQUIRE) & done) {
                progress.available = true;
                break;
            }
        }
        if (progress.available || progress.device != tail ||
            (progress.cpu + 1) % slots != tail) return true;
    }
    empty = true;
    return true;
}

bool Rings::kick() {
    for (unsigned id = 0; id < Count; ++id) {
        const auto &q = queues[id];
        if (q.rx && !set(bus, q.base() + 8, queueSlots(id, dataEnabled) - 1)) return fail("rx-doorbell");
    }
    return true;
}

bool Rings::clear() {
    bool ok = true;
    for (const auto &q : queues) {
        const auto base = q.base();
        if (!set(bus, base + 8, 0)) ok = false;
        if (!set(bus, base + 4, 0)) ok = false;
        if (!set(bus, base, 0)) ok = false;
    }
    return ok;
}

bool Rings::mask() {
    const bool device = set(bus, reg::interruptMask, 0);
    const bool pcie = set(bus, reg::interruptPcie, 0);
    return device && pcie;
}

bool Rings::arm() {
    uint32_t status;
    if (!bus.write(reg::interruptStatus, UINT32_MAX) ||
        !bus.read(reg::interruptStatus, status) || (status & reg::events))
        return fail("irq-stale");
    initialIrqs = io.interrupts();
    if (!set(bus, reg::interruptMask, reg::events) ||
        !bus.write(reg::interruptPcie, 0xff) || !bus.read(reg::interruptPcie, status) ||
        !(status & 1)) return fail("irq-enable");
    return true;
}

bool Rings::proof() {
    // Require the first matching reply. Spurious MSI during registration or DDONE alone is insufficient.
    bool received = false;
    for (unsigned i = 0; i <= 50; ++i) {
        uint32_t status;
        if (!bus.read(reg::interruptStatus, status)) break;
        t.irqStatus |= status & (reg::events | reg::commandDone | reg::scatterDone);
        t.irqs = io.interrupts() - initialIrqs;
        if (t.irqs && (t.irqStatus & reg::events)) {
            received = true;
            break;
        }
        if (i != 50) bus.sleepMs(1);
    }
    if (!mask() || !bus.write(reg::interruptStatus, t.irqStatus)) return fail("irq-mask");
    if (!received) return fail("msi-missing");
    t.msiProven = 1;
    return true;
}

bool Rings::transmit(const uint8_t *data, unsigned bytes, bool raw, TxTrace &stats) {
    const auto id = raw ? Scatter : Mcu;
    const auto &q = queues[id];
    auto &head = raw ? scatterHead : commandHead;
    auto &desc = descriptors(io, id)[head];
    if (!bytes || bytes > pageSize || !data ||
        !(__atomic_load_n(&desc.control, __ATOMIC_ACQUIRE) & done))
        return fail("tx-slot");
    const auto packet = io.page(q.firstPage + head);
    if (packet.cpu != data)
        for (unsigned i = 0; i < bytes; ++i) packet.cpu[i] = data[i];
    publish(desc, packet.io, (bytes << 16) | last);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const auto next = (head + 1) % q.slots;
    stats.txRing = q.number;
    stats.txIndex = next;
    stats.txReturned = 0;
    stats.dmaIndex = UINT32_MAX;
    if (!bus.write(q.base() + 8, next)) return fail("tx-doorbell");
    for (unsigned n = 0; n <= 1020; ++n) {
        const auto ctrl = __atomic_load_n(&desc.control, __ATOMIC_ACQUIRE);
        if ((ctrl & done) || n == 1020) {
            stats.txReturned = !!(ctrl & done);
            uint32_t index;
            if (!bus.read(q.base() + 12, index) || (index & ~indexMask)) {
                stats.dmaIndex = UINT32_MAX;
                return fail("tx-index");
            }
            stats.dmaIndex = index;
            if ((ctrl & done) && stats.dmaIndex == next) {
                head = next;
                ++stats.txDone;
                return true;
            }
            if (stats.dmaIndex >= q.slots) return fail("tx-index");
        }
        if (!pause(n)) return false;
    }
    return fail("tx-timeout");
}

// Custom commands are resident-only. Bound DMA reclamation separately per submission to preserve the
// session budget.
bool Rings::command(const uint8_t *data, unsigned length, TxTrace &tx) {
    if (!dataEnabled || length < 48) return false;
    waits = 1001;
    const unsigned index = commandHead;
    if (!transmit(data, length, false, tx)) return false;
    // MCU DMA returned. Erase keys before sequence reuse.
    auto *bytes = static_cast<volatile uint8_t *>(io.page(queues[Mcu].firstPage + index).cpu);
    for (unsigned i = 0; i < length; ++i) bytes[i] = 0;
    return true;
}

bool Rings::raw(unsigned number, const uint8_t *&data, unsigned &bytes) {
    if (!dataEnabled || (number != 0 && number != 2 && number != 4)) return false;
    return take(number == 0 ? Event : number == 4 ? Aux : Network, data, bytes);
}

bool Rings::recycle(unsigned number) {
    return dataEnabled && (number == 0 || number == 2 || number == 4) &&
           giveBack(number == 0 ? Event : number == 4 ? Aux : Network);
}

DmaPage Rings::dataPage(unsigned token) {
    if (!dataEnabled || token >= dataPages) return {};
    return io.page(dataFirstPage + token);
}

bool Rings::txIdle(bool &empty) {
    const auto &q = queues[Data];
    const auto slots = queueSlots(Data, dataEnabled);
    uint32_t tail;
    if (!dataEnabled || !bus.read(q.base() + 12, tail) || (tail & indexMask) >= slots)
        return fail("tx-data-index");
    empty = (tail & indexMask) == dataHead;
    return true;
}

bool Rings::pushData(unsigned token, unsigned length, bool &full) {
    full = false;
    auto page = dataPage(token);
    if (!page.cpu || !length || length > pageSize) return fail("tx-data-page");
    const auto &q = queues[Data];
    const auto slots = queueSlots(Data, dataEnabled);
    const auto next = (dataHead + 1) % slots;
    uint32_t tail;
    if (!bus.read(q.base() + 12, tail) || (tail & indexMask) >= slots)
        return fail("tx-data-index");
    auto &d = descriptors(io, Data)[dataHead];
    if (next == (tail & indexMask) || !(__atomic_load_n(&d.control, __ATOMIC_ACQUIRE) & done)) {
        full = true;
        return true;
    }
    publish(d, page.io, (length << 16) | last);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    // Hardware may have fetched a descriptor despite doorbell failure. Stop without reusing its token.
    if (!bus.write(q.base() + 8, next)) return fail("tx-data-doorbell");
    dataHead = next;
    return true;
}

bool Rings::issue(runtime::Op op, uint8_t sequence, TxTrace &stats, uint16_t channels) {
    // After slot return, write long scan messages into the page directly to spare kernel stack.
    const auto &desc = descriptors(io, Mcu)[commandHead];
    if (!(__atomic_load_n(&desc.control, __ATOMIC_ACQUIRE) & done)) return fail("tx-slot");
    const auto p = io.page(queues[Mcu].firstPage + commandHead);
    const auto n = runtime::encode(op, sequence, p.cpu, pageSize, channels);
    if (runtime::restricted(op) && !runtime::passiveRequest(op, sequence, p.cpu, n, channels))
        return fail("scan-policy");
    return transmit(p.cpu, n, false, stats);
}

bool Rings::take(unsigned id, const uint8_t *&data, unsigned &bytes) {
    data = nullptr;
    bytes = 0;
    const auto &q = queues[id];
    const unsigned tail = tails[id - Event];
    const auto &d = descriptors(io, id)[tail];
    const auto control = __atomic_load_n(&d.control, __ATOMIC_ACQUIRE);
    if (!(control & done)) return true;
    bytes = (control >> 16) & 0x3fff;
    const auto buffer = io.page(q.firstPage + tail);
    if (!(control & last) || !bytes || bytes > pageSize || d.first != buffer.io)
        return fail("rx-descriptor");
    data = buffer.cpu;
    return true;
}

bool Rings::giveBack(unsigned id) {
    const auto &q = queues[id];
    auto &tail = tails[id - Event];
    auto &d = descriptors(io, id)[tail];
    const auto buffer = io.page(q.firstPage + tail);
    publish(d, buffer.io, pageSize << 16);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!bus.write(q.base() + 8, tail)) return fail("rx-return");
    tail = (tail + 1) % queueSlots(id, dataEnabled);
    return true;
}

bool Rings::observe(unsigned number, Receiver &receiver, uint8_t expected, bool &matched, bool &received) {
    received = false;
    if (number != 0 && number != 4 && number != 2) return fail("rx-descriptor");
    const auto id = number == 0 ? Event : number == 4 ? Aux : Network;
    const uint8_t *data;
    unsigned bytes;
    if (!take(id, data, bytes)) return false;
    if (!data) return true;
    Packet out{};
    out.message = wa_mt7922_observe(data, bytes);
    out.bytes = bytes;
    if (bytes >= 4 && (data[3] >> 3) == 7 && (data[2] & 15) != 1) {
        out.frame = data[0] | (uint32_t(data[1]) << 8);
        out.body = bytes >= 26 ? data[24] | (uint32_t(data[25]) << 8) : 0;
    }
    // End synchronous borrows before returning descriptors. Return pages even after parse or session
    // failures.
    const bool ok = receiver.consume(number, out, data, expected, matched);
    if (!giveBack(id)) return false;
    received = true;
    return ok;
}

bool Rings::consume(bool aux, Command expected, bool &matched) {
    const auto id = aux ? Aux : Event;
    const uint8_t *p;
    unsigned bytes;
    if (!take(id, p, bytes)) return false;
    if (!p) return true;
    ++t.rxDone;
    t.rxRing = queues[id].number;
    t.bytes = bytes;
    // Record only event length and command fields. Never sample ordinary management bytes.
    if (bytes >= 4 && (p[3] >> 3) == 7 && (p[2] & 15) != 1) {
        t.frame = p[0] | (uint32_t(p[1]) << 8);
        t.body = bytes >= 26 ? p[24] | (uint32_t(p[25]) << 8) : 0;
        t.event = bytes >= 29 ? p[28] : 0;
        t.rxSeq = bytes >= 30 ? p[29] : 0;
    }
    Reply reply{};
    const auto result = decode(p, bytes, expected, static_cast<uint8_t>(t.sequence), reply);
    if (result == Match::Invalid) return fail("rx-format");
    if (result == Match::Reply && expected == Command::Capability) {
        // Borrow only between DDONE and page return. decode already validated event length.
        if (bytes < 40 || t.body < 16 || t.body > bytes - 24) return fail("nic-size");
        const auto caps = wa_mt7922_caps(p + 36, t.body - 12);
        if (!caps.count) return fail("nic-format");
        t.capabilities = caps.count;
        t.bands = caps.bands;
        t.streams = caps.streams;
        t.he = caps.he;
        t.hasAddress = caps.has_address;
        t.coexLength = caps.coex_len;
        t.coexCount = caps.coex_count;
        for (unsigned i = 0; i < sizeof(adapter.bytes); ++i) adapter.bytes[i] = caps.address[i];
    }
    if (!giveBack(id)) return false;
    if (result == Match::Other) {
        if (++t.skipped > 32) return fail("rx-noise");
        return true;
    }
    matched = true;
    t.status = reply.status;
    ++t.replies;
    return true;
}

bool Rings::receive(Command expected) {
    for (unsigned n = 0; n <= 2020; ++n) {
        bool matched = false;
        if (!consume(false, expected, matched)) return false;
        if (!matched && !consume(true, expected, matched)) return false;
        if (matched) return true;
        if (!pause(n)) return false;
    }
    return fail("rx-timeout");
}

bool Rings::send(const Request &request) {
    uint8_t packet[maxCommand];
    // Never reuse boot sequences even with four busy retries. Keep delayed replies isolated.
    if (t.sequence >= 15) return fail("sequence-exhausted");
    t.command = static_cast<unsigned>(request.command);
    t.status = UINT32_MAX;
    t.event = t.rxSeq = t.bytes = t.frame = t.body = 0;
    const unsigned size = encode(request, static_cast<uint8_t>(++t.sequence), packet, sizeof(packet));
    return transmit(packet, size, false, t) && receive(request.command);
}

bool Rings::scatter(const uint8_t *bytes, unsigned size, uint32_t &sent) {
    while (size) {
        const auto chunk = size > pageSize ? pageSize : size;
        if (!transmit(bytes, chunk, true, t)) return false;
        bytes += chunk;
        size -= chunk;
        ++sent;
    }
    return true;
}

} // namespace wa::mt792x::rom
