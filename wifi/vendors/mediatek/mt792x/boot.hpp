#pragma once

#include "attach.hpp"
#include "boot_wire.hpp"
#include "bridge/scan_output.hpp"

namespace wa::mt792x {

// Report address presence only on failure. words counts consecutive reads of base, capacity and both
// indices.
struct QueueSample {
    uint32_t number = 0;
    uint32_t rx = 0;
    uint32_t words = 0;
    uint32_t baseSet = 0;
    uint32_t slots = 0;
    uint32_t cpu = 0;
    uint32_t device = 0;
};

struct TxTrace {
    uint32_t txDone = 0;
    uint32_t txRing = 0;
    uint32_t txIndex = 0;
    uint32_t dmaIndex = 0;
    uint32_t txReturned = 0;
};

struct ScanTrace;

// Omit addresses from BootTrace, diagnostic properties and logs.
struct AdapterAddress {
    uint8_t bytes[6]{};
    bool valid() const {
        uint8_t bits = 0;
        for (auto b : bytes) bits |= b;
        return bits && !(bytes[0] & 1);
    }
};

// Record only phases, outcomes and counts. Omit device addresses, firmware and raw frames.
struct BootTrace : TxTrace {
    const char *step = "admission";
    const char *result = "not-run";
    uint32_t pages = 0;
    uint32_t irqs = 0;
    uint32_t irqStatus = 0;
    uint32_t msiProven = 0;
    uint32_t rxDone = 0;
    uint32_t replies = 0;
    uint32_t skipped = 0;
    uint32_t attempts = 0;
    uint32_t semaphore = UINT32_MAX;
    uint32_t released = 0;
    uint32_t patchBlocks = 0;
    uint32_t ramBlocks = 0;
    uint32_t sections = 0;
    uint32_t before = UINT32_MAX;
    uint32_t ready = UINT32_MAX;
    uint32_t after = UINT32_MAX;
    uint32_t stopped = 0;
    uint32_t unmapped = 0;
    uint32_t command = 0;
    uint32_t sequence = 0;
    uint32_t event = 0;
    uint32_t rxSeq = 0;
    uint32_t status = UINT32_MAX;
    uint32_t bytes = 0;
    uint32_t frame = 0;
    uint32_t body = 0;
    uint32_t rxRing = 0;
    uint32_t pendingIrq = UINT32_MAX;
    uint32_t engine = UINT32_MAX;
    uint32_t rx0Index = UINT32_MAX;
    uint32_t rx4Index = UINT32_MAX;
    uint32_t failedState = UINT32_MAX;
    uint32_t startAck = 0;
    uint32_t capabilities = 0;
    uint32_t bands = 0;
    uint32_t streams = 0;
    uint32_t he = 0;
    uint32_t hasAddress = 0;
    uint16_t coexLength = 0, coexCount = 0;
    uint32_t idleChecked = 0;
    uint32_t idleSized = 0;
    uint32_t idleReserved = 0;
    uint32_t idleSlots = 0;
    QueueSample queue{};
};

class Boot final : public Stage {
    Transfer &io;
    const rom::Images &images;
    BootTrace &trace;
    ScanTrace *scan;
    ScanOutput *output;
public:
    AdapterAddress address;
    Boot(Transfer &transfer, const rom::Images &fw, BootTrace &evidence, ScanTrace *after = nullptr,
         ScanOutput *sink = nullptr)
        : io(transfer), images(fw), trace(evidence), scan(after), output(sink) {}
    bool run(Lease &access, Evidence &result) override;
};

} // namespace wa::mt792x
