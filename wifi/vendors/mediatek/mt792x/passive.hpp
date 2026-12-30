#pragma once

#include "boot_rings.hpp"

namespace wa::mt792x {

// Separate from boot statistics. Keep command acknowledgments, completion fields and aggregate frame counts
// only.
struct ScanTrace : TxTrace {
    uint32_t op = 0;
    uint32_t seq = 0;
    uint32_t acks = 0;
    uint32_t rx0 = 0;
    uint32_t rx2 = 0;
    uint32_t rx4 = 0;
    uint32_t discarded = 0;
    uint32_t badFrames = 0;
    uint32_t badBeacons = 0;
    uint32_t badHeader = 0;
    uint32_t badElements = 0;
    uint32_t badSsid = 0;
    uint32_t channelMismatch = 0;
    uint32_t noSignal = 0;
    uint32_t beacons = 0;
    uint32_t firstBeacons = 0;
    uint32_t repeatBeacons = 0;
    uint32_t rescanBeacons = 0;
    uint32_t excluded = 0;
    uint8_t round = 0;
    uint32_t cancelFirst = 0;
    uint32_t cancelTx = 0;
    uint32_t cancelEvent = 0;
    uint32_t cancelChannels = 0;
    uint32_t cancelState = 0;
    uint32_t cancelSize = 0;
    uint32_t blocked = 0;
    uint32_t released = 0;
    uint32_t drains = 0;
    uint32_t waits = 0;
    rom::RxProgress progress{};
    uint32_t passive = 0;
    uint32_t tx0Checks = 0;
    uint32_t configured = 0;
    uint32_t retries = 0;
    // Record only bits used by this RX configuration. step identifies the failed register.
    uint32_t before = 0;
    uint32_t wanted = 0;
    uint32_t readback = 0;
    uint32_t samples = 0;
    ReadFault readFault = ReadFault::None;
    uint32_t sent = 0;
    uint32_t done = 0;
    uint32_t token = 0;
    uint32_t completed = 0;
    uint32_t state = 0;
    uint32_t version = 0;
    uint32_t size = 0;
    uint32_t firmwareBeacons = 0;
    uint32_t firmwareProbes = 0;
    uint32_t lastEvent = 0;
    uint32_t lastExt = 0;
    uint32_t lastSequence = 0;
    uint32_t lastSize = 0;
    uint32_t lastBytes = 0;
    uint32_t lastFrame = 0;
    uint32_t lastBody = 0;
    uint32_t lastCommand = 0;
    uint32_t off = 0;
    ScanIssue issue = ScanIssue::None;
};

namespace runtime {
bool listen(Lease &bus, rom::Rings &rings, BootTrace &boot, ScanTrace &scan, ScanOutput *sink);
}

} // namespace wa::mt792x
