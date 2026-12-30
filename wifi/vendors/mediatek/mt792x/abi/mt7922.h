#pragma once

#include <stddef.h>
#include <stdint.h>

// Synchronous calls only under exclusive host RX ownership. Zero count rejects the entire reply.
typedef struct {
    uint16_t count;
    uint8_t bands;
    uint8_t streams;
    uint8_t he;
    uint8_t has_address;
    uint8_t address[6];
    uint16_t coex_len, coex_count;
} WaMtkCaps;

#ifdef __cplusplus
static_assert(sizeof(WaMtkCaps) == 16 && offsetof(WaMtkCaps, coex_len) == 12 && offsetof(WaMtkCaps, bands) == 2 &&
              offsetof(WaMtkCaps, streams) == 3 && offsetof(WaMtkCaps, he) == 4 &&
              offsetof(WaMtkCaps, has_address) == 5 && offsetof(WaMtkCaps, address) == 6);
enum class WaRxKind : uint8_t {
    Invalid, Other, Beacon, NoSignal, BadHeader, Event, Ack, Rejected, Done, BadEvent, FirmwareFault,
    BadElements, BadSsid, ChannelMismatch
};
struct WaMtkRx {
    uint16_t size, beacons, probes;
    WaRxKind kind;
    uint8_t channel, event, seq, ext, command, token, completed, state, version;
    uint16_t offset, length;
    int8_t signal;
    uint8_t reserved;
    uint32_t status;
};
static_assert(sizeof(WaMtkRx) == 28 && offsetof(WaMtkRx, kind) == 6 &&
              offsetof(WaMtkRx, event) == 8 && offsetof(WaMtkRx, version) == 15 &&
              offsetof(WaMtkRx, offset) == 16 && offsetof(WaMtkRx, length) == 18 &&
              offsetof(WaMtkRx, signal) == 20 && offsetof(WaMtkRx, status) == 24);
extern "C" {
extern const uint8_t wa_mt7922_listen[5][1186];
extern const uint8_t wa_mt7922_domain[100];
WaMtkRx wa_mt7922_observe(const uint8_t *data, size_t length);
#endif
WaMtkCaps wa_mt7922_caps(const uint8_t *data, size_t length);
#ifdef __cplusplus
}
#endif
