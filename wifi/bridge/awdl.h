#ifndef WHATEVERAIR_BRIDGE_AWDL_H
#define WHATEVERAIR_BRIDGE_AWDL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Host byte order. Failure zeroes all fields. Names start at offset 2 on success. valid checks only outer
// lengths and grants neither TX permission nor proof of AirDrop service.
typedef struct {
    uint32_t owner_len;
    uint32_t data_offset;
    uint32_t data_len;
    uint8_t kind;
    uint8_t valid;
    uint8_t reserved[2];
} WaRecord;

// Supply contiguous, initialized, readable and immutable data for this call. The result owns its data.
WaRecord wa_awdl_record(const uint8_t *bytes, size_t len);

// The caller verifies total fragment length and retains ownership throughout the call. read runs
// synchronously on this thread and returns 0..255 or a larger error value without throwing. Later reads
// require the same valid buffer.
typedef uint32_t (*WaReadByte)(const void *context, size_t offset);
WaRecord wa_awdl_record_read(const void *context, size_t len, WaReadByte read);

#ifdef __cplusplus
}
#define WA_ASSERT static_assert
#else
#define WA_ASSERT _Static_assert
#endif

WA_ASSERT(sizeof(WaRecord) == 16 && offsetof(WaRecord, owner_len) == 0 &&
              offsetof(WaRecord, data_offset) == 4 && offsetof(WaRecord, data_len) == 8 &&
              offsetof(WaRecord, kind) == 12 && offsetof(WaRecord, valid) == 13 &&
              offsetof(WaRecord, reserved) == 14,
          "WaRecord ABI");
#undef WA_ASSERT
#endif
