#pragma once

#include <stdint.h>

namespace wa::mt792x::wire {

inline void put32(uint8_t *out, uint32_t n) {
    for (unsigned i = 0; i != 4; ++i) out[i] = static_cast<uint8_t>(n >> (8 * i));
}

// Connac2 long header excluding FWDL chunks. Supply full message length and a newly assigned nonzero
// sequence.
inline bool prefix(uint8_t *out, unsigned capacity, unsigned size, uint8_t sequence,
                   uint8_t cid, uint8_t ext, bool set) {
    if (!out || size < 64 || size > 4096 || capacity < 64 || !sequence || sequence > 15)
        return false;
    for (unsigned i = 0; i < 64; ++i) out[i] = 0;
    put32(out, 0x41000000u | size);
    put32(out + 4, 0x80010000u);
    put32(out + 32, 0x80000000u | (size - 32));
    out[36] = cid;
    out[37] = 0xa0;
    out[38] = set ? 1 : 3;
    out[39] = sequence;
    out[41] = ext;
    out[43] = ext != 0;
    return true;
}

inline bool header(uint8_t *out, unsigned capacity, unsigned size, uint8_t sequence,
                   uint8_t cid, uint8_t ext, bool set) {
    return capacity >= size && prefix(out, capacity, size, sequence, cid, ext, set);
}
} // namespace wa::mt792x::wire
