#include "runtime_wire.hpp"
#include "command_header.hpp"
#include "abi/mt7922.h"

namespace wa::mt792x::runtime {
namespace {

// Select existing eFuse calibration without writing eFuse or applying external EEPROM overrides.
constexpr uint8_t calibration[4] = {0, 1};
constexpr uint8_t awake[328] = {0,0,0,0,0,0,0,0,'K','e','e','p','F','u','l','l','P','w','r',' ','1'};
constexpr uint8_t macOn[4] = {1};
constexpr uint8_t macOff[4] = {};
constexpr uint8_t cancel[4] = {3, 0, 0, 0};
// Initial primary and center channel 1, 20 MHz, two streams and RX antenna mask 3.
constexpr uint8_t path[76] = {1, 1, 0, 2, 3};
struct Body {
    uint8_t cid;
    const uint8_t *data;
    unsigned length;
};
Body payload(Op op) {
    switch (op) {
    case Op::Calibration: return {0xed, calibration, sizeof(calibration)};
    case Op::Awake: return {0xca, awake, sizeof(awake)};
    case Op::MacOn: return {0xed, macOn, sizeof(macOn)};
    case Op::Domain: return {0x0f, wa_mt7922_domain, sizeof(wa_mt7922_domain)};
    case Op::RxPath: return {0xed, path, sizeof(path)};
    case Op::Listen: return {0x03, wa_mt7922_listen[0], sizeof(wa_mt7922_listen[0])};
    case Op::Repeat: return {0x03, wa_mt7922_listen[1], sizeof(wa_mt7922_listen[1])};
    case Op::BriefLow: return {0x03, wa_mt7922_listen[2], sizeof(wa_mt7922_listen[2])};
    case Op::BriefHigh: return {0x03, wa_mt7922_listen[3], sizeof(wa_mt7922_listen[3])};
    case Op::Rescan: return {0x03, wa_mt7922_listen[4], sizeof(wa_mt7922_listen[4])};
    case Op::Cancel: return {0x1b, cancel, sizeof(cancel)};
    case Op::MacOff: return {0xed, macOff, sizeof(macOff)};
    }
    return {};
}
} // namespace

uint8_t scanNumber(Op op) {
    return scanning(op) ? payload(op).data[0] : 0;
}

uint8_t extension(Op op) {
    switch (op) {
    case Op::Calibration: return 0x21;
    case Op::MacOn: case Op::MacOff: return 0x46;
    case Op::RxPath: return 0x4e;
    default: return 0;
    }
}

unsigned encode(Op op, uint8_t sequence, uint8_t *out, unsigned capacity, uint16_t channels) {
    if (channels && (channels > 0x7ff || (op != Op::Listen && op != Op::Cancel))) return 0;
    const auto msg = payload(op);
    const unsigned total = 64 + msg.length;
    if (!msg.data || !wire::header(out, capacity, total, sequence, msg.cid, extension(op), true))
        return 0;
    for (unsigned i = 0; i < msg.length; ++i) out[64 + i] = msg.data[i];
    if (channels) {
        // Compact channels in place from a fixed passive request. The sole scan uses token 1.
        auto *body = out + 64;
        if (op == Op::Cancel) body[0] = 1;
        else {
            unsigned count = 0;
            for (unsigned i = 0; i < 11; ++i) {
                if (!(channels & (1u << i))) continue;
                body[160 + 2 * count] = 1;
                body[161 + 2 * count++] = static_cast<uint8_t>(i + 1);
            }
            body[159] = static_cast<uint8_t>(count);
            for (unsigned i = 160 + 2 * count; i < 182; ++i) body[i] = 0;
        }
    }
    return total;
}

// Check actual page contents before DMA. Allow only verified domain tables, passive requests and matching
// cancellation.
bool passiveRequest(Op op, uint8_t sequence, const uint8_t *packet, unsigned size, uint16_t channels) {
    if (channels && (channels > 0x7ff || (op != Op::Listen && op != Op::Cancel))) return false;
    if (!packet || !restricted(op)) return false;
    const auto msg = payload(op);
    uint8_t header[64];
    if (size != sizeof(header) + msg.length ||
        !wire::prefix(header, sizeof(header), size, sequence, msg.cid, 0, true)) return false;
    for (unsigned i = 0; i < sizeof(header); ++i)
        if (packet[i] != header[i]) return false;
    const auto *body = packet + sizeof(header);
    if (channels && op == Op::Listen) {
        // Reconstruct the DMA page bitmap independently. Reject duplicates, out-of-range channels,
        // incorrect bands and uncleared tails.
        const unsigned count = body[159];
        if (!count || count > 11) return false;
        unsigned mask = 0, last = 0;
        for (unsigned i = 0; i < 11; ++i) {
            const auto band = body[160 + 2 * i], ch = body[161 + 2 * i];
            if (i >= count) {
                if (band || ch) return false;
            } else {
                if (band != 1 || ch <= last || ch > 11) return false;
                mask |= 1u << (ch - 1);
                last = ch;
            }
        }
        if (mask != channels) return false;
    }
    for (unsigned i = 0; i < msg.length; ++i) {
        if (channels && op == Op::Listen && i >= 159 && i < 182) continue;
        const auto value = channels && op == Op::Cancel && !i ? 1 : msg.data[i];
        if (body[i] != value) return false;
    }
    return true;
}

} // namespace wa::mt792x::runtime
