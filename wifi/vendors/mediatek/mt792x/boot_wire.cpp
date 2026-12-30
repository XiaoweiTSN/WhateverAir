#include "boot_wire.hpp"
#include "command_header.hpp"

namespace wa::mt792x::rom {
namespace {
uint16_t get16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
} // namespace

bool valid(const Images &fw) {
    if (!fw.patch || !fw.ram || fw.patchSize != 137632 || fw.ramSize != 1018692 ||
        fw.entry != fw.regions[1].address) return false;
    uint32_t total = 0, blocks = 0;
    for (unsigned i = 0; i != 6; ++i) {
        const auto &r = fw.regions[i];
        const auto size = i ? fw.ramSize : fw.patchSize;
        if (!r.length || r.offset > size || r.length > size - r.offset ||
            !r.address || r.length > UINT32_MAX - r.address || r.mode != 0x80000009u)
            return false;
        if (!i) {
            if (r.address != 0x900000 || r.offset != 160 || r.length != 137472) return false;
            continue;
        }
        if (r.address == 0x200000 || r.address == 0x900000 ||
            (i > 1 && r.offset < fw.regions[i-1].offset + fw.regions[i-1].length)) return false;
        for (unsigned j = 1; j < i; ++j) {
            const auto &previous = fw.regions[j];
            if (r.address < previous.address + previous.length &&
                previous.address < r.address + r.length) return false;
        }
        total += r.length;
        blocks += (r.length + 4095) / 4096;
    }
    return total == 770896 && blocks == 190;
}

// Encode only five Connac2 boot commands. FWDL accepts raw chunks without this header.
unsigned encode(const Request &request, uint8_t sequence, uint8_t *out, unsigned capacity) {
    unsigned words;
    switch (request.command) {
    case Command::Semaphore: if (request.args[0] > 1) return 0; words = 1; break;
    case Command::Download: case Command::Patch: words = 3; break;
    case Command::Start: words = 2; break;
    case Command::Finish: if (request.args[0]) return 0; words = 1; break;
    case Command::Capability: words = 0; break;
    default: return 0;
    }
    const unsigned size = 64 + 4 * words;
    if (!wire::header(out, capacity, size, sequence, static_cast<uint8_t>(request.command),
                      0, request.command == Command::Capability)) return 0;
    for (unsigned i = 0; i != words; ++i) wire::put32(out + 64 + 4 * i, request.args[i]);
    return size;
}

Match decode(const uint8_t *packet, unsigned bytes, Command expected, uint8_t sequence, Reply &reply) {
    reply = {};
    if (!packet || bytes < 4 || bytes > 4096 || !sequence || sequence > 15) return Match::Invalid;
    // RX_EVENT marked 1 is ordinary 802.11 management traffic. Exclude it from command completion.
    if ((packet[3] >> 3) != 7 || (packet[2] & 15) == 1) return Match::Other;
    if (bytes < 33) return Match::Invalid;
    const auto frame = get16(packet);
    const auto body = get16(packet + 24);
    if (frame < 33 || frame > bytes || body < 9 || unsigned(body) > frame - 24u)
        return Match::Invalid;
    reply = {packet[28], packet[29], packet[32]};
    if (reply.sequence != sequence) return Match::Other;
    if (expected == Command::Capability) {
        // Pinned MT7922 firmware replies to GET_NIC_CAPAB with NIC_CAPABILITY_V2.
        if (reply.event != 0xec) return Match::Other;
        // Runtime event byte 32 holds the extended event. Validate fully during TLV parsing.
        reply.status = 0;
        return body >= 16 ? Match::Reply : Match::Invalid;
    }
    const unsigned wanted = expected == Command::Semaphore ? 4 : 1;
    if (reply.event != wanted) return Match::Other;
    return Match::Reply;
}

} // namespace wa::mt792x::rom
