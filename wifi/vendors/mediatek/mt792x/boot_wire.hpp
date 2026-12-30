#pragma once

#include <stdint.h>

namespace wa::mt792x::rom {

// Generate download regions after comparing the Rust host plan with both upstream versions. First region is
// patch, next five are RAM. Exclude non-download data.
struct Region {
    uint32_t address;
    uint32_t offset;
    uint32_t length;
    uint32_t mode;
};

struct Images {
    const uint8_t *patch;
    const uint8_t *ram;
    uint32_t patchSize;
    uint32_t ramSize;
    uint32_t entry;
    Region regions[6];
};

const Images &images();
bool valid(const Images &fw);

enum class Command : uint8_t {
    Download = 1, Start = 2, Patch = 5, Finish = 7, Semaphore = 0x10, Capability = 0x8a
};

struct Request {
    Command command;
    uint32_t args[3];
};

constexpr unsigned maxCommand = 76;
unsigned encode(const Request &request, uint8_t sequence, uint8_t *out, unsigned capacity);
enum class Match { Other, Invalid, Reply };
struct Reply {
    uint8_t event, sequence, status;
};
Match decode(const uint8_t *packet, unsigned bytes, Command expected, uint8_t sequence, Reply &reply);

} // namespace wa::mt792x::rom
