#pragma once

#include <stdint.h>

namespace wa::mt792x::runtime {

// Accept only messages required for listening. No generic pass-through or arbitrary channel access.
enum class Op : uint8_t {
    Calibration, Awake, MacOn, Domain, RxPath, Listen, MacOff, Cancel, Repeat, BriefLow, BriefHigh, Rescan
};
constexpr bool scanning(Op op) {
    return op == Op::Listen || op == Op::Repeat || op == Op::BriefLow ||
           op == Op::BriefHigh || op == Op::Rescan;
}
constexpr bool restricted(Op op) {
    return scanning(op) || op == Op::Domain || op == Op::Cancel;
}
uint8_t extension(Op op);
uint8_t scanNumber(Op op);
unsigned encode(Op op, uint8_t sequence, uint8_t *out, unsigned capacity, uint16_t channels = 0);
bool passiveRequest(Op op, uint8_t sequence, const uint8_t *packet, unsigned size, uint16_t channels = 0);

} // namespace wa::mt792x::runtime
