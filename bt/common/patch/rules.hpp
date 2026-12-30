#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bt::patch {

enum class Binary : uint8_t {
    None = 0,
    BlueTool = 1,
    Bluetoothd = 2,
};

struct Rule {
    uint8_t bit;
    Binary target;
    const char *name;
    const uint8_t *find;
    const uint8_t *findMask;     // nullptr matches all bytes exactly.
    const uint8_t *replace;
    const uint8_t *replaceMask;  // nullptr replaces all bytes.
    size_t length;
    // For relative addressing, verify the target on the same page. Write only the initial match range.
    size_t witnessOffset{};
    const uint8_t *witness{};
    size_t witnessLength{};
};

inline bool ruleActive(const Rule &rule, Binary target) {
    if (rule.target != target || !rule.find || !rule.replace || rule.length == 0)
        return false;
    return true;
}

inline bool matchAt(const uint8_t *page, size_t offset, size_t pageSize, const Rule &rule) {
    for (size_t i = 0; i < rule.length; ++i) {
        const uint8_t mask = rule.findMask ? rule.findMask[i] : 0xffu;
        if ((page[offset + i] & mask) != (rule.find[i] & mask))
            return false;
    }
    if (rule.witnessLength) {
        const size_t left = pageSize - offset;
        if (rule.witnessOffset > left || rule.witnessLength > left - rule.witnessOffset) return false;
        for (size_t i = 0; i < rule.witnessLength; ++i)
            if (page[offset + rule.witnessOffset + i] != rule.witness[i]) return false;
    }
    return true;
}

inline bool matchesRule(const uint8_t *page, size_t pageSize, const Rule &rule) {
    if (!page || rule.length == 0 || rule.length > pageSize) return false;
    const size_t limit = pageSize - rule.length;
    for (size_t pos = 0; pos <= limit; ++pos) {
        if (matchAt(page, pos, pageSize, rule)) return true;
    }
    return false;
}

// Read-only preflight avoids dirtying compressed APFS pages when no rule matches.
inline bool matchesAny(const uint8_t *page, size_t pageSize,
                       const Rule *rules, size_t count,
                       Binary target) {
    if (!page || !rules) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!ruleActive(rules[i], target)) continue;
        if (matchesRule(page, pageSize, rules[i])) return true;
    }
    return false;
}

inline uint32_t expectedMask(const Rule *rules, size_t count) {
    uint32_t mask = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto &r = rules[i];
        if (r.bit >= 32) continue;
        mask |= (1u << r.bit);
    }
    return mask;
}

// Try applicable rules in order. One page may match several rules (e.g. bluetoothd page 1040).
inline uint32_t applyRules(uint8_t *page, size_t pageSize,
                           const Rule *rules, size_t count,
                           Binary target) {
    if (!page || !rules) return 0;
    uint32_t applied = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto &r = rules[i];
        if (!ruleActive(r, target) || r.length > pageSize) continue;
        const size_t limit = pageSize - r.length;
        size_t pos = 0;
        while (pos <= limit) {
            if (!matchAt(page, pos, pageSize, r)) {
                ++pos;
                continue;
            }
            for (size_t j = 0; j < r.length; ++j) {
                const uint8_t rmask = r.replaceMask ? r.replaceMask[j] : 0xffu;
                page[pos + j] = static_cast<uint8_t>(
                    (page[pos + j] & ~rmask) | (r.replace[j] & rmask));
            }
            if (r.bit < 32) applied |= (1u << r.bit);
            pos += r.length;
        }
    }
    return applied;
}

}  // namespace bt::patch
