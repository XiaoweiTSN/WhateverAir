#pragma once
#include "bridge/scan_plan.hpp"

namespace wa::mt792x {
// SET_CHAN_DOMAIN (0x0f) in ascending band order. Encode the widest permitted regional bandwidth.
// BW_20_40M=0, BW_20M=1, BW_20_40_80M=2, BW_20_40_80_160M=3.
inline unsigned domain(const Region &r, uint8_t *out, unsigned capacity) {
    const auto size = 12 + 8 * r.count;
    if (!out || !r.count || r.count > 64 || size > capacity) return 0;
    __builtin_memset(out, 0, size);
    out[0] = uint8_t(r.code[0]); out[1] = uint8_t(r.code[1]);
    const auto bw2 = r.maxWidth(2);
    const auto bw5 = r.maxWidth(5);
    out[4] = bw2 >= 40 ? 0 : 1;
    out[5] = bw5 >= 160 ? 3 : bw5 >= 80 ? 2 : bw5 >= 40 ? 0 : 1;
    for (unsigned i = 0; i < r.count; ++i) {
        const auto &rule = r.rules[i];
        if (!rule.primary || (i && rule.primary <= r.rules[i - 1].primary)) return 0;
        ++out[rule.primary <= 14 ? 8 : 9];
        auto *p = out + 12 + i * 8;
        p[0] = rule.primary;
        p[4] = (r.permits(rule.primary) ? 0 : 2) | (rule.dfs ? 8 : 0);
        p[5] = rule.indoor ? 2 : 0;
    }
    return size;
}

struct PowerEntry {
    uint8_t channel;
    uint8_t halfDbm;
    bool low;
};

// Match Linux mt76_connac_mcu_rate_txpower_band. Include 20 MHz primaries and all authorized 5 GHz wide
// centers (e.g. 38/42/46/151/155/159) in ascending band order. Use the lowest constituent power limit.
inline unsigned powerEntries(const Region &r, PowerEntry (&entries)[96]) {
    if (!r.count || r.count > 64) return 0;
    unsigned total = 0;
    for (unsigned i = 0; i < r.count; ++i) {
        const auto &rule = r.rules[i];
        if (!rule.primary || (i && rule.primary <= r.rules[i - 1].primary)) return 0;
        entries[total++] = {rule.primary, rule.halfDbm, rule.primary <= 14};
    }
    for (unsigned i = 0; i < r.wideCount && i < Region::maxWide; ++i) {
        const auto &w = r.wide[i];
        if (w.band != 5 || w.widthMHz <= 20 || !r.permits(w)) continue;
        const uint8_t span = w.widthMHz == 160 ? 14 : w.widthMHz == 80 ? 6 : 2;
        if (w.center <= span) return 0;
        uint8_t limit = 255;
        for (unsigned ch = unsigned(w.center - span); ch <= unsigned(w.center + span); ch += 4) {
            const auto *sub = r.find(ch);
            if (!sub) return 0;
            if (sub->halfDbm < limit) limit = sub->halfDbm;
        }
        bool merged = false;
        for (unsigned j = 0; j < total; ++j) {
            if (!entries[j].low && entries[j].channel == w.center) {
                if (limit < entries[j].halfDbm) entries[j].halfDbm = limit;
                merged = true;
                break;
            }
        }
        if (merged) continue;
        if (total >= 96) return 0;
        unsigned pos = total;
        while (pos > 0 && !entries[pos - 1].low && entries[pos - 1].channel > w.center) {
            entries[pos] = entries[pos - 1];
            --pos;
        }
        entries[pos] = {w.center, limit, false};
        ++total;
    }
    return total;
}

inline unsigned powerCount(const Region &r) {
    PowerEntry entries[96]{};
    return powerEntries(r, entries);
}

// Match Linux Connac2 SKU. One band per command, in 0.5 dBm units.
inline unsigned powerTable(const Region &r, const PowerEntry *entries, unsigned total,
                           unsigned &index, uint8_t *out, unsigned capacity) {
    constexpr unsigned header = 44, stride = 162;
    if (!out || !entries || !total || index >= total || capacity < header + 8 * stride) return 0;
    __builtin_memset(out, 0, header);
    const bool low = entries[index].low;
    out[5] = low ? 1 : 2;
    out[8] = uint8_t(r.code[0]); out[9] = uint8_t(r.code[1]);
    unsigned count = 0;
    while (index < total && count < 8 && entries[index].low == low) {
        const auto &entry = entries[index++];
        auto *row = out + header + count++ * stride;
        row[0] = entry.channel;
        __builtin_memset(row + 1, entry.halfDbm, stride - 1);
    }
    out[4] = uint8_t(count);
    out[6] = index == total;
    return header + count * stride;
}

inline unsigned powerTable(const Region &r, unsigned &index, uint8_t *out, unsigned capacity) {
    PowerEntry entries[96]{};
    const unsigned total = powerEntries(r, entries);
    return powerTable(r, entries, total, index, out, capacity);
}

struct Segment {
    uint8_t mode, target, names, count;
    bool last;
};
inline bool segment(const ScanPlan &p, unsigned batch, Segment &s) {
    // Reserve channel 0 for unspecified. Counting and cursor selection must traverse identical channels.
    if (p.channels[0] || p.count > 11 || p.empty || (!p.probes() && p.method!=ScanMethod::Passive)) return false;
    unsigned active = 0, passive = 0;
    for (uint8_t m : p.channels) {
        active += m == 2;
        passive += m == 1;
        if (m > 2) return false;
    }
    const unsigned wildcard = !p.count || p.wildcard;
    const unsigned probes = active ? wildcard + (p.count + 3) / 4 : 0;
    const unsigned total = probes + (passive != 0);
    if (batch >= total || active > 64 || passive > 64) return false;
    s = {};
    s.mode = batch < probes ? 2 : 1;
    s.count = uint8_t(s.mode == 2 ? active : passive);
    s.last = batch + 1 == total;
    if (s.mode == 2 && batch >= wildcard) {
        s.target = uint8_t((batch - wildcard) * 4);
        s.names = p.count - s.target;
        if (s.names > 4) s.names = 4;
    }
    return true;
}

// Match ScanRun::choose slice order. Budget per item since active groups repeat by name and idle merging
// may end. Unassociated dwell uses the timeout model's channel estimate, not a hardware ceiling.
inline constexpr uint32_t scanChannelUs=200000, scanDrainUs=10000;
inline uint64_t remainingScanUs(const ScanPlan &plan,uint32_t cursor,uint32_t awayUs,uint32_t restUs) {
    uint64_t reserve=0;
    Segment part{};
    for (unsigned i=0;segment(plan,i,part);++i) {
        if (cursor>=part.count) { cursor-=part.count; continue; }
        const uint64_t count=part.count-cursor;
        cursor=0;
        const auto ms=part.mode==2 ? plan.activeMs : plan.passiveMs;
        const auto dwell=ms ? uint64_t(ms)*1000 : scanChannelUs;
        const uint64_t piece=awayUs ? uint64_t(awayUs)+restUs : dwell+scanDrainUs;
        reserve+=piece*count;
    }
    if (!reserve) return UINT64_MAX;
    return awayUs ? reserve-restUs : reserve;
}

// Single-radio commands have seven-bit tokens. Retain full request ID, batch and device generation
// separately.
inline unsigned scanBody(const Region &r, const ScanPlan &p, unsigned batch, uint8_t token,
                         uint8_t *out, unsigned capacity, Segment &s,uint8_t only=0,uint8_t second=0) {
    if (!out || capacity < 1186 || token > 127 || !segment(p,batch,s)) return 0;
    if (second && (!only || second<=only || second>=sizeof p.channels || p.channels[second]!=s.mode ||
                   (only<=14)!=(second<=14) || p.count || p.directed())) return 0;
    if (only) {
        if (only>=sizeof p.channels || p.channels[only]!=s.mode) return 0;
        s.count=second ? 2 : 1;
    }
    __builtin_memset(out, 0, 1186);
    out[0] = token;
    out[2] = s.mode == 2;
    out[3] = s.names ? 4 : 1;
    out[4] = s.names;
    out[5] = out[2] * 2;
    out[6] = 0x20;
    out[7] = 1;
    out[158] = 4;
    for (unsigned i = 0; i < s.names; ++i) {
        const auto &name = p.targets[s.target + i];
        if (!name[0] || name[0] > 32) return 0;
        auto *slot = out + 8 + i * 36;
        slot[0] = name[0];
        __builtin_memcpy(slot + 4, name + 1, name[0]);
    }
    unsigned count = 0;
    for (unsigned ch = 0; ch < sizeof p.channels; ++ch) {
        if (p.channels[ch] != s.mode || (only && only!=ch && second!=ch)) continue;
        if (!r.find(ch) || (s.mode == 2 && (!p.probes() || !r.permits(ch)))) return 0;
        const auto off = count < 32 ? 160 + 2 * count : 830 + 2 * (count - 32);
        out[off] = ch <= 14 ? 1 : 2;
        out[off + 1] = uint8_t(ch);
        ++out[count++ < 32 ? 159 : 826];
    }
    if (!count || count != s.count) return 0;
    if (s.mode==2 && p.probe.used) {
        if (p.probe.used>600) return 0;
        out[224]=uint8_t(p.probe.used);
        out[225]=uint8_t(p.probe.used>>8);
        __builtin_memcpy(out+226,p.probe.data,p.probe.used);
    }
    if (s.mode==2 && p.separateAddress()) {
        if ((p.probeAddress[0]&3)!=2) return 0;
        out[6]|=1;
        __builtin_memcpy(out+1116,p.probeAddress,6);
    }
    if (p.bssid[0]|p.bssid[1]|p.bssid[2]|p.bssid[3]|p.bssid[4]|p.bssid[5])
        __builtin_memcpy(out + 1110, p.bssid, 6);
    else __builtin_memset(out + 1110, 0xff, 6);
    out[1185] = s.names != 0;
    return 1186;
}
}
