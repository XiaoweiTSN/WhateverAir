#pragma once
#include "bridge/runtime.hpp"
#include "bridge/description.hpp"
#include "abi/tahoe.h"
#include "channels.hpp"

namespace wa::tahoe {
static_assert(sizeof(JoinFields)==107 && offsetof(JoinFields,secret)==41);
extern "C" uint8_t wa_tahoe_join(const uint8_t *, size_t, JoinFields *);
extern "C" uint8_t wa_tahoe_elements(const uint8_t *,size_t,uint16_t,const Supplements *,Supplements *);

// The three 25G332 STA capability queries share local association inputs, independent of AP negotiation.
inline bool describeLocalPhy(unsigned id,const RadioDescription &d,const Region &map,uint8_t *out) {
#ifdef WA_HT20
    const auto &c=d.enabled;
    auto width=[&](uint8_t band,uint8_t bit,uint8_t limit) {
        if (!(c.bands&bit)) return uint8_t(0);
        const auto w=map.maxWidth(band);
        const auto allowed=w<c.widthMHz ? w : c.widthMHz;
        return allowed<limit ? allowed : limit;
    };
    const auto w2=width(2,RadioDescription::Ghz2,40), w5=width(5,RadioDescription::Ghz5,80);
    if ((!w2 && !w5) || !out || !d.phy.htEnabled) return false;
    uint8_t bytes[40]{1};
    if (id==154) {
        if (!wa_wifi_offer(&d.phy,45,w2>w5 ? 2 : 5,(w2>=40 || w5>=40) ? 40 : 20,c.streams,bytes+4,28))
            return false;
        __builtin_memcpy(out,bytes,32);
        return true;
    }
#ifdef WA_VHT80
    if (id==214 && w5 && wa_wifi_offer(&d.phy,191,5,w5,c.streams,bytes+4,14)) {
        __builtin_memcpy(out,bytes,20);
        return true;
    }
#endif
#ifdef WA_HE80
    if (id==570 && c.he) {
        uint8_t lo[24]{},hi[24]{};
        if ((w2 && !wa_wifi_offer(&d.phy,255,2,w2,c.streams,lo,24)) ||
            (w5 && !wa_wifi_offer(&d.phy,255,5,w5,c.streams,hi,24))) return false;
        // HE has its own 40-byte layout. Omit the lowest IE bandwidth bit. MCS starts at +26.
        const auto *base=w5 ? hi : lo;
        __builtin_memcpy(bytes+8,base+3,6);
        bytes[14]=uint8_t((lo[9]|hi[9])>>1);
        for (unsigned i=10;i<20;++i) bytes[i+5]=lo[i]|hi[i];
        __builtin_memcpy(bytes+26,base+20,4);
        __builtin_memset(bytes+30,0xff,8); // Both directions disabled for 160 and 80+80.
        __builtin_memcpy(out,bytes,40);
        return true;
    }
#endif
#else
    (void)id; (void)d; (void)map; (void)out;
#endif
    return false;
}

inline uint16_t channelSpec(unsigned n) { return uint16_t(n | (n > 14 ? 0xd000 : 0x1000)); }
// 25G332 WiFiLocaleManager treats XZ as pending location. Firmware and regional tables use world domain 00.
inline const char *countryOnWire(const Region &map) {
    return map.code[0]=='0' && map.code[1]=='0' ? "XZ" : map.code;
}

inline void describe(WclChannels &out, const Region &map) {
    __builtin_memcpy(out.country,countryOnWire(map),3);
    for (unsigned i=0; i<map.count; ++i) {
        const auto &rule = map.rules[i];
        auto &e = out.entry[out.count++];
        e.spec = channelSpec(rule.primary);
        e.primary = rule.primary;
        // 25G332 AppleBCMWLANCore::getWCL_CHANNELS_INFO uses bit 0 for indoor, 1 for DFS and 2 for passive.
        e.flags = (rule.indoor ? 1 : 0) | (rule.dfs ? 2 : 0) | (map.permits(rule.primary) ? 0 : 4);
    }
}

inline uint16_t combineMcsMap(uint16_t rx, uint16_t tx) {
    unsigned out = 0xffffu;
    for (unsigned shift = 0; shift < 16; shift += 2) {
        const unsigned a = (unsigned(rx) >> shift) & 3u, b = (unsigned(tx) >> shift) & 3u;
        const unsigned v = (a == 3u && b == 3u) ? 3u : a == 3u ? b : b == 3u ? a : (a > b ? a : b);
        out = (out & ~(3u << shift)) | (v << shift);
    }
    return uint16_t(out);
}

// Per 25G332 WCLNetManager::setCurrentBSS, mapBcomRatesetToAppleRateset and updateMCSSet, shift 500 kbps
// legacy rates right once to Mbps. Bit 0 marks basic rates. HT/VHT/HE MCS sets begin at +0xbc/+0xcc/+0xd4.
inline void describeExtendedBss(uint8_t (&p)[0x214], const Profile &ap, const LinkPhy &phy) {
    __builtin_memset(p, 0, sizeof p);
    const uint32_t revision = 1;
    __builtin_memcpy(p, &revision, 4);
    constexpr uint8_t legacyMbps[] = {1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 48, 54};
    uint16_t count = 0;
    for (unsigned i = 0; i < sizeof legacyMbps; ++i) {
        if (!(ap.rates & (1u << i))) continue;
        const unsigned off = 8 + count * 12;
        const uint32_t rate = legacyMbps[i];
        const uint32_t flags = (ap.basicRates & (1u << i)) ? 1u : 0u;
        __builtin_memcpy(p + off, &revision, 4);
        __builtin_memcpy(p + off + 4, &rate, 4);
        __builtin_memcpy(p + off + 8, &flags, 4);
        ++count;
    }
    __builtin_memcpy(p + 4, &count, 2);
    __builtin_memcpy(p + 0xbc, &revision, 4);
    if (phy.active()) {
        p[0xc0] = phy.htMcs[0];
        p[0xc1] = phy.htMcs[1];
    }
    const uint16_t vhtMap = phy.vht() ? combineMcsMap(phy.vhtRxMcs, phy.vhtTxMcs) : 0xffffu;
    const uint16_t heMap = phy.he() ? combineMcsMap(phy.heRxMcs, phy.heTxMcs) : 0xffffu;
    __builtin_memcpy(p + 0xcc, &revision, 4);
    __builtin_memcpy(p + 0xd0, &vhtMap, 2);
    __builtin_memcpy(p + 0xd4, &revision, 4);
    __builtin_memcpy(p + 0xd8, &heMap, 2);
    if (ap.protection == Protection::Personal && ap.rsnBytes <= sizeof ap.rsn)
        __builtin_memcpy(p + 0x113, ap.rsn, ap.rsnBytes);
}
inline void describe(SystemChannels &out, const Region &map) {
    __builtin_memcpy(out.country,countryOnWire(map),3);
    for (unsigned i=0; i<map.count; ++i) {
        const auto &rule = map.rules[i];
        out.spec[i] = channelSpec(rule.primary);
        out.firmware[i] = out.spec[i];
        out.primary[i] = rule.primary;
        out.indoor[i] = rule.indoor;
        out.dfs[i] = rule.dfs;
        out.passive[i] = !map.permits(rule.primary);
        out.wide40[i] = map.supportsWidth(rule.primary, 40);
        out.wide80[i] = map.supportsWidth(rule.primary, 80);
        out.bitmap[i] = 3 | (rule.primary > 14 ? 4 : 0) | (rule.dfs ? 8 : 0) |
                        (out.passive[i] ? 32 : 0);
        ++out.count;
    }
}

// Volatile query cache holding only actual current beacons, AP information and RX statistics.
struct Sample {
    uint8_t observation[0x844], beacon[0x808];
    uint32_t observations, length;
    int32_t signal;
    bool put(const Profile &ap, const uint8_t *frame, unsigned size, WaInventory &work) {
        if (!frame || size < 36 || size > 0x824 || *frame != 0x80) return false;
        if (ap.length>sizeof ap.name) return false;
        const auto n = wa_tahoe_result(frame,size,ap.channel,ap.signal,observation,
                                        sizeof observation,&work);
        // wa_tahoe_result writes only after full validation. Preserve the previous query sample on failure.
        if (n < 0x44 || n>sizeof observation) return false;
        length = uint32_t(n);
        __builtin_memset(observation+n,0,sizeof observation-n);
        __builtin_memset(beacon,0,sizeof beacon);
        if (size <= 0x800) {
            const auto bytes = uint32_t(size);
            __builtin_memcpy(beacon,&bytes,4);
            __builtin_memcpy(beacon+4,frame,size);
        }
        if (!observation[0x26] && ap.length) {
            observation[0x26] = ap.length;
            __builtin_memcpy(observation+6,ap.name,ap.length);
        }
        signal = ap.signal;
        ++observations;
        return true;
    }
};

namespace events {
// 25G332 WCLSystemStateManager requires a complete 0xf8-byte notification.
struct DriverAvailability {
    uint32_t version, reserved, available, padding, reason, subreason;
    uint8_t rest[0xf8-24];
};
static_assert(sizeof(DriverAvailability)==0xf8 && offsetof(DriverAvailability,available)==8 &&
              offsetof(DriverAvailability,reason)==0x10 && offsetof(DriverAvailability,subreason)==0x14);
struct Peer {
    uint8_t bssid[6];
    uint16_t pad;
    uint32_t driver, reason;
};
struct Association {
    uint16_t status, reason;
    uint8_t mlo, bssid[6], pad;
    uint32_t fields[2], driver, detail;
};
struct First { uint16_t status, reason; Peer peer; };
struct Completion { uint16_t status, reason; Peer peers[10]; };
struct Link { uint8_t bssid[6], up, sleep; uint32_t reason, reserved; };
struct Lost { uint32_t driver, detail; uint16_t reason; uint8_t bssid[6], disassoc, pad[3]; };
struct Quality {
    uint32_t valid;
    int32_t signal;
    int8_t pad, chain0, chain1;
    uint8_t spare[29];
    uint32_t received, scheduled;
    uint8_t beacons, rest[423], snapshot, counters, end[2];
};
static_assert(sizeof(Association)==0x1c && offsetof(Association,bssid)==5);
static_assert(sizeof(First)==0x14 && sizeof(Completion)==0xa4 && sizeof(Link)==16);
static_assert(sizeof(Lost)==0x14 && sizeof(Quality)==0x1dc &&
              offsetof(Quality,snapshot)==0x1d8 && offsetof(Quality,received)==0x28);
}
}
