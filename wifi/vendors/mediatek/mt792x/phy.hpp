#pragma once
#include "bridge/wifi.hpp"
#include "command_header.hpp"

namespace wa::mt792x {
namespace phywire {
inline void put16(uint8_t *out, unsigned v) {
    out[0] = uint8_t(v);
    out[1] = uint8_t(v >> 8);
}

inline void tlv(uint8_t *ptr, unsigned tag, unsigned length) {
    put16(ptr, tag);
    put16(ptr + 2, length);
}
} // namespace phywire

// Byte-compatible with Linux mt7921_mcu_set_chan_info.
inline bool encodeChanInfo(ChannelSpec ch, bool switching, uint8_t (&info)[76]) {
    if (!ch.valid() || (ch.band != 2 && ch.band != 5)) return false;
    __builtin_memset(info, 0, sizeof info);
    info[0] = ch.primary;
    info[1] = ch.center;
    info[2] = ch.bwIndex();
    info[3] = 2;
    info[4] = switching ? 2 : 3;
    info[10] = ch.band == 5 ? 1 : 0;
    return true;
}

// PHY_MODE_* bit order follows Linux mt76_connac_get_phy_mode.
inline uint8_t bssPhyMode(bool low, const LinkPhy &phy) {
    if (low) return uint8_t(6u | (phy.active() ? 8u : 0u) | (phy.he() ? 64u : 0u));
    return uint8_t(1u | (phy.active() ? 16u : 0u) | (phy.vht() ? 32u : 0u) | (phy.he() ? 128u : 0u));
}

// PHY_TYPE_BIT_* bit order follows Linux mt76_connac_get_phy_mode_v2.
inline uint8_t phyTypeBits(bool low, const LinkPhy &phy) {
    if (low) return uint8_t(3u | (phy.active() ? 16u : 0u) | (phy.he() ? 64u : 0u));
    return uint8_t(8u | (phy.active() ? 16u : 0u) | (phy.vht() ? 32u : 0u) | (phy.he() ? 64u : 0u));
}

// Match Linux mt76_connac_mcu_uni_add_bss and mt76_connac_mcu_uni_bss_he_tlv bytewise. Four-byte header,
// UNI_BSS_INFO_HE_BASIC (tag 5, length 16) and UNI_BSS_INFO_BSS_COLOR (tag 4, length 8).
inline bool encodeBssHe(const LinkPhy &phy, uint16_t localTxMcs80, bool enable, uint8_t (&out)[28]) {
    if (!phy.he() || (localTxMcs80 & 3u) == 3u) return false;
    __builtin_memset(out, 0, sizeof out);
    phywire::tlv(out + 4, 5, 16);
    const uint16_t rts = phy.heRtsThres ? phy.heRtsThres : 1023u;
    const uint8_t pe = phy.hePeDuration ? phy.hePeDuration : 4u;
    phywire::put16(out + 8, rts);
    out[10] = pe;
    phywire::put16(out + 12, localTxMcs80);

    phywire::tlv(out + 20, 4, 8);
    if (enable) {
        out[24] = !(phy.heBssColor & 0x80u);
        out[25] = phy.heBssColor & 0x3fu;
    }
    return true;
}

// Match Linux mt76_connac_mcu_uni_set_chctx (UNI_BSS_INFO_RLM) bytewise.
inline bool encodeRlm(ChannelSpec ch, bool shortSlot, uint8_t (&rlm)[20]) {
    if (!ch.valid() || (ch.band != 2 && ch.band != 5)) return false;
    __builtin_memset(rlm, 0, sizeof rlm);
    phywire::tlv(rlm + 4, 2, 16);
    const auto bw = ch.bwIndex();
    rlm[8] = ch.primary;
    rlm[9] = ch.center;
    rlm[11] = bw;
    rlm[12] = 2;
    rlm[13] = 3;
    rlm[14] = ch.band == 2 ? uint8_t(shortSlot) : 1u;
    rlm[15] = bw ? 4 : 0;
    rlm[16] = ch.primary < ch.center ? 1 : ch.primary > ch.center ? 3 : 0;
    rlm[17] = ch.band == 5 ? 1 : 0;
    return true;
}

// Match Linux mt76_connac_mcu_sta_tlv (Connac2) bytewise. Include optional STA_REC_HT, STA_REC_VHT and
// STA_REC_HE with STA_REC_HE_V2, then STA_REC_PHY, STA_REC_RA and STA_REC_STATE.
inline unsigned encodeStaPhyTlvs(const LinkPhy &phy, uint16_t rates, uint16_t basicRates,
                                 bool fresh, uint8_t *out, unsigned &count) {
    const auto ch = phy.operating();
    const bool low = ch.band == 2;
    const bool ht = phy.active();
    const bool vht = phy.vht();
    const bool he = phy.he();
    auto *p = out;
    count = 0;
    if (ht) {
        phywire::tlv(p, 9, 8);
        phywire::put16(p + 4, phy.htCap);
        p += 8;
        ++count;
    }
    if (vht) {
        phywire::tlv(p, 10, 16);
        wire::put32(p + 4, phy.vhtCap);
        // STA_REC_VHT uses peer directions. vht_rx_mcs_map is local TX and vht_tx_mcs_map is local RX.
        phywire::put16(p + 8, phy.vhtTxMcs);
        phywire::put16(p + 10, phy.vhtRxMcs);
        p += 16;
        ++count;
    }
    if (he) {
        const auto &m = phy.heMac;
        const auto &h = phy.hePhy;
        uint32_t cap = 0;
        if (m[0] & 0x01u) cap |= 1u << 0;  // HTC
        if (m[2] & 0x08u) cap |= 1u << 2;  // BSR
        if (m[3] & 0x02u) cap |= 1u << 3;  // OM
        if (m[4] & 0x40u) cap |= 1u << 4;  // AMSDU_IN_AMPDU
        if (m[4] & 0x04u) cap |= 1u << 1;  // BQR
        if (h[0] & 0x60u) cap |= 1u << 18; // BW20_RU242_SUPPORT
        if (h[1] & 0x20u) cap |= 1u << 6;  // LDPC
        if (h[1] & 0x40u) cap |= 1u << 13; // SU_PPDU_1LTF_8US_GI
        if (h[2] & 0x02u) cap |= 1u << 17; // NDP_4LTF_3DOT2MS_GI
        if (h[2] & 0x04u) cap |= 1u << 9;  // LE_EQ_80M_TX_STBC
        if (h[2] & 0x08u) cap |= 1u << 10; // LE_EQ_80M_RX_STBC
        if (h[6] & 0x20u) cap |= 1u << 8;  // PARTIAL_BW_EXT_RANGE
        if (h[7] & 0x04u) cap |= 1u << 14; // SU_MU_PPDU_4LTF_8US_GI
        if (h[7] & 0x40u) cap |= 1u << 11; // GT_80M_TX_STBC
        if (h[7] & 0x80u) cap |= 1u << 12; // GT_80M_RX_STBC
        if (h[8] & 0x01u) cap |= 1u << 16; // ER_SU_PPDU_4LTF_8US_GI
        if (h[8] & 0x10u) cap |= 1u << 15; // ER_SU_PPDU_1LTF_8US_GI
        if (h[9] & 0x02u) cap |= 1u << 7;  // TRIG_CQI_FK
        if (h[9] & 0x04u) cap |= 1u << 19; // TX_1024QAM_UNDER_RU242
        if (h[9] & 0x08u) cap |= 1u << 20; // RX_1024QAM_UNDER_RU242

        phywire::tlv(p, 14, 28);
        wire::put32(p + 4, cap);
        p[8] = (m[1] >> 2) & 3u;
        p[9] = (m[3] >> 3) & 3u;
        p[10] = (h[0] >> 1) & 0x7fu;
        p[11] = (h[1] >> 4) & 1u;
        p[12] = h[3] & 3u;
        p[13] = (h[3] >> 2) & 1u;
        p[14] = (h[3] >> 3) & 3u;
        p[15] = (h[3] >> 5) & 1u;
        p[16] = (h[8] >> 6) & 3u;
        p[17] = h[1] & 0x0fu;
        p[18] = 2; // pkt_ext = 16 us
        // STA_REC_HE.max_nss_mcs[BW80] is peer RX capability (local phy.heTxMcs).
        phywire::put16(p + 20, phy.heTxMcs);
        p += 28;
        ++count;

        phywire::tlv(p, 25, 28);
        __builtin_memcpy(p + 4, m, 6);
        __builtin_memcpy(p + 10, h, 11);
        p[21] = 2; // NOMINAL_PKT_PADDING_16US
        phywire::put16(p + 22, phy.heTxMcs);
        p += 28;
        ++count;
    }
    phywire::tlv(p, 21, 12);
    // STA_REC_PHY indexes band-specific rates. Bit 0 on 5 GHz means 6 Mbps.
    phywire::put16(p + 4, low ? basicRates : basicRates >> 4);
    p[6] = phyTypeBits(low, phy);
    p[7] = ht ? phy.htAmpdu : 0;
    p[9] = 0xdc;
    p += 12;
    ++count;

    phywire::tlv(p, 1, 16);
    // STA_REC_RA instead encodes CCK at bits 0..3 and OFDM at 6..13.
    phywire::put16(p + 4, (rates & 15u) | ((rates & 0xff0u) << 2));
    if (ht) {
        p[6] = phy.htMcs[0];
        p[7] = phy.htMcs[1];
    }
    p += 16;
    ++count;

    phywire::tlv(p, 7, 12);
    p[8] = fresh ? 0 : 2;
    if (vht) {
        const uint8_t nss = phy.peerRxNss > 1 ? phy.peerRxNss : 1;
        p[9] = uint8_t(ch.bwIndex() | ((nss - 1u) << 4));
    }
    p += 12;
    ++count;
    return unsigned(p - out);
}

// Match Linux mt76_connac_mcu_wtbl_ht_tlv (Connac2) bytewise.
inline unsigned encodeWtblPhyTlvs(const LinkPhy &phy, uint8_t *out, unsigned &count) {
    const bool ht = phy.active();
    const bool vht = phy.vht();
    auto *p = out;
    count = 0;
    if (ht) {
        phywire::tlv(p, 2, 12);
        p[4] = 1;
        p[5] = bool(phy.htCap & 1u);
        uint8_t af = phy.htAmpdu & 3u;
        if (vht) {
            const uint8_t vhtAf = uint8_t((phy.vhtCap >> 23) & 7u);
            if (vhtAf > af) af = vhtAf;
        }
        p[6] = af;
        p[7] = (phy.htAmpdu >> 2) & 7u;
        p += 12;
        ++count;
    }
    if (vht) {
        phywire::tlv(p, 3, 12);
        p[4] = bool(phy.vhtCap & 0x10u);
        p[6] = 1;
        p += 12;
        ++count;
    }
    phywire::tlv(p, 13, 8);
    p[4] = ht && (phy.htCap & 12u) == 4u; // Dynamic spatial multiplexing power save.
    p += 8;
    ++count;
    return unsigned(p - out);
}
} // namespace wa::mt792x
