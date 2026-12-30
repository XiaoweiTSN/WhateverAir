// Pin Linux mt76 Connac2 wide-channel, BSS RLM/HE, STA_REC and WTBL HT/VHT/HE encoders.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
#define __packed __attribute__((packed))
#define BIT(n) (1u << (n))
#define GENMASK(h, l) (((~0u) << (l)) & (~0u >> (31 - (h))))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define cpu_to_le16(x) ((__le16)(x))
#define cpu_to_le32(x) ((__le32)(x))
#define EXPORT_SYMBOL_GPL(x)
#define max(a, b) ((a) > (b) ? (a) : (b))
#define FIELD_PREP(mask, val) (((val) << __builtin_ctz(mask)) & (mask))
#define FIELD_GET(mask, val) (((val) & (mask)) >> __builtin_ctz(mask))
#define u8_get_bits(val, mask) ((u8)FIELD_GET(mask, val))
#define le16_get_bits(val, mask) FIELD_GET(mask, val)
#define hweight8(x) ((u8)__builtin_popcount((unsigned)(x) & 0xffu))
#define fallthrough __attribute__((__fallthrough__))

enum nl80211_band { NL80211_BAND_2GHZ = 0, NL80211_BAND_5GHZ = 1, NL80211_BAND_6GHZ = 2 };
enum nl80211_chan_width {
    NL80211_CHAN_WIDTH_20_NOHT = 0,
    NL80211_CHAN_WIDTH_20 = 1,
    NL80211_CHAN_WIDTH_40 = 2,
    NL80211_CHAN_WIDTH_80 = 3,
    NL80211_CHAN_WIDTH_80P80 = 4,
    NL80211_CHAN_WIDTH_160 = 5,
    NL80211_CHAN_WIDTH_5 = 6,
    NL80211_CHAN_WIDTH_10 = 7,
    NL80211_CHAN_WIDTH_320 = 8,
};
enum ieee80211_sta_rx_bandwidth {
    IEEE80211_STA_RX_BW_20 = 0,
    IEEE80211_STA_RX_BW_40 = 1,
    IEEE80211_STA_RX_BW_80 = 2,
    IEEE80211_STA_RX_BW_160 = 3,
};
enum ieee80211_smps_mode { IEEE80211_SMPS_OFF = 0, IEEE80211_SMPS_STATIC = 1, IEEE80211_SMPS_DYNAMIC = 2 };

#define IEEE80211_HT_AMPDU_PARM_FACTOR 0x03
#define IEEE80211_HT_AMPDU_PARM_DENSITY 0x1c
#define IEEE80211_HT_CAP_LDPC_CODING 0x0001
#define IEEE80211_HT_CAP_SGI_20 0x0020
#define IEEE80211_HT_CAP_SGI_40 0x0040
#define IEEE80211_VHT_CAP_RXLDPC 0x00000010
#define IEEE80211_VHT_CAP_SHORT_GI_80 0x00000020
#define IEEE80211_VHT_CAP_SHORT_GI_160 0x00000040
#define IEEE80211_VHT_CAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK (7u << 23)
#define IEEE80211_OPMODE_NOTIF_RX_NSS_SHIFT 4
#define IEEE80211_HE_6GHZ_CAP_MAX_AMPDU_LEN_EXP 0x0380
#define IEEE80211_HE_6GHZ_CAP_MIN_MPDU_START 0x001c
#define IEEE80211_HE_MAC_CAP0_HTC_HE 0x01
#define IEEE80211_HE_MAC_CAP1_TF_MAC_PAD_DUR_MASK 0x0c
#define IEEE80211_HE_MAC_CAP2_BSR 0x08
#define IEEE80211_HE_MAC_CAP3_OMI_CONTROL 0x02
#define IEEE80211_HE_MAC_CAP3_MAX_AMPDU_LEN_EXP_MASK 0x18
#define IEEE80211_HE_MAC_CAP4_BQR 0x04
#define IEEE80211_HE_MAC_CAP4_AMSDU_IN_AMPDU 0x40
#define IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G 0x10
#define IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_RU_MAPPING_IN_2G 0x20
#define IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_RU_MAPPING_IN_5G 0x40
#define IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_MASK 0xfe
#define IEEE80211_HE_PHY_CAP1_PREAMBLE_PUNC_RX_MASK 0x0f
#define IEEE80211_HE_PHY_CAP1_DEVICE_CLASS_A 0x10
#define IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD 0x20
#define IEEE80211_HE_PHY_CAP1_HE_LTF_AND_GI_FOR_HE_PPDUS_0_8US 0x40
#define IEEE80211_HE_PHY_CAP2_NDP_4x_LTF_AND_3_2US 0x02
#define IEEE80211_HE_PHY_CAP2_STBC_TX_UNDER_80MHZ 0x04
#define IEEE80211_HE_PHY_CAP2_STBC_RX_UNDER_80MHZ 0x08
#define IEEE80211_HE_PHY_CAP3_DCM_MAX_CONST_TX_MASK 0x03
#define IEEE80211_HE_PHY_CAP3_DCM_MAX_TX_NSS_2 0x04
#define IEEE80211_HE_PHY_CAP3_DCM_MAX_CONST_RX_MASK 0x18
#define IEEE80211_HE_PHY_CAP3_DCM_MAX_RX_NSS_2 0x20
#define IEEE80211_HE_PHY_CAP6_PARTIAL_BW_EXT_RANGE 0x20
#define IEEE80211_HE_PHY_CAP7_HE_SU_MU_PPDU_4XLTF_AND_08_US_GI 0x04
#define IEEE80211_HE_PHY_CAP7_STBC_TX_ABOVE_80MHZ 0x40
#define IEEE80211_HE_PHY_CAP7_STBC_RX_ABOVE_80MHZ 0x80
#define IEEE80211_HE_PHY_CAP8_HE_ER_SU_PPDU_4XLTF_AND_08_US_GI 0x01
#define IEEE80211_HE_PHY_CAP8_HE_ER_SU_1XLTF_AND_08_US_GI 0x10
#define IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_MASK 0xc0
#define IEEE80211_HE_PHY_CAP9_NON_TRIGGERED_CQI_FEEDBACK 0x02
#define IEEE80211_HE_PHY_CAP9_TX_1024_QAM_LESS_THAN_242_TONE_RU 0x04
#define IEEE80211_HE_PHY_CAP9_RX_1024_QAM_LESS_THAN_242_TONE_RU 0x08
#define IEEE80211_HE_PHY_CAP9_NOMINAL_PKT_PADDING_16US 2
#define IEEE80211_CONF_MONITOR 1
#define NL80211_IFTYPE_AP 3
#define MT76_STA_INFO_STATE_ASSOC 1
#define CH_SWITCH_NORMAL 0
#define CH_SWITCH_DFS 5
#define CH_SWITCH_SCAN_BYPASS_DPD 9
#define UNI_BSS_INFO_RLM 2
#define UNI_BSS_INFO_BSS_COLOR 4
#define UNI_BSS_INFO_HE_BASIC 5
#define MCU_UNI_CMD(x) 0x200
#define MCU_EXT_CMD(x) (EXT_##x)
#define EXT_CHANNEL_SWITCH 0x08
#define EXT_SET_RX_PATH 0x4e

struct tlv { __le16 tag, len; } __packed;
struct ieee80211_channel { enum nl80211_band band; u16 hw_value; };
struct cfg80211_chan_def { struct ieee80211_channel *chan; enum nl80211_chan_width width; int center_freq1, center_freq2; };
struct ieee80211_chanctx_conf { struct cfg80211_chan_def def; };
struct ieee80211_mcs_info { u8 rx_mask[10]; };
struct ieee80211_sta_ht_cap { bool ht_supported; u16 cap; u8 ampdu_factor, ampdu_density; struct ieee80211_mcs_info mcs; };
struct ieee80211_vht_mcs_info { __le16 rx_mcs_map, tx_mcs_map; };
struct ieee80211_sta_vht_cap { bool vht_supported; u32 cap; struct ieee80211_vht_mcs_info vht_mcs; };
struct ieee80211_he_cap_elem { u8 mac_cap_info[6]; u8 phy_cap_info[11]; };
struct ieee80211_he_mcs_nss_supp { __le16 rx_mcs_80, tx_mcs_80, rx_mcs_160, tx_mcs_160, rx_mcs_80p80, tx_mcs_80p80; };
struct ieee80211_sta_he_cap { bool has_he; struct ieee80211_he_cap_elem he_cap_elem; struct ieee80211_he_mcs_nss_supp he_mcs_nss_supp; };
struct ieee80211_sta_eht_cap { bool has_eht; };
struct ieee80211_he_6ghz_capa { __le16 capa; };
struct ieee80211_supported_band { struct ieee80211_sta_ht_cap ht_cap; struct ieee80211_sta_vht_cap vht_cap; };
struct wiphy { struct ieee80211_supported_band *bands[3]; };
struct ieee80211_hw { struct wiphy *wiphy; struct { u32 flags; } conf; };
struct ieee80211_link_sta {
    struct ieee80211_sta_ht_cap ht_cap;
    struct ieee80211_sta_vht_cap vht_cap;
    struct ieee80211_sta_he_cap he_cap;
    struct ieee80211_sta_eht_cap eht_cap;
    struct ieee80211_he_6ghz_capa he_6ghz_capa;
    u32 supp_rates[3];
    enum ieee80211_sta_rx_bandwidth bandwidth;
    u8 rx_nss;
    enum ieee80211_smps_mode smps_mode;
};
struct ieee80211_sta { struct ieee80211_link_sta deflink; };
struct mt76_vif_link { u8 idx; struct ieee80211_chanctx_conf *ctx; };
struct ieee80211_vif {
    u8 drv_priv[sizeof(struct mt76_vif_link)];
    struct {
        u32 basic_rates;
        u8 htc_trig_based_pkt_ext;
        u16 frame_time_rts_th;
        struct { u8 color; bool enabled; } he_bss_color;
    } bss_conf;
    int type;
};
struct mt76_dev { struct ieee80211_hw *hw; };
struct mt76_phy { struct mt76_dev *dev; struct ieee80211_hw *hw; struct cfg80211_chan_def chandef; u8 antenna_mask, chainmask; bool offchannel; };
struct mt792x_dev;
struct mt792x_phy { struct mt792x_dev *dev; struct mt76_phy *mt76; };
struct mt792x_dev { struct mt76_dev mt76; struct mt792x_phy phy; };
struct sk_buff { u8 data[256]; unsigned len; };

static u8 captured[128];
static unsigned captured_len;
static struct ieee80211_sta_he_cap local_he_cap;
static bool is_connac2(struct mt76_dev *d) { (void)d; return true; }
static bool is_connac_v1(struct mt76_dev *d) { (void)d; return false; }
static const struct ieee80211_sta_he_cap *ieee80211_get_he_iftype_cap(struct ieee80211_supported_band *s, int t) { (void)s; (void)t; return &local_he_cap; }
static const struct ieee80211_sta_he_cap *mt76_connac_get_he_phy_cap(struct mt76_phy *p, struct ieee80211_vif *v) { (void)p; (void)v; return &local_he_cap; }
static const struct ieee80211_sta_eht_cap *ieee80211_get_eht_iftype_cap(struct ieee80211_supported_band *s, int t) { (void)s; (void)t; return NULL; }
static bool cfg80211_reg_can_beacon(struct wiphy *w, struct cfg80211_chan_def *c, int t) { (void)w; (void)c; (void)t; return true; }
static int ieee80211_frequency_to_channel(int freq) {
    if (!freq) return 0;
    if (freq == 2484) return 14;
    if (freq < 2484) return (freq - 2407) / 5;
    return (freq - 5000) / 5;
}
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *buf, u16 type, u16 n) {
    assert(buf->len + n <= sizeof buf->data);
    struct tlv *t = (struct tlv *)(buf->data + buf->len);
    memset(t, 0, n);
    t->tag = type;
    t->len = n;
    buf->len += n;
    return t;
}
#define mt76_connac_mcu_add_nested_tlv(b, t, n, w, h) mt76_connac_mcu_add_tlv(b, t, n)
static void mt76_connac_mcu_sta_uapsd(struct sk_buff *b, struct ieee80211_vif *v, struct ieee80211_sta *s) { (void)b; (void)v; (void)s; }
static void mt76_connac_mcu_sta_amsdu_tlv(struct sk_buff *b, struct ieee80211_sta *s, struct ieee80211_vif *v) { (void)b; (void)s; (void)v; }
static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *data, size_t len, bool wait) {
    (void)dev; (void)cmd; assert(wait && len <= sizeof captured);
    memcpy(captured, data, len);
    captured_len = (unsigned)len;
    return 0;
}

#include "phy.inc"

static int chan_freq(enum nl80211_band b, u8 ch) {
    return b == NL80211_BAND_2GHZ ? 2407 + 5 * ch : 5000 + 5 * ch;
}

static void emit(const void *p, unsigned n) {
    assert(fwrite(p, 1, n, stdout) == n);
}

int main(void) {
    struct wiphy wiphy = {0};
    struct ieee80211_hw hw = {.wiphy = &wiphy};
    struct mt792x_dev dev = {.mt76 = {.hw = &hw}};
    struct mt76_phy mphy = {.dev = &dev.mt76, .hw = &hw, .antenna_mask = 3, .chainmask = 3};
    dev.phy = (struct mt792x_phy){&dev, &mphy};

    // 1. Compare channel switching (SET_RX_PATH and CHANNEL_SWITCH) and UNI_BSS_INFO_RLM.
    const struct { u8 band, primary, center, width; } channels[] = {
        {0, 1, 1, 20}, {0, 1, 3, 40}, {0, 6, 4, 40}, {0, 6, 8, 40}, {0, 13, 11, 40},
        {1, 36, 36, 20}, {1, 36, 38, 40}, {1, 40, 38, 40}, {1, 36, 42, 80}, {1, 48, 42, 80},
        {1, 149, 155, 80}, {1, 153, 155, 80}, {1, 157, 155, 80}, {1, 161, 155, 80},
        {1, 161, 159, 40}, {1, 165, 165, 20},
    };
    for (unsigned i = 0; i < ARRAY_SIZE(channels); ++i) {
        struct ieee80211_channel ch = {channels[i].band, channels[i].primary};
        mphy.chandef = (struct cfg80211_chan_def){
            .chan = &ch,
            .width = channels[i].width == 80 ? NL80211_CHAN_WIDTH_80 :
                     channels[i].width == 40 ? NL80211_CHAN_WIDTH_40 : NL80211_CHAN_WIDTH_20,
            .center_freq1 = chan_freq(ch.band, channels[i].center),
        };
        assert(mt7921_mcu_set_chan_info(&dev.phy, MCU_EXT_CMD(SET_RX_PATH)) == 0 && captured_len == 76);
        emit(captured, 76);
        assert(mt7921_mcu_set_chan_info(&dev.phy, MCU_EXT_CMD(CHANNEL_SWITCH)) == 0 && captured_len == 76);
        emit(captured, 76);
        struct mt76_vif_link mvif = {.idx = 0};
        assert(mt76_connac_mcu_uni_set_chctx(&mphy, &mvif, NULL) == 0 && captured_len == 20);
        emit(captured, 20);
    }

    // 2. Compare STA_REC PHY/HT/VHT/HE/HE_V2/RA/STATE, WTBL HT/VHT/SMPS, BSS phymode and BSS HE/Color.
    const struct {
        u8 band, primary, center, width, mode, streams, peer_rx_nss, ampdu, mcs0, mcs1, smps;
        u16 ht_cap, rates, basic;
        u32 vht_cap;
        u16 peer_rx_vht, peer_tx_vht;
        u16 local_tx_he, peer_rx_he, peer_tx_he, he_rts;
        u8 he_pe, he_color, he_mac[6], he_phy[11];
    } cases[] = {
        {0, 1, 1, 20, 0, 1, 1, 0, 0, 0, 0, 0, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {0, 6, 6, 20, 1, 1, 1, 0x12, 0xff, 0, 0, 0x002c, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {0, 6, 8, 40, 1, 2, 2, 0x17, 0xff, 0xff, 2, 0x01e5, 0x0fff, 0x0015, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 165, 165, 20, 0, 1, 1, 0, 0, 0, 0, 0, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 161, 161, 20, 1, 1, 1, 0x12, 0xff, 0, 0, 0x002c, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 161, 159, 40, 1, 2, 2, 0x13, 0xff, 0xff, 0, 0x01ef, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 165, 165, 20, 2, 1, 1, 0x12, 0xff, 0, 0, 0x012d, 0x0ff0, 0x0150, 0x33800110, 0xfffe, 0xfffe, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 161, 159, 40, 2, 2, 2, 0x11, 0xff, 0xff, 0, 0x01ef, 0x0ff0, 0x0150, 0x32800190, 0xfffa, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 161, 155, 80, 2, 2, 2, 0x12, 0xff, 0xff, 0, 0x01ef, 0x0ff0, 0x0150, 0x338001b0, 0xfffa, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        {1, 36, 42, 80, 2, 2, 1, 0x13, 0xff, 0xff, 2, 0x01e5, 0x0ff0, 0x0150, 0x308001a0, 0xfffe, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {0}, {0}},
        // 2.4 GHz HE20 1SS without VHT, BSS Color disabled, local 1SS.
        {0, 1, 1, 20, 3, 1, 1, 0x12, 0xff, 0, 0, 0x012d, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xfffe, 0xfffe, 0xfffe, 0, 0, 0x80,
         {0x01, 0x08, 0x00, 0x1a, 0x00, 0x00}, {0x20, 0x70, 0x0a, 0x12, 0x00, 0x00, 0x20, 0x06, 0x40, 0x3d, 0x00}},
        // 2.4 GHz HE40 2SS without VHT, BSS Color 19, nondefault PE/RTS.
        {0, 6, 8, 40, 3, 2, 2, 0x17, 0xff, 0xff, 0, 0x01ef, 0x0fff, 0x0015, 0, 0xffff, 0xffff, 0xfffa, 0xfffa, 0xfffa, 512, 2, 19,
         {0x01, 0x08, 0x08, 0x1a, 0x04, 0x00}, {0x22, 0x73, 0x0e, 0x36, 0x00, 0x00, 0x20, 0x06, 0x53, 0x3f, 0x00}},
        // 5 GHz HE80 2SS with VHT80 and BSS Color 27.
        {1, 161, 155, 80, 3, 2, 2, 0x12, 0xff, 0xff, 0, 0x01ef, 0x0ff0, 0x0150, 0x338001b0, 0xfffa, 0xfffa, 0xfffa, 0xfffa, 0xfffa, 1023, 4, 27,
         {0x01, 0x08, 0x08, 0x1a, 0x04, 0x00}, {0x44, 0x70, 0x0e, 0x12, 0x00, 0x00, 0x20, 0x06, 0xd1, 0x3f, 0x00}},
        // 5 GHz HE40 TX 1SS/RX 2SS. BSS_INFO_HE_BASIC gets local 2SS (0xfffa) and STA_REC_HE/V2 gets peer RX (0xfffe).
        {1, 36, 38, 40, 3, 2, 1, 0x13, 0xff, 0xff, 2, 0x01e5, 0x0ff0, 0x0150, 0x30800190, 0xfffe, 0xfffa, 0xfffa, 0xfffe, 0xfffa, 0, 0, 41,
         {0x01, 0x04, 0x00, 0x12, 0x00, 0x00}, {0x44, 0x61, 0x0a, 0x09, 0x00, 0x00, 0x00, 0x04, 0x80, 0x0e, 0x00}},
    };
    for (unsigned i = 0; i < ARRAY_SIZE(cases); ++i) {
        struct ieee80211_channel ch = {cases[i].band, cases[i].primary};
        mphy.chandef = (struct cfg80211_chan_def){
            .chan = &ch,
            .width = cases[i].width == 80 ? NL80211_CHAN_WIDTH_80 :
                     cases[i].width == 40 ? NL80211_CHAN_WIDTH_40 : NL80211_CHAN_WIDTH_20,
            .center_freq1 = chan_freq(ch.band, cases[i].center),
        };
        struct ieee80211_vif vif = {0};
        vif.bss_conf.basic_rates = cases[i].band == 0 ? cases[i].basic : (cases[i].basic >> 4);
        vif.bss_conf.htc_trig_based_pkt_ext = cases[i].he_pe;
        vif.bss_conf.frame_time_rts_th = cases[i].he_rts;
        vif.bss_conf.he_bss_color.enabled = !(cases[i].he_color & 0x80);
        vif.bss_conf.he_bss_color.color = cases[i].he_color & 0x3f;
        struct ieee80211_sta sta = {0};
        sta.deflink.supp_rates[cases[i].band] =
            cases[i].band == 0 ? cases[i].rates : (cases[i].rates >> 4);
        sta.deflink.ht_cap.ht_supported = cases[i].mode >= 1;
        sta.deflink.ht_cap.cap = cases[i].ht_cap;
        sta.deflink.ht_cap.ampdu_factor = cases[i].ampdu & 3;
        sta.deflink.ht_cap.ampdu_density = (cases[i].ampdu >> 2) & 7;
        sta.deflink.ht_cap.mcs.rx_mask[0] = cases[i].mcs0;
        sta.deflink.ht_cap.mcs.rx_mask[1] = cases[i].mcs1;
        sta.deflink.vht_cap.vht_supported = cases[i].mode == 2 || (cases[i].mode == 3 && cases[i].band == 1);
        sta.deflink.vht_cap.cap = cases[i].vht_cap;
        sta.deflink.vht_cap.vht_mcs.rx_mcs_map = cases[i].peer_rx_vht;
        sta.deflink.vht_cap.vht_mcs.tx_mcs_map = cases[i].peer_tx_vht;
        sta.deflink.he_cap.has_he = cases[i].mode == 3;
        memcpy(sta.deflink.he_cap.he_cap_elem.mac_cap_info, cases[i].he_mac, 6);
        memcpy(sta.deflink.he_cap.he_cap_elem.phy_cap_info, cases[i].he_phy, 11);
        sta.deflink.he_cap.he_mcs_nss_supp.rx_mcs_80 = cases[i].peer_rx_he;
        sta.deflink.he_cap.he_mcs_nss_supp.tx_mcs_80 = cases[i].peer_tx_he;
        sta.deflink.bandwidth = cases[i].width == 80 ? IEEE80211_STA_RX_BW_80 :
                                cases[i].width == 40 ? IEEE80211_STA_RX_BW_40 : IEEE80211_STA_RX_BW_20;
        sta.deflink.rx_nss = cases[i].peer_rx_nss;
        sta.deflink.smps_mode = cases[i].smps;
        memset(&local_he_cap, 0, sizeof local_he_cap);
        local_he_cap.has_he = cases[i].mode == 3;
        local_he_cap.he_mcs_nss_supp.tx_mcs_80 = cases[i].local_tx_he;

        u8 modes[2] = {
            mt76_connac_get_phy_mode(&mphy, &vif, ch.band, &sta.deflink),
            mt76_connac_get_phy_mode_v2(&mphy, &vif, ch.band, &sta.deflink),
        };
        emit(modes, 2);
        struct sk_buff sbuf = {0}, wbuf = {0};
        mt76_connac_mcu_sta_tlv(&mphy, &sbuf, &sta, &vif, 0xdc, 2);
        mt76_connac_mcu_wtbl_ht_tlv(&dev.mt76, &wbuf, &sta, NULL, NULL, true, true);
        u16 lens[2] = {(u16)sbuf.len, (u16)wbuf.len};
        emit(lens, sizeof lens);
        emit(sbuf.data, sbuf.len);
        emit(wbuf.data, wbuf.len);
        if (cases[i].mode == 3) {
            struct {
                u8 hdr[4];
                struct bss_info_uni_he he;
                struct bss_info_uni_bss_color bss_color;
            } __packed he_req = {
                .he = { .tag = cpu_to_le16(UNI_BSS_INFO_HE_BASIC), .len = cpu_to_le16(sizeof(struct bss_info_uni_he)) },
                .bss_color = {
                    .tag = cpu_to_le16(UNI_BSS_INFO_BSS_COLOR),
                    .len = cpu_to_le16(sizeof(struct bss_info_uni_bss_color)),
                    .enable = vif.bss_conf.he_bss_color.enabled,
                    .bss_color = vif.bss_conf.he_bss_color.color,
                },
            };
            mt76_connac_mcu_uni_bss_he_tlv(&mphy, &vif, (struct tlv *)&he_req.he);
            assert(sizeof he_req == 28);
            emit(&he_req, sizeof he_req);
        }
    }
    assert(fflush(stdout) == 0);
    return 0;
}
