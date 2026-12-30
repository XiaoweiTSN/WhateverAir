// Run upstream mt76_connac2_mcu_fill_message on the host only with 64 bytes of headroom.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t __le16;
typedef uint32_t u32, __le32;
#define __packed __attribute__((packed))
#define __aligned(n) __attribute__((aligned(n)))
#define BIT(n) (1u << (n))
#define GENMASK(h,l) ((~0u << (l)) & (~0u >> (31 - (h))))
#define FIELD_GET(m,v) (((v) & (m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define cpu_to_le32(v) (v)
#define cpu_to_le16(v) ((__le16)(v))
#define HZ 100
#include "mt76_connac2_mac.h"
#include "mcu-header.h"

// Byte offsets read by passive.rs must match both original headers.
_Static_assert(MT_RXD0_LENGTH == 0xffff && MT_RXD0_PKT_FLAG == 0x000f0000 &&
               MT_RXD0_PKT_TYPE == 0xf8000000, "RXD0");
_Static_assert(MT_RXD1_NORMAL_GROUP_1 == 0x0800 && MT_RXD1_NORMAL_GROUP_2 == 0x1000 &&
               MT_RXD1_NORMAL_GROUP_3 == 0x2000 && MT_RXD1_NORMAL_GROUP_4 == 0x4000 &&
               MT_RXD1_NORMAL_GROUP_5 == 0x8000 && MT_RXD1_NORMAL_SEC_MODE == 0x001f0000 &&
               MT_RXD1_NORMAL_CM == 0x800000 && MT_RXD1_NORMAL_CLM == 0x1000000 &&
               MT_RXD1_NORMAL_KEY_ID == 0x600000 && MT_RXD1_NORMAL_WLAN_IDX == 0x3ff &&
               (MT_RXD1_NORMAL_ICV_ERR | MT_RXD1_NORMAL_TKIP_MIC_ERR |
                MT_RXD1_NORMAL_FCS_ERR | MT_RXD1_NORMAL_BAND_IDX) == 0x1e000000, "RXD1");
_Static_assert(MT_RXD2_NORMAL_HDR_TRANS == 0x2000 && MT_RXD2_NORMAL_HDR_OFFSET == 0xc000 &&
               MT_RXD2_NORMAL_AMSDU_ERR == 0x00800000 &&
               (MT_RXD2_NORMAL_MAX_LEN_ERROR | MT_RXD2_NORMAL_HDR_TRANS_ERROR |
                MT_RXD2_NORMAL_FRAG) == 0x0b000000, "RXD2");
_Static_assert(MT_RXD3_NORMAL_CH_FREQ == 0xff00 &&
               MT_RXD4_NORMAL_PAYLOAD_FORMAT == 3, "RXD3/4");

// Recheck the fields used by transmit.cpp and pipe.cpp together when updating mt76.
_Static_assert(MT_TXD0_Q_IDX == 0xfe000000 && MT_TXD0_TX_BYTES == 0xffff &&
               MT_LMAC_AC01 == 1 && MT_LMAC_AC03 == 3 && MT_TX_TYPE_CT == 0, "TXD0");
_Static_assert(MT_TXD1_LONG_FORMAT == 0x80000000 && MT_TXD1_WLAN_IDX == 0x3ff &&
               FIELD_PREP(MT_TXD1_HDR_FORMAT, MT_HDR_FORMAT_802_11) == 0x20000 &&
               FIELD_PREP(MT_TXD1_HDR_INFO, 12) == 0x6000, "TXD1");
_Static_assert(MT_TXD2_FIX_RATE == 0x80000000 && MT_TXD2_HTC_VLD == 0x2000 &&
               MT_TXD2_FRAME_TYPE == 0x30 && MT_TXD2_SUB_TYPE == 15, "TXD2");
_Static_assert(MT_TXD3_BA_DISABLE == 0x10000000 && MT_TXD3_SW_POWER_MGMT == 0x20000000 &&
               MT_TXD3_PROTECT_FRAME == 2 && MT_TXD3_REM_TX_COUNT == 0xf800, "TXD3");
_Static_assert(MT_TXD5_PID == 255 && MT_TXD6_TX_RATE == 0x3fff0000 && MT_TXD6_FIXED_BW == 4 &&
               MT_TXD6_SPE_ID_IDX == 0x400 && MT_TXD7_SPE_IDX == 0xf800 &&
               MT_TXD7_TYPE == 0x300000 && MT_TXD7_SUB_TYPE == 0xf0000, "TXD5/6/7");
_Static_assert(MT_TX_FREE_MSDU_CNT == 0x3ff && MT_TX_FREE_STATUS == 0x6000 &&
               MT_TX_FREE_PAIR == 0x80000000 && MT_TX_FREE_MSDU_ID == 0x7fff0000, "TX_FREE");

struct mt76_dev {
    struct { unsigned msg_seq, timeout; } mcu;
    u8 alpha2[2];
    struct { struct { unsigned flags; } conf; void *wiphy; } *hw;
};
struct sk_buff { unsigned len; u32 words[313]; };
static void *skb_push(struct sk_buff *skb, int add) {
    assert(add == 64 && skb->len <= 1186);
    skb->len += add;
    return skb->words;
}
#include "mcu-header.inc"
#include "runtime_env.h"

int main(void) {
    struct mt76_dev d = {0};
    _Static_assert(MT_NIC_CAP_PHY == 8 && MT_NIC_CAP_MAC_ADDR == 7 && MT_NIC_CAP_6G == 24,
                   "MT7922 capability tags");
    const unsigned ids[] = {1, 2, 5, 7, 16, 16, MCU_CE_CMD(GET_NIC_CAPAB)};
    for (unsigned i=0; i<sizeof(ids)/sizeof(*ids); ++i) {
        for (unsigned n=1; n<=15; ++n) {
            const u32 len[] = {12,8,12,4,4,4,0};
            struct sk_buff skb = {.len = len[i]};
            const u32 args[3] = {i == 3 ? 0 : (i == 4 ? 1 : (i == 5 ? 0 : 0x01020304)),
                                 0x0201feff,0x80000009};
            memcpy(&skb.words[16],args,skb.len);
            int seq = 0;
            assert(mt76_connac2_mcu_fill_message(&d,&skb,(int)ids[i],&seq)==0);
            assert(seq == (int)n && fwrite(skb.words,1,skb.len,stdout)==skb.len);
        }
    }
    const unsigned ops[] = {MCU_EXT_CMD(EFUSE_BUFFER_MODE), MCU_CE_CMD(CHIP_CONFIG),
        MCU_EXT_CMD(MAC_INIT_CTRL), MCU_CE_CMD(SET_CHAN_DOMAIN), MCU_EXT_CMD(SET_RX_PATH),
        MCU_CE_CMD(START_HW_SCAN), MCU_EXT_CMD(MAC_INIT_CTRL), MCU_CE_CMD(CANCEL_HW_SCAN),
        MCU_CE_CMD(START_HW_SCAN), MCU_CE_CMD(START_HW_SCAN), MCU_CE_CMD(START_HW_SCAN),
        MCU_CE_CMD(START_HW_SCAN)};
    const unsigned size[] = {4, 328, 4, 100, 76, 1186, 4, 4, 1186, 1186, 1186, 1186};
    for (unsigned i = 0; i < sizeof(ops) / sizeof(ops[0]); ++i) {
        for (unsigned n = 1; n <= 15; ++n) {
            struct sk_buff skb = {.len = size[i]};
            int seq = 0;
            assert(mt76_connac2_mcu_fill_message(&d,&skb,(int)ops[i],&seq)==0);
            assert(seq == (int)n && fwrite(skb.words,1,64,stdout)==64);
        }
    }
    radio_payloads();
    assert(!fflush(stdout));
}
