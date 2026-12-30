// Run the pinned Linux conf_tx, LMAC mapping and MCU encoder in sequence on the host.
// The script verifies queue IDs from include/net/mac80211.h. Replace only kernel objects and final transport.
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
#include <stdbool.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
#define cpu_to_le16(x) (x)
#define __packed __attribute__((packed))
#define IEEE80211_NUM_ACS 4
#define MCU_CE_CMD(x) MCU_CE_CMD_##x
enum { MCU_CE_CMD_SET_EDCA_PARMS=0x1d, MCU_CE_CMD_SET_MU_EDCA_PARMS };
struct ieee80211_he_mu_edca_param_ac_rec { u8 ecw_min_max, aifsn, mu_edca_timer; };
struct ieee80211_tx_queue_params {
    u16 cw_min,cw_max,txop;
    u8 aifs,mu_edca;
    struct ieee80211_he_mu_edca_param_ac_rec mu_edca_param_rec;
};
struct ieee80211_hw { int unused; };
struct mt792x_vif {
    struct {
        struct { u8 idx,wmm_idx; } mt76;
        struct ieee80211_tx_queue_params queue_params[4];
    } bss_conf;
};
struct ieee80211_vif {
    struct { bool qos,he_support; } bss_conf;
    struct mt792x_vif *drv_priv;
};
struct mt792x_dev { unsigned mt76; };
static int mt76_mcu_send_msg(unsigned *count,int command,const void *p,size_t n,bool wait) {
    assert(!wait && command==0x1d && n==44);
    ++*count;
    assert(fwrite(p,1,n,stdout)==n);
    return 0;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#include "edca.inc"
#pragma clang diagnostic pop

int main(void) {
    struct mt792x_dev dev={0};
    struct mt792x_vif ctx={0};
    struct ieee80211_vif vif={{true,false},&ctx};
    // Use distinct windows, TXOP and AIFS for VO, VI, BE and BK.
    for (unsigned round=0;round<16;++round) {
        for (unsigned ac=0;ac<4;++ac) {
            const struct ieee80211_tx_queue_params q={
                .cw_min=(1u<<(2+ac))-1, .cw_max=(1u<<(7+ac))-1,
                .txop=0x101u*round+ac, .aifs=ac+2
            };
            assert(!mt792x_conf_tx(NULL,&vif,0,ac,&q));
        }
        assert(!mt7921_mcu_set_tx(&dev,&vif));
    }
    assert(dev.mt76==16);
}
