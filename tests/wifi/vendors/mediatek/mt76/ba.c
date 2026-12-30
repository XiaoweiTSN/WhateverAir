// Pin Connac2 layouts, IDs and both BA parameter builders. Stubs provide only zeroed TLVs.
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
#define ETH_ALEN 6
#define __packed __attribute__((packed))
#define cpu_to_le16(x) (x)
struct mt76_dev { bool connac1; };
struct sta { u8 addr[6]; };
struct ieee80211_ampdu_params { struct sta *sta; u16 ssn,buf_size; u8 tid,amsdu; };
struct tlv { u16 tag,len; };
struct sk_buff { u8 out[28]; };
static bool is_connac_v1(struct mt76_dev *d) { return d->connac1; }
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *buf,u16 type,u16 n) {
    assert(n<=sizeof buf->out);
    const struct tlv h={type,n};
    memcpy(buf->out,&h,sizeof h);
    return (struct tlv *)buf->out;
}
#define mt76_connac_mcu_add_nested_tlv(b,t,n,w,h) mt76_connac_mcu_add_tlv(b,t,n)
#include "ba.inc"

int main(void) {
    struct mt76_dev d={0};
    struct sta sta={{2,4,6,8,10,12}};
    assert(WTBL_SET==2 && STA_REC_WTBL==13 && sizeof(struct wtbl_ba)==28 && sizeof(struct sta_rec_ba)==12);
    for (u8 i=0;i<64;++i) {
        struct ieee80211_ampdu_params p={&sta,(u16)(4095-i*29),(u16)(64-i),i&7,0};
        struct sk_buff w={0},s={0};
        mt76_connac_mcu_wtbl_ba_tlv(&d,&w,&p,i&8,i&16,NULL,NULL);
        mt76_connac_mcu_sta_ba_tlv(&s,&p,i&8,i&16);
        assert(fwrite(w.out,1,28,stdout)==28 && fwrite(s.out,1,12,stdout)==12);
    }
}
