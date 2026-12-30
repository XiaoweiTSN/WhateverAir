// Run upstream payload builders against fixed inputs only. No device connection or kernel compatibility shim.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include <errno.h>
#include <stdbool.h>

enum {
    IEEE80211_CHAN_DISABLED = 1, IEEE80211_CHAN_NO_IR = 2, IEEE80211_CONF_MONITOR = 4,
    NL80211_BAND_2GHZ = 0, NL80211_BAND_6GHZ = 3, NL80211_CHAN_WIDTH_80P80 = 4
};
struct ieee80211_channel { int band; __le16 hw_value; u32 flags; };
struct cfg80211_chan_def { struct ieee80211_channel *chan; int center_freq1, center_freq2, width; };
struct mt76_phy {
    struct mt76_dev *dev;
    struct { struct { int n_channels; struct ieee80211_channel *channels; } sband; }
        sband_2g, sband_5g, sband_6g;
    struct cfg80211_chan_def chandef;
    u8 antenna_mask;
    bool offchannel;
};
struct mt792x_phy { struct mt792x_dev *dev; struct mt76_phy *mt76; };
struct mt792x_dev { struct mt76_dev mt76; struct mt792x_phy phy; };

#define BUILD_BUG_ON(cond) _Static_assert(!(cond), #cond)
#define strscpy(dst,src) assert(strlcpy((char *)(dst), (src), sizeof(dst)) < sizeof(dst))
#define hweight8(x) __builtin_popcount((u8)(x))
#define cfg80211_reg_can_beacon(...) (assert(0), false)
static u8 ieee80211_frequency_to_channel(int freq) { assert(freq == 2412); return 1; }
static u8 mt76_connac_chan_bw(struct cfg80211_chan_def *c) { assert(c->width == 20); return 0; }

// Build the domain table once. No extra uninitialized space precedes the 12-byte header.
static struct sk_buff domain;
static struct sk_buff *mt76_mcu_msg_alloc(struct mt76_dev *dev, const void *data, size_t len) {
    assert(dev && !data && len == 100 && domain.len == 0);
    return &domain;
}
static void skb_reserve(struct sk_buff *buf, size_t n) {
    assert(buf == &domain && !buf->len && n == 12);
    buf->len = n;
}
static void skb_put_data(struct sk_buff *buf, const void *data, size_t n) {
    assert(buf == &domain && n == 8 && buf->len + n <= 100);
    memcpy((u8 *)buf->words + buf->len, data, n);
    buf->len += n;
}
static void *__skb_push(struct sk_buff *buf, size_t n) {
    assert(buf == &domain && n == 12 && buf->len == 100);
    return buf->words;
}
static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *data, size_t n, bool wait) {
    assert(dev && wait == (cmd != MCU_CE_CMD(CHIP_CONFIG) && cmd != MCU_CE_CMD(SET_CHAN_DOMAIN)));
    assert(fwrite(data, 1, n, stdout) == n);
    return 0;
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *dev, struct sk_buff *buf, int cmd, bool wait) {
    assert(buf == &domain && cmd == MCU_CE_CMD(SET_CHAN_DOMAIN));
    return mt76_mcu_send_msg(dev, cmd, buf->words, buf->len, wait);
}

#pragma clang diagnostic push
// Upstream mt76_connac_mcu_set_mac_enable leaves hdr_trans unused.
#pragma clang diagnostic ignored "-Wunused-parameter"
#include "radio.inc"
#pragma clang diagnostic pop

static void radio_payloads(void) {
    struct mt792x_dev dev = {.mt76.alpha2 = {'0', '0'}};
    struct ieee80211_channel channels[11];
    for (unsigned i = 0; i < 11; ++i)
        channels[i] = (struct ieee80211_channel){NL80211_BAND_2GHZ, i + 1, IEEE80211_CHAN_NO_IR};
    struct mt76_phy phy = {.dev = &dev.mt76, .sband_2g.sband = {11, channels},
        .chandef = {.chan = channels, .center_freq1 = 2412, .width = 20}, .antenna_mask = 3};
    dev.phy = (struct mt792x_phy){&dev, &phy};
    assert(!mt7921_mcu_set_eeprom(&dev));
    assert(!mt76_connac_mcu_set_deep_sleep(&dev.mt76, false));
    assert(!mt76_connac_mcu_set_mac_enable(&dev.mt76, 0, true, false));
    assert(!mt76_connac_mcu_set_channel_domain(&phy));
    assert(!mt7921_mcu_set_chan_info(&dev.phy, MCU_EXT_CMD(SET_RX_PATH)));
    assert(!mt76_connac_mcu_set_mac_enable(&dev.mt76, 0, false, false));
}
