// Single-threaded host stubs for two pinned upstream functions model only message memory and events.
// No kernel locks, DMA, firmware ACKs or timing. Never link into the driver.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the host fixture requires little endian"
#endif
typedef uint8_t u8;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define BIT(n) (1UL << (n))
#define GENMASK(h, l) ((~0UL << (l)) & (~0UL >> (sizeof(long) * 8 - 1 - (h))))
#define FIELD_PREP(m, v) (((unsigned long)(v) << __builtin_ctzl(m)) & (m))
#define cpu_to_le16(n) ((__le16)(n))
#define cpu_to_le32(n) ((__le32)(n))
#define max_t(t, x, y) ((t)(x) > (t)(y) ? (t)(x) : (t)(y))
#define min_t(t, x, y) ((t)(x) < (t)(y) ? (t)(x) : (t)(y))
#define ETH_ALEN 6
#define IEEE80211_MAX_SSID_LEN 32
#define NL80211_SCAN_FLAG_RANDOM_ADDR BIT(3)
#include "limit.h"
#include "wire.h"
#include "mt7921/regs.h"
#include "mt76_connac2_mac.h"

enum { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ = 3 };
enum { MT76_HW_SCANNING = 5 };
struct ieee80211_channel { int band; uint16_t hw_value; };
struct cfg80211_ssid { u8 ssid[IEEE80211_MAX_SSID_LEN], ssid_len; };
struct cfg80211_scan_request {
    struct cfg80211_ssid *ssids;
    int n_ssids;
    uint32_t n_channels;
    const u8 *ie;
    size_t ie_len;
    uint32_t flags;
    u8 bssid[ETH_ALEN], mac_addr[ETH_ALEN], mac_addr_mask[ETH_ALEN];
    struct ieee80211_channel **channels;
};
struct ieee80211_scan_request { struct cfg80211_scan_request req; };
struct cfg80211_scan_info { bool aborted; };
struct mt76_vif_link { u8 scan_seq_num, band_idx, idx; };
struct ieee80211_vif { struct mt76_vif_link *drv_priv; };
struct sk_buff { struct mt76_connac_hw_scan_req msg; bool owned; };

enum event { START, NOTIFIED, CANCEL };
struct mt76_dev {
    unsigned chip;
    struct sk_buff buf;
    bool no_mem;
    int start_err, cancel_err;
    enum event history[4];
    size_t count;
    u8 cancelled_seq;
};
struct mt76_phy { struct mt76_dev *dev, *hw; unsigned long state; };

static void record(struct mt76_dev *dev, enum event event) {
    assert(dev->count < sizeof(dev->history) / sizeof(dev->history[0]));
    dev->history[dev->count++] = event;
}
static bool is_connac2(const struct mt76_dev *d) { return d->chip == 0x7922; }
static bool test_bit(int n, unsigned long *p) { return (*p & BIT(n)) != 0; }
static void set_bit(int n, unsigned long *p) { *p |= BIT(n); }
static void clear_bit(int n, unsigned long *p) { *p &= ~BIT(n); }
static bool test_and_clear_bit(int n, unsigned long *p) {
    bool was = test_bit(n, p);
    clear_bit(n, p);
    return was;
}

static struct sk_buff *mt76_mcu_msg_alloc(struct mt76_dev *d, const void *msg, size_t len) {
    assert(!d->buf.owned && !msg && len == sizeof(d->buf.msg));
    if (d->no_mem)
        return NULL;
    d->buf.owned = true;
    return &d->buf;
}
static void *skb_put_zero(struct sk_buff *buf, size_t len) {
    assert(buf->owned && len == sizeof(buf->msg));
    return memset(&buf->msg, 0, len);
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *d, struct sk_buff *buf, int cmd, bool wait) {
    assert(cmd == 0x40003 && !wait && buf == &d->buf && buf->owned);
    record(d, START);
    buf->owned = false;
    return d->start_err;
}
static int mt76_mcu_send_msg(struct mt76_dev *d, int cmd, const void *data, size_t n, bool wait) {
    const u8 *p = data;
    assert(cmd == 0x4001b && !wait && n == 4);
    assert(!p[1] && !p[2] && !p[3]);
    d->cancelled_seq = p[0];
    record(d, CANCEL);
    return d->cancel_err;
}
static void ieee80211_scan_completed(struct mt76_dev *d, struct cfg80211_scan_info *info) {
    assert(info->aborted);
    record(d, NOTIFIED);
}
static void get_random_mask_addr(u8 *out, const u8 *base, const u8 *mask) {
    // Fixed test bytes check mask propagation only.
    for (size_t i = 0; i < ETH_ALEN; ++i)
        out[i] = (base[i] & mask[i]) | (0xaa & ~mask[i]);
}
