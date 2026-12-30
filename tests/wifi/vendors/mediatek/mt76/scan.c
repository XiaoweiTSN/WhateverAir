// Generate original headers and scan functions from pinned Git objects listed in upstream/vendors/mediatek/mt7922.json.
#include "scan_env.h"
#include "scan.inc"

typedef struct mt76_connac_hw_scan_req Request;
_Static_assert(sizeof(Request) == 1186 && offsetof(Request, channels) == 160 &&
               offsetof(Request, ies) == 226 && offsetof(Request, ext_channels) == 830 &&
               offsetof(Request, bssid) == 1110, "scan request ABI");
typedef struct mt76_connac_hw_scan_done Done;
_Static_assert(sizeof(Done) == 476 && offsetof(Done, sparse_channel_valid_num) == 16 &&
               offsetof(Done, channel_num) == 20 && offsetof(Done, channel_idle_time) == 84 &&
               offsetof(Done, channel_scan_time) == 348, "scan done ABI");
_Static_assert(MT_WFDMA0_HOST_INT_ENA == 0xd4204 && MT_PCIE_MAC_INT_ENABLE == 0x10188 &&
               MT_INT_RX_DONE_ALL == 0x400005 && MT_HIF_REMAP_L1 == 0xfe24c, "PCIe registers");
_Static_assert(MT_TXD0_TX_BYTES == 0xffff && MT_TXD1_WLAN_IDX == 0x3ff &&
               MT_TX_FREE_STATUS == 0x6000, "Connac2 descriptor bits");

// Simulate input size validation only. Check channel permissions independently.
static int submit(struct mt76_phy *phy, struct ieee80211_vif *vif,
                  struct ieee80211_scan_request *scan) {
    const struct cfg80211_scan_request *q = &scan->req;
    if (!q->channels || !q->n_channels || q->n_channels > 64 ||
        q->n_ssids < 0 || q->n_ssids > 4 || (q->n_ssids && !q->ssids) ||
        q->ie_len > MT76_CONNAC_SCAN_IE_LEN || (q->ie_len && !q->ie))
        return -EINVAL;
    for (int i = 0; i < q->n_ssids; ++i)
        if (q->ssids[i].ssid_len > IEEE80211_MAX_SSID_LEN)
            return -EINVAL;
    for (uint32_t i = 0; i < q->n_channels; ++i) {
        const struct ieee80211_channel *ch = q->channels[i];
        if (!ch || !ch->hw_value || ch->hw_value > 255 ||
            (ch->band != NL80211_BAND_2GHZ && ch->band != NL80211_BAND_5GHZ &&
             ch->band != NL80211_BAND_6GHZ))
            return -EINVAL;
    }
    return mt76_connac_mcu_hw_scan(phy, vif, scan);
}

// Export only the simulated event order, excluding command contents.
static int cancel(struct mt76_phy *phy, struct ieee80211_vif *vif) {
    const struct mt76_dev *d = phy->dev;
    int result = mt76_connac_mcu_cancel_hw_scan(phy, vif);
    for (size_t i = 0; i < d->count; ++i) {
        switch (d->history[i]) {
        case START: puts("WA scan"); break;
        case NOTIFIED: puts("WA cancelled"); break;
        case CANCEL: puts(result ? "WA cancel-failed" : "WA cancel-sent"); break;
        }
    }
    return result;
}

int main(void) {
    struct mt76_dev d = {.chip = 0x7922};
    struct mt76_phy phy = {.dev = &d, .hw = &d};
    struct mt76_vif_link link = {.idx = 3};
    struct ieee80211_vif vif = {&link};
    struct ieee80211_channel ch[] = {{NL80211_BAND_2GHZ, 6}, {NL80211_BAND_5GHZ, 149},
                                     {NL80211_BAND_6GHZ, 5}};
    struct ieee80211_channel *list[64];
    for (size_t i = 0; i < 64; i++)
        list[i] = &ch[i % 3];
    u8 ie[MT76_CONNAC_SCAN_IE_LEN] = {0};
    ie[sizeof(ie)-1] = 0xab;
    struct cfg80211_ssid ssids[4] = {0};
    struct ieee80211_scan_request request = {.req = {.channels = list, .ssids = ssids}};
    struct cfg80211_scan_request *q = &request.req;
    memset(q->bssid, 0xff, sizeof(q->bssid));
    const Request *r = &d.buf.msg;
    // Honor Linux input bounds before allocating any resources.
    assert(submit(&phy, &vif, &request) == -EINVAL);
    q->n_channels = 65;
    assert(submit(&phy, &vif, &request) == -EINVAL);
    q->n_channels = 1;
    q->n_ssids = 5;
    assert(submit(&phy, &vif, &request) == -EINVAL);
    q->n_ssids = 1;
    ssids[0].ssid_len = 33;
    assert(submit(&phy, &vif, &request) == -EINVAL);
    q->n_ssids = 0;
    q->ie = ie;
    q->ie_len = sizeof(ie) + 1;
    assert(submit(&phy, &vif, &request) == -EINVAL);
    q->ie_len = 0;
    list[0] = NULL;
    assert(submit(&phy, &vif, &request) == -EINVAL);
    list[0] = ch;
    d.no_mem = true;
    assert(submit(&phy, &vif, &request) == -ENOMEM && !phy.state && !d.count);
    d.no_mem = false;
    d.start_err = -EIO;
    assert(submit(&phy, &vif, &request) == -EIO && !phy.state && !d.buf.owned);
    assert(link.scan_seq_num == 1 && d.count == 1);
    d.start_err = 0;
    d.count = 0;
    assert(submit(&phy, &vif, &request) == 0 && phy.state);
    assert(!r->scan_type && !r->probe_req_num && r->ssid_type == 1);
    assert(!r->channel_dwell_time && !r->timeout_value && r->scan_func == BIT(5));
    assert(r->seq_num == 2 && r->bss_idx == 3 && r->version == 1);
    assert(submit(&phy, &vif, &request) == -EBUSY && d.count == 1);
    d.cancel_err = -EIO;
    assert(cancel(&phy, &vif) == -EIO);
    assert(!phy.state && d.count == 3 && d.cancelled_seq == 2);
    assert(d.history[0] == START && d.history[1] == NOTIFIED && d.history[2] == CANCEL);

    // Start a fresh simulation session. Cancellation notification does not establish that hardware stopped.
    d = (struct mt76_dev){.chip = 0x7922};
    link.scan_seq_num = 126;
    link.band_idx = 1;
    q->n_channels = 32;
    q->n_ssids = 1;
    ssids[0].ssid_len = 0;
    assert(submit(&phy, &vif, &request) == 0 && r->seq_num == 255);
    assert(r->channels_num == 32 && !r->ext_channels_num && !r->ssids_num);
    assert(r->scan_type == 1 && r->probe_req_num == 2 && r->ssid_type == 1);
    assert(cancel(&phy, &vif) == 0 && d.cancelled_seq == 127);
    assert(d.history[1] == NOTIFIED && d.history[2] == CANCEL);

    d.count = 0;
    q->n_channels = 33;
    assert(submit(&phy, &vif, &request) == 0 && r->seq_num == 128);
    assert(r->channels_num == 32 && r->ext_channels_num == 1 &&
           r->ext_channels[0].channel_num == 5 && r->ext_channels[0].band == 3);
    clear_bit(MT76_HW_SCANNING, &phy.state);
    q->n_channels = 64;
    q->n_ssids = 4;
    for (int i = 0; i < 4; i++) {
        memset(ssids[i].ssid, 'a'+i, 32);
        ssids[i].ssid_len = 32;
    }
    q->ie_len = sizeof(ie);
    q->flags = NL80211_SCAN_FLAG_RANDOM_ADDR;
    q->mac_addr_mask[0] = 0xff;
    q->mac_addr[0] = 2;
    assert(submit(&phy, &vif, &request) == 0 && r->seq_num == 129);
    assert(r->channels_num == 32 && r->ext_channels_num == 32 && r->channel_type == 4);
    assert(r->ssids_num == 4 && r->ssid_type == 4 && r->ssid_type_ext == 1);
    assert(r->ssids[3].ssid[31] == 'd' && r->ssids[3].ssid_len == 32);
    assert(r->ies_len == sizeof(ie) && !memcmp(r->ies, ie, sizeof(ie)));
    assert(r->scan_func == (BIT(0) | BIT(5)) && r->random_mac[0] == 2 &&
           r->random_mac[1] == 0xaa && !memcmp(r->bssid, q->bssid, ETH_ALEN));
    assert(r->channels[0].band == 1 && r->channels[1].band == 2 &&
           r->ext_channels[31].channel_num == 6 && !d.buf.owned);
    puts("Upstream mt76 scan and cancellation passed with notification preceding the cancel command");
}
