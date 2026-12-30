// Build upstream payloads independently from identical injected inputs. Little-endian hosts only. All identifiers are synthetic.
#include "scan_env.h"
#include "scan.inc"

int main(int argc, char **argv) {
    assert(argc == 2);
    const bool station = strcmp(argv[1], "station") == 0;
    assert(station || strcmp(argv[1], "menu") == 0);
    struct mt76_dev dev = {.chip = 0x7922};
    struct mt76_phy phy = {.dev = &dev, .hw = &dev};
    struct mt76_vif_link link = {.idx = 3};
    struct ieee80211_vif vif = {&link};
    struct ieee80211_channel channels[64], *list[64];
    for (int i = 0; i < 64; ++i) {
        channels[i].hw_value = (uint16_t)(i+1);
        channels[i].band = i < 14 ? NL80211_BAND_2GHZ : NL80211_BAND_5GHZ;
        list[i] = &channels[i];
    }
    struct cfg80211_ssid ssids[4] = {0};
    u8 extras[MT76_CONNAC_SCAN_IE_LEN]={221,5,0x12,0x34,0x56,1,2};
    extras[sizeof(extras)-1]=0xab;
    struct ieee80211_scan_request scan = {.req = {.channels = list, .ssids = ssids}};
    struct cfg80211_scan_request *q = &scan.req;
    const uint32_t sizes[] = {1, 2, 32, 33, 64};
    for (unsigned pass = 0; pass < 5; ++pass) {
        for (unsigned mode = 0; mode <= 5; ++mode) {
            q->n_ssids = mode > 1 ? (int)mode-1 : (int)mode;
            if (station) {
                q->ie=extras;
                q->ie_len=mode && pass>=2 ? (pass==2 ? 7 : sizeof(extras)) : 0;
                q->flags=mode && pass>=3 ? NL80211_SCAN_FLAG_RANDOM_ADDR : 0;
                q->mac_addr_mask[0]=0xff;
                q->mac_addr[0]=2;
            }
            memset(ssids, 0, sizeof(ssids));
            for (unsigned s = 0; s+1 < mode; ++s) {
                ssids[s].ssid_len = s == 3 ? 32 : s+1;
                memset(ssids[s].ssid, 0xf0+s, ssids[s].ssid_len);
            }
            if (pass & 1) {
                const u8 addr[] = {2, 0, 0, 0, 0, 1};
                memcpy(q->bssid, addr, sizeof(addr));
            } else {
                memset(q->bssid, 0xff, sizeof(q->bssid));
            }
            for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i) {
                q->n_channels = sizes[i];
                dev.count = 0;
                assert(mt76_connac_mcu_hw_scan(&phy, &vif, &scan) == 0);
                assert(fwrite(&dev.buf.msg, 1, sizeof(dev.buf.msg), stdout) == 1186);
                assert(mt76_connac_mcu_cancel_hw_scan(&phy, &vif) == 0);
                const u8 cancel[4] = {dev.cancelled_seq, 0, 0, 0};
                assert(fwrite(cancel, 1, sizeof(cancel), stdout) == 4);
            }
        }
    }
    // Generate all five possible cold-boot passive requests. Round three has two mutually exclusive channel ranges.
    const u8 token[] = {1, 2, 3, 3, 4};
    const u8 start[] = {1, 1, 1, 7, 1};
    const u8 count[] = {11, 11, 5, 5, 11};
    q->n_ssids = 0;
    q->flags=0;
    q->ie_len=0;
    memset(q->bssid, 0xff, sizeof(q->bssid));
    for (unsigned i = 0; i < sizeof(token); ++i) {
        link = (struct mt76_vif_link){.scan_seq_num = (u8)(token[i] - 1)};
        q->channels = &list[start[i] - 1];
        q->n_channels = count[i];
        dev.count = 0;
        assert(mt76_connac_mcu_hw_scan(&phy, &vif, &scan) == 0);
        assert(fwrite(&dev.buf.msg, 1, sizeof(dev.buf.msg), stdout) == 1186);
        assert(mt76_connac_mcu_cancel_hw_scan(&phy, &vif) == 0);
        assert(dev.cancelled_seq == token[i]);
    }
    assert(fflush(stdout) == 0);
    return 0;
}
