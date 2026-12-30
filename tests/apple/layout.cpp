// Boundaries used by the 25G332 dispatcher. tests/wifi/protocols/scan/projection.cpp independently checks scan payloads.
#include <tahoe/apple80211_wire.h>

static_assert(sizeof(apple80211_country_code_data) == 8 && offsetof(apple80211_country_code_data, cc) == 4);
static_assert(sizeof(apple80211_ssid_data) == 40);
static_assert(offsetof(apple80211_ssid_data, ssid_bytes) == 8);
static_assert(offsetof(apple80211_state_data, state) == 4);
static_assert(offsetof(apple80211_sup_channel_data, supported_channels) == 8);
static_assert(offsetof(apple80211_sup_channel_data, extra) == 0x12c8);
static_assert(sizeof(apple80211_channel) == 12);
static_assert(offsetof(apple80211_channel, flags) == 8);
static_assert(offsetof(apple80211_rssi_data, rssi) == 12);
static_assert(offsetof(apple80211_rssi_data, aggregate_rssi_ext) == 48);
static_assert(sizeof(apple80211_rate_data) == 24);
static_assert(offsetof(apple80211_rate_data, mbps) == 8);
static_assert(sizeof(apple80211_mcs_vht_data) == 20);
static_assert(offsetof(apple80211_nss_data, nss) == 4);
