// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <stdint.h>
#include <stddef.h>

// 25G332 x86_64 kernel arguments. Some user-space requests pass only a scalar, so their sizes cannot determine these layouts.
enum : uint32_t {
    APPLE80211_VERSION=1, APPLE80211_VIF_AWDL=6, APPLE80211_S_RUN=4, APPLE80211_M_STA=1,
    APPLE80211_M_POWER_CHANGED=1, APPLE80211_M_COUNTRY_CODE_CHANGED=11, APPLE80211_MAX_RADIO=4, APPLE80211_UNIT_DBM=0,
    APPLE80211_CAP_AES_CCM=3, APPLE80211_CAP_WPA2=14, APPLE80211_CAP_HOST_LOCALE=47,
    APPLE80211_C_FLAG_20MHZ=2, APPLE80211_C_FLAG_40MHZ=4, APPLE80211_C_FLAG_2GHZ=8,
    APPLE80211_C_FLAG_5GHZ=16, APPLE80211_C_FLAG_DFS=0x100, APPLE80211_C_FLAG_ACTIVE=0x80,
    APPLE80211_C_FLAG_EXT_ABV=0x200, APPLE80211_C_FLAG_80MHZ=0x400
};
struct apple80211_version_data { uint32_t version; uint16_t string_len; char string[384]; };
struct apple80211_capability_data { uint32_t version; uint8_t capabilities[21]; };
struct apple80211_power_data { uint32_t version, num_radios, power_state[4]; };
struct apple80211_country_code_data { uint32_t version; char cc[4]; };
struct apple80211_opmode_data { uint32_t version, op_mode; };
struct apple80211_state_data { uint32_t version, state; };
struct apple80211_ssid_data { uint32_t version, ssid_len; uint8_t ssid_bytes[32]; };
struct apple80211_bssid_data { uint32_t version; uint8_t bssid[6]; };
struct apple80211_channel { uint32_t version, channel, flags; };
struct apple80211_channel_data { uint32_t version; apple80211_channel channel; };
struct apple80211_sup_channel_data {
    uint32_t version, num_channels;
    apple80211_channel supported_channels[400];
    uint32_t extra[4];
};
struct apple80211_rssi_data {
    uint32_t version, num_radios, rssi_unit;
    int32_t rssi[4], aggregate_rssi, rssi_ext[4], aggregate_rssi_ext;
};
struct apple80211_nss_data { uint32_t version; uint8_t nss; };
struct apple80211_guard_interval_data { uint32_t version, interval; };
struct apple80211_mcs_data { uint32_t version, mcs; };
struct apple80211_mcs_vht_data { uint32_t version, mcs, nss, width, gi; };
struct apple80211_rate_data { uint32_t version, count, mbps[4]; };
struct apple80211_rate { uint32_t words[3]; };
struct apple80211_rate_set_data { uint32_t version, num_rates; apple80211_rate rates[15]; };
struct apple80211_key { uint32_t words[37]; };

static_assert(sizeof(apple80211_version_data)==0x188 && offsetof(apple80211_version_data,string)==6);
static_assert(sizeof(apple80211_channel_data)==16 && sizeof(apple80211_sup_channel_data)==0x12d8);
static_assert(sizeof(apple80211_rssi_data)==52 && offsetof(apple80211_rssi_data,aggregate_rssi)==28);
static_assert(sizeof(apple80211_power_data)==24 && sizeof(apple80211_capability_data)==28);
static_assert(sizeof(apple80211_bssid_data)==12 && sizeof(apple80211_country_code_data)==8);

// Opaque pointer arguments belong to the caller. Do not retain them after the callback.
struct mloAddrArray;
struct apple80211_debug_command;
// Passed by value in BE, BK, VI, VO order.
struct apple80211_wme_ac { uint32_t value; };
static_assert(sizeof(apple80211_wme_ac)==4);
struct packet_info_tag;
struct PacketSkywalkScratch;

// Types passed only by pointer in the request table.
struct appl80211_chip_diags_data;
struct appl80211_sleep_on_inactivity_config;
struct apple80211AssocCandidates;
struct apple80211ChannelInfo;
struct apple80211ScanRequest;
struct apple80211_apmode_data;
struct apple80211_associated_sleep_config;
struct apple80211_awdl_af_sec_payload_request;
struct apple80211_awdl_af_tx_mode;
struct apple80211_awdl_bssid;
struct apple80211_awdl_cap;
struct apple80211_awdl_cca;
struct apple80211_awdl_config_request;
struct apple80211_awdl_dev_stats;
struct apple80211_awdl_device_capabilities;
struct apple80211_awdl_dfsp_config;
struct apple80211_awdl_dfsp_ucsa_config;
struct apple80211_awdl_election_id;
struct apple80211_awdl_election_metric;
struct apple80211_awdl_election_params;
struct apple80211_awdl_election_rssi_thresholds;
struct apple80211_awdl_extension_state_machine_parameter;
struct apple80211_awdl_master_channel;
struct apple80211_awdl_min_rate;
struct apple80211_awdl_oob_request;
struct apple80211_awdl_peer_traffic_registration;
struct apple80211_awdl_presence_mode;
struct apple80211_awdl_psf_dwell_params;
struct apple80211_awdl_secondary_master_channel;
struct apple80211_awdl_sync_channel_sequence;
struct apple80211_awdl_sync_enabled;
struct apple80211_awdl_sync_frame_template;
struct apple80211_awdl_sync_params;
struct apple80211_awdl_sync_state;
struct apple80211_awdl_txcal_period;
struct apple80211_battery_ps_config;
struct apple80211_bcn_mute_config;
struct apple80211_beacon_info_t;
struct apple80211_beacon_msg;
struct apple80211_bg_motion_profile;
struct apple80211_bg_network;
struct apple80211_bg_params;
struct apple80211_bg_scan;
struct apple80211_bgscan_cached_network_data_list;
struct apple80211_btcoex_2g_chain_disable;
struct apple80211_btcoex_ext_profile;
struct apple80211_btcoex_max_nss_for_ap_data;
struct apple80211_btcoex_profile;
struct apple80211_btcoex_profile_active_data;
struct apple80211_bypass_tx_power_cap;
struct apple80211_channels_info;
struct apple80211_chip_power_limit;
struct apple80211_chip_stats;
struct apple80211_companion_skywalk_if_create;
struct apple80211_congestion_control_indication;
// GET 237 takes a country code as input. Channels start at +12.
struct apple80211_country_channel_data {
    uint32_t version, num_channels;
    char cc[4];
    apple80211_channel supported_channels[400];
};
static_assert(sizeof(apple80211_country_channel_data)==0x12cc &&
              offsetof(apple80211_country_channel_data,cc)==8 &&
              offsetof(apple80211_country_channel_data,supported_channels)==12);
struct apple80211_crash_command;
struct apple80211_dbg_guard_time_params;
struct apple80211_device_accessory_info;
struct apple80211_device_orientation;
struct apple80211_dhcp_renewal_data;
struct apple80211_drbg_entropy;
struct apple80211_dual_power_mode_params;
struct apple80211_dynamic_rssi_window_config;
struct apple80211_dynsar_detail;
struct apple80211_eap_filter_config;
struct apple80211_encrypt;
struct apple80211_extended_bss_info;
struct apple80211_facetime_wificalling_params;
struct apple80211_fastlane;
struct apple80211_feature_flags;
struct apple80211_fw_clock_info;
struct apple80211_fw_clock_source;
struct apple80211_fw_hot_channels;
struct apple80211_gas_query_t;
struct apple80211_he_capability;
struct apple80211_he_counters_ctl;
struct apple80211_host_clock_info;
struct apple80211_hp2p_ctrl;
struct apple80211_ht_capability;
struct apple80211_hw_mac_address;
struct apple80211_ie_data;
struct apple80211_infra_enumerated;
struct apple80211_interface_setting;
struct apple80211_ipv4_params;
struct apple80211_ipv6_params;
struct apple80211_le_scan_params;
struct apple80211_leaky_ap_setting;
struct apple80211_leave_network;
struct apple80211_legacy_roam_profile_config;
struct apple80211_limited_aggregation_config;
struct apple80211_llw_params;
struct apple80211_lmtpc_config;
struct apple80211_low_latency_info;
struct apple80211_lqm_config_t;
struct apple80211_lqm_statistics;
struct apple80211_lqm_summary;
struct apple80211_mimo_config;
struct apple80211_mimo_status;
struct apple80211_mitigate_interference;
struct apple80211_mws_accessory_power_limit;
struct apple80211_mws_antenna_selection;
struct apple80211_mws_condition_id_config;
struct apple80211_mws_rfem_config;
struct apple80211_mws_scan_freq;
struct apple80211_mws_scan_freq_mode;
struct apple80211_mws_time_sharing;
struct apple80211_mws_wifi_channel_bitmap;
struct apple80211_ndd_data;
struct apple80211_network_data;
struct apple80211_noise_per_ant_t;
struct apple80211_offload_arp_data;
struct apple80211_offload_ndp_data;
struct apple80211_offload_tcpka_enable_t;
struct apple80211_os_eligibility;
struct apple80211_p2p_coex_protection;
struct apple80211_p2p_device_capability;
struct apple80211_peer_cache_control;
struct apple80211_peer_cache_maximum_size;
struct apple80211_pm_mode;
struct apple80211_pmk;
struct apple80211_power_budget_t;
struct apple80211_power_debug_info;
struct apple80211_power_profile;
struct apple80211_powersave_data;
struct apple80211_powertable_version_data;
struct apple80211_private_mac_data;
struct apple80211_ranging_authenticate_request_t;
struct apple80211_ranging_capabilities_t;
struct apple80211_ranging_enable_request_t;
struct apple80211_ranging_start_request_t;
struct apple80211_reassoc;
struct apple80211_reset_command;
struct apple80211_roam_cache_data;
struct apple80211_roam_profile_all_bands;
struct apple80211_roam_profile_config;
struct apple80211_rsdb_capability;
struct apple80211_rsn_xe_data;
struct apple80211_rtg_peer_stats_cfg;
struct apple80211_sdb_enable;
struct apple80211_sensing_data_t;
struct apple80211_sensing_disable_t;
struct apple80211_sensing_enable_t;
struct apple80211_set_property_unserialized_data;
struct apple80211_set_roam_lock;
struct apple80211_sib_coex_status;
struct apple80211_slow_wifi_feature_enabled;
struct apple80211_smartcca_opmode;
struct apple80211_standalone_state;
struct apple80211_system_sleep_config;
struct apple80211_thermal_index_t;
struct apple80211_timestamping_en;
struct apple80211_timesync_gpio;
struct apple80211_timesync_info;
struct apple80211_timesync_rx_policy;
struct apple80211_timesync_stats;
struct apple80211_timesync_tx_policy;
struct apple80211_tko_dump;
struct apple80211_tko_params;
struct apple80211_traffic_eng_params;
struct apple80211_trap_info_data;
struct apple80211_trap_mini_dump_data;
struct apple80211_tx_mode_config;
struct apple80211_tx_rate;
struct apple80211_txpower_data;
struct apple80211_txrx_chain_info;
struct apple80211_usb_host_notification_data;
struct apple80211_user_roam_cache;
struct apple80211_vht_capability;
struct apple80211_virt_if_create_data;
struct apple80211_voice_ind_state;
struct apple80211_wcl_abort_join;
struct apple80211_wcl_action_frame;
struct apple80211_wcl_arp_mode;
struct apple80211_wcl_low_latency_stats;
struct apple80211_wcl_qos_params;
struct apple80211_wcl_real_time_mode;
struct apple80211_wcl_traffic_counters;
struct apple80211_wcl_ulofdma_state;
struct apple80211_wcl_wnm_config_t;
struct apple80211_wcl_wnm_offload_t;
struct apple80211_wifi_assertion_data;
struct apple80211_wow_low_power_mode;
struct apple80211_wow_test_data;
struct awdl_peer_advert_add;
struct bss_blacklist;
struct scanHomeAndAwayTime;
struct triggerCC;
