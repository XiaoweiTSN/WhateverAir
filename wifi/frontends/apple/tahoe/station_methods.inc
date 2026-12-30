// Inside WhateverAirInfra. Read committed values on the control queue without synchronous device queries.
    IOReturn getCOUNTRY_CHANNELS(apple80211_country_channel_data *out) override {
        return live ? live->countryChannels(out) : kIOReturnNotReady;
    }
    bool associated() {
        return live && live->gated() && live->open() && live->enabled() && live->menu.current();
    }
    IOReturn setPRIVATE_MAC(apple80211_private_mac_data *p) override {
        return live ? live->setScanPrivacy(p,28) : kIOReturnNotReady;
    }
    IOReturn setIE(apple80211_ie_data *p) override {
        return live ? live->changeElement(p,2068) : kIOReturnNotReady;
    }
    IOReturn getWCL_FW_HOT_CHANNELS(apple80211_fw_hot_channels *out) override {
        return live ? live->hotChannels(out,20) : kIOReturnNotReady;
    }
    IOReturn setBSS_BLACKLIST(bss_blacklist *p) override {
        return live ? live->excludeBss(p,43) : kIOReturnNotReady;
    }
    IOReturn setWCL_SET_ROAM_LOCK(apple80211_set_roam_lock *p) override {
        return live ? live->roamLock(p,1) : kIOReturnNotReady;
    }
    IOReturn setWCL_ROAM_PROFILE_CONFIG(apple80211_roam_profile_config *p) override {
        return live ? live->roamProfile(p,572) : kIOReturnNotReady;
    }
    IOReturn setWCL_REASSOC(apple80211_reassoc *p) override {
        return live ? live->reassociate(p,188) : kIOReturnNotReady;
    }
    IOReturn getPOWERSAVE(apple80211_powersave_data *out) override {
        return live ? live->powerPreference(out,8) : kIOReturnNotReady;
    }
    IOReturn setPOWERSAVE(apple80211_powersave_data *p) override {
        return live ? live->configureLink(5,p,8) : kIOReturnNotReady;
    }
    IOReturn setPM_MODE(apple80211_pm_mode *p) override {
        return live ? live->configureLink(392,p,8) : kIOReturnNotReady;
    }
    IOReturn setWCL_REAL_TIME_MODE(apple80211_wcl_real_time_mode *p) override {
        return live ? live->configureLink(436,p,1) : kIOReturnNotReady;
    }
    IOReturn setWCL_LIMITED_AGGREGATION(apple80211_limited_aggregation_config *p) override {
        return live ? live->configureLink(493,p,8) : kIOReturnNotReady;
    }
    IOReturn setWCL_ARP_MODE(apple80211_wcl_arp_mode *p) override {
        return live ? live->configureArp(p,20) : kIOReturnNotReady;
    }
    IOReturn setWCL_QOS_PARAMS(apple80211_wcl_qos_params *p) override {
        return live ? live->configureLink(443,p,24) : kIOReturnNotReady;
    }
    IOReturn getWCL_LOW_LATENCY_INFO(apple80211_low_latency_info *out) override {
        return live ? live->lowLatency(out) : kIOReturnNotReady;
    }
    IOReturn setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime *request) override {
        return live ? live->configureScan(request,8) : kIOReturnNotReady;
    }
    IOReturn getHT_CAPABILITY(apple80211_ht_capability *out) override {
        return live ? live->localPhy(154,out,32) : kIOReturnNotReady;
    }
    IOReturn getVHT_CAPABILITY(apple80211_vht_capability *out) override {
        return live ? live->localPhy(214,out,20) : kIOReturnNotReady;
    }
    IOReturn getHE_CAPABILITY(apple80211_he_capability *out) override {
        return live ? live->localPhy(570,out,40) : kIOReturnNotReady;
    }
    IOReturn getRATE(apple80211_rate_data *out) override {
        return live ? live->txQuery(8,out,sizeof *out) : kIOReturnNotReady;
    }
    IOReturn getGUARD_INTERVAL(apple80211_guard_interval_data *out) override {
        return live ? live->txQuery(55,out,sizeof *out) : kIOReturnNotReady;
    }
    IOReturn getMCS(apple80211_mcs_data *out) override {
        return live ? live->txQuery(57,out,sizeof *out) : kIOReturnNotReady;
    }
    IOReturn getMCS_VHT(apple80211_mcs_vht_data *out) override {
        return live ? live->txQuery(195,out,sizeof *out) : kIOReturnNotReady;
    }
    IOReturn setWCL_ASSOCIATE(apple80211AssocCandidates *request) override {
        return live ? live->associate(request) : kIOReturnNotReady;
    }
    IOReturn setWCL_JOIN_ABORT(apple80211_wcl_abort_join *) override {
        return live ? live->leave(true) : kIOReturnNotReady;
    }
    IOReturn setWCL_LEAVE_NETWORK(apple80211_leave_network *) override {
        return live ? live->leave(false) : kIOReturnNotReady;
    }
    IOReturn setWCL_UPDATE_FAST_LANE(apple80211_fastlane *request) override {
        return live ? live->updateFastLane(request) : kIOReturnNotReady;
    }
    IOReturn setWCL_LINK_UP_DONE(void *) override {
        return live ? live->linkUpDone() : kIOReturnNotReady;
    }
    IOReturn setINFRA_ENUMERATED(apple80211_infra_enumerated *request) override {
        return live ? live->enumerated(request) : kIOReturnNotReady;
    }
    IOReturn getCHANNEL(apple80211_channel_data *out) override {
        if (!out) return kIOReturnBadArgument;
        if (!associated()) return kIOReturnNotReady;
        const auto *r=live->map().find(live->menu.ap.channel);
        if (!r) return kIOReturnNotReady;
        bzero(out,sizeof *out);
        out->version=APPLE80211_VERSION;
        live->fillChannel(out->channel,*r,live->map());
        const auto operating=live->menu.phy.operating();
        if (operating.primary==r->primary && operating.widthMHz==80) {
            out->channel.flags=(out->channel.flags & ~uint32_t(APPLE80211_C_FLAG_20MHZ)) | APPLE80211_C_FLAG_80MHZ;
        } else if (operating.primary==r->primary && operating.widthMHz==40) {
            out->channel.flags=(out->channel.flags & ~uint32_t(APPLE80211_C_FLAG_20MHZ)) | APPLE80211_C_FLAG_40MHZ |
                               (operating.center>operating.primary ? APPLE80211_C_FLAG_EXT_ABV : 0u);
        }
        return kIOReturnSuccess;
    }
    IOReturn getRSSI(apple80211_rssi_data *out) override {
        if (!out) return kIOReturnBadArgument;
        if (!associated()) return kIOReturnNotReady;
        bzero(out,sizeof *out);
        out->version=APPLE80211_VERSION;
        out->num_radios=1;
        out->rssi_unit=APPLE80211_UNIT_DBM;
        out->rssi[0]=out->aggregate_rssi=out->rssi_ext[0]=out->aggregate_rssi_ext=live->menu.ap.signal;
        return kIOReturnSuccess;
    }
    IOReturn getNSS(apple80211_nss_data *out) override {
        static_assert(sizeof(*out)==8 && offsetof(apple80211_nss_data,nss)==4);
        return live ? live->txQuery(353,out,sizeof *out) : kIOReturnNotReady;
    }
    IOReturn getBEACON_INFO(apple80211_beacon_info_t *out) override {
        if (!out) return kIOReturnBadArgument;
        if (!associated() || !live->menu.latest.observations || !live->menu.latest.beacon[4])
            return kIOReturnNotReady;
        const auto &bytes=live->menu.latest.beacon;
        memcpy(out,bytes,sizeof bytes);
        return kIOReturnSuccess;
    }
    IOReturn getWCL_BSS_INFO(apple80211_beacon_msg *out) override {
        return live ? live->currentBss(out) : kIOReturnNotReady;
    }
    IOReturn getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info *out) override {
        if (!out) return kIOReturnBadArgument;
        if (!associated()) return kIOReturnNotReady;
        static_assert(APPLE80211_VERSION==1 && sizeof(apple80211_rate_set_data)==0xbc &&
                      offsetof(apple80211_rate_set_data,num_rates)==4 &&
                      offsetof(apple80211_rate_set_data,rates)==8 && sizeof(apple80211_rate)==12);
        return live->extendedBss(out);
    }
    IOReturn getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters *out) override {
        return live ? live->trafficCounters(out,56) : kIOReturnNotReady;
    }
