import unittest

from tools.apple import tahoe


class TahoeABI(unittest.TestCase):
    def test_policy_requests(self):
        self.assertIn("setIE", tahoe.STATION)
        self.assertIn("setPRIVATE_MAC", tahoe.STATION)
        self.assertTrue({"setWCL_SET_ROAM_LOCK","setWCL_REASSOC"} <= tahoe.STATION)
        self.assertTrue({"setBSS_BLACKLIST","getWCL_FW_HOT_CHANNELS"} <= tahoe.STATION)
        self.assertIn("setWCL_LIMITED_AGGREGATION", tahoe.STATION)
        self.assertIn("setWCL_ARP_MODE", tahoe.STATION)
        self.assertTrue({"getPOWERSAVE", "setPOWERSAVE", "setPM_MODE", "setWCL_QOS_PARAMS",
                         "setWCL_REAL_TIME_MODE"} <= tahoe.STATION)

    def test_local_phy_getters(self):
        self.assertIn("setWCL_SET_SCAN_HOME_AWAY_TIME", tahoe.STATION)
        for name in ("getHT_CAPABILITY", "getVHT_CAPABILITY", "getHE_CAPABILITY",
                         "getRATE", "getGUARD_INTERVAL", "getMCS", "getMCS_VHT"):
            self.assertIn(name, tahoe.STATION)
            self.assertNotIn(name, tahoe.IMPLEMENTED)

    def test_parameter_or_method_drift(self):
        local = "__ZN16WhateverAirInfra6attachEP9IOService"
        tahoe.check_override("WhateverAirInfra", 0x670, local, ["__ZN9IOService6attachEPS_"])
        for target in ("__ZN9IOService6attachEPK9IOService", "__ZNK9IOService6attachEPS_",
                       "__ZN9IOService6detachEP9IOService", "___cxa_pure_virtual"):
            with self.assertRaises(ValueError):
                tahoe.check_override("WhateverAirInfra", 0x670, local, [target])
        with self.assertRaises(ValueError):
            tahoe.check_override("WhateverAirController", 0x670, local, [local])

    def test_join_queries_are_station_only(self):
        self.assertTrue({"getWCL_LOW_LATENCY_INFO", "setWCL_ASSOCIATE", "setWCL_UPDATE_FAST_LANE",
                         "setWCL_LINK_UP_DONE", "setINFRA_ENUMERATED"} <= tahoe.STATION)
        self.assertFalse(tahoe.STATION & tahoe.IMPLEMENTED)
        self.assertNotIn("setDBRG_ENTROPY", tahoe.STATION)

    def test_coexistence_dispatch(self):
        # Use the 25G332 IO80211Family dispatch independently of the generated header input.
        names = [f"other{i}" for i in range(199)]
        for i, name in [(30, "getMAX_NSS_FOR_AP"), (103, "setBTCOEX_PROFILE"),
                        (104, "setBTCOEX_PROFILE_ACTIVE"), (106, "setBTCOEX_2G_CHAIN_DISABLE"),
                        (193, "setBTCOEX_EXT_PROFILE"), (63, "getWCL_LOW_LATENCY_INFO_STATS"),
                        (64, "getWCL_BGSCAN_CACHE_RESULT"), (124, "setWCL_LEGACY_ROAM_PROFILE_CONFIG"),
                        (125, "setWCL_ROAM_PROFILE_CONFIG"), (140, "setWCL_ULOFDMA_STATE"),
                        (143, "setOS_FEATURE_FLAGS"), (147, "setWCL_CONFIG_BG_MOTIONPROFILE"),
                        (148, "setWCL_CONFIG_BG_NETWORK"), (149, "setWCL_CONFIG_BGSCAN"),
                        (150, "setWCL_CONFIG_BG_PARAMS")]:
            names[i] = name
        tahoe.check_coexistence(names)
        names[180]="setWCL_ASSOCIATE"
        header = "".join(f"    virtual IOReturn {name}(void*) = 0;\n" for name in names)
        generated = tahoe.unsupported(header, {"setWCL_ASSOCIATE"})
        self.assertEqual(generated.count("observeRadioRequest("), 2)
        for index, request in ((103, 255), (106, 260)):
            self.assertIn(f"observeUnsupported({index}); observeRadioRequest({request},data); "
                          "return kIOReturnUnsupported;", generated)
        self.assertNotIn("observeRadioRequest(", tahoe.unsupported(header, {"other0"}))
        for i in (30, 103, 104, 106, 193, 63, 64, 124, 125, 140, 143, 147, 148, 149, 150):
            shifted = names.copy()
            shifted[i], shifted[i+1] = shifted[i+1], shifted[i]
            with self.assertRaises(ValueError):
                tahoe.check_coexistence(shifted)

    def test_only_reviewed_shape_gets_unsupported(self):
        text = "".join(f"    virtual IOReturn request{i}(void*) = 0;\n" for i in range(199))
        self.assertEqual(tahoe.unsupported(text).count("return kIOReturnUnsupported;"), 199)
        partial = tahoe.unsupported(text, {"request0", "request1", "request32"})
        self.assertEqual(partial.count("return kIOReturnUnsupported;"), 196)
        self.assertIn("observeUnsupported(198);", partial)
        self.assertNotIn("observeUnsupported(32);", partial)
        self.assertNotIn("request32(", partial)
        with self.assertRaises(ValueError):
            tahoe.unsupported(text, {"missing"})
        for change in (text.replace("request11(", "request0("), text.replace("void*", "void**"),
                       text.replace("IOReturn", "bool", 1), text + "virtual IOReturn more(void*) = 0;\n"):
            with self.assertRaises(ValueError):
                tahoe.unsupported(change)
