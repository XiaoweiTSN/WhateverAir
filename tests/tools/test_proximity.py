import re
from pathlib import Path
import unittest
from tools.apple import tahoe


class ProximityTable(unittest.TestCase):
    def test_wireless_packet_tables(self):
        # The normal 25G332 packet ends at 0x1e0. With diagnostics enabled the manager takes the base from the wireless packet.
        self.assertEqual(tahoe.PACKET_TABLES["IOSkywalkNetworkPacket"]["slots"], 61)
        self.assertEqual(tahoe.PACKET_TABLES["IO80211NetworkPacket"]["slots"], 72)
        self.assertEqual(tahoe.PACKET_TABLES["IOSkywalkPacketBufferPool"]["slots"], 51)
        for cls, offset in (("WhateverAirPacketPool", 0x180), ("WhateverAirPacket", 0x1f0),
                            ("WhateverAirPacket", 0x1f8), ("WhateverAirAWDL", 0xf30),
                            ("WhateverAirAWDL", 0xf38)):
            tahoe.check_packet_slot(cls, offset, False)
            with self.assertRaises(ValueError):
                tahoe.check_packet_slot(cls, offset, True)
        tahoe.check_packet_slot("WhateverAirPacket", 0x140, True)

    def test_probe_layout_and_slots(self):
        from tools.analysis import diagnostics as status
        header=Path("wifi/frontends/apple/tahoe/proximity.hpp").read_text()
        text=header.split("enum Field : unsigned {")[1].split(", Count")[0]
        parts=re.findall(r"[A-Za-z]+",text)
        self.assertEqual(["version","generation"]+[i[0].lower()+i[1:] for i in parts],status.DISCOVERY)
        self.assertEqual(status.AWDL_REQUESTS,tahoe.PROXIMITY)

    def test_separate_requests(self):
        # Check both dispatch directions on 25G332, especially request numbers shared by different roles.
        self.assertEqual(len(tahoe.PROXIMITY), 63)
        self.assertEqual(tahoe.PROXIMITY[4:7], (116, 117, 118))
        self.assertEqual(tahoe.PROXIMITY[27:30], (1, 4, 116))
        self.assertEqual(tahoe.PROXIMITY[40:44], (143, 149, 151, 155))
        self.assertEqual(tahoe.PROXIMITY[50], 225)
        self.assertEqual(tahoe.PROXIMITY[-4:], (414, 418, 432, 467))
        with self.assertRaises(ValueError):
            tahoe.proximity("virtual IOReturn setAWDL_SYNC_PARAMS(data*) = 0;")

    def test_pending_packet_overrides(self):
        # Check the two 25G332 declarations and override symbols directly, independently of header substitutions.
        header = (tahoe.SDK / "tahoe/io80211_awdl.h").read_text()
        methods = re.findall(r"virtual void (\w+PendingPackets\w*)\(IO80211NetworkPacket\*\*, unsigned int\);", header)
        self.assertEqual(methods, ["sendPendingPacketsToStack", "freePendingPackets"])
        for i, method in enumerate(methods):
            slot = 0xf30 + i*8
            suffix = str(len(method)) + method + "EPP20IO80211NetworkPacketj"
            native = ["__ZN23IO80211VirtualInterface" + suffix]
            cls = "WhateverAirAWDL"
            symbol = "__ZN" + str(len(cls)) + cls + suffix
            tahoe.check_override(cls, slot, symbol, native)
            for bad in (symbol[:-1]+"m", symbol.replace(method, methods[1-i])):
                with self.assertRaises(ValueError):
                    tahoe.check_override(cls, slot, bad, native)
