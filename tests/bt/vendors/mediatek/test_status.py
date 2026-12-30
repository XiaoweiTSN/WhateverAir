import unittest
from tools.core import status
from tools.vendors.mediatek import bt, bt_status


class Status(unittest.TestCase):
    def test_personality(self):
        plist = bt.plist()
        entries = plist["IOKitPersonalities"]
        loader = entries["MT7922 USB 13d3:3585"]
        self.assertEqual((loader["idVendor"], loader["idProduct"]), (0x13d3, 0x3585))
        self.assertEqual(loader["IOClass"], "WhateverBT")
        patcher = entries["WhateverBT Patcher"]
        self.assertEqual(patcher["IOClass"], "WhateverBTPatcher")
        self.assertEqual(patcher["IOProviderClass"], "IOResources")
        self.assertEqual(plist["OSBundleLibraries"], bt.LIBS)
        self.assertEqual(plist["OSBundleLibraries"]["as.vit9696.Lilu"], "1.2.0")
        self.assertTrue(all(k.startswith("com.apple.") or k == "as.vit9696.Lilu"
                            for k in plist["OSBundleLibraries"]))

    def test_handoff_and_patcher_decode(self):
        host = dict(IOObjectClass="WhateverBT", FirmwareLoaded=True)
        usb = dict(idVendor=0x13d3, idProduct=0x3568, FirmwareLoaded=True,
                   IORegistryEntryChildren=[host], Serial="private")
        patcher_node = dict(
            IOObjectClass="WhateverBTPatcher", PatchEnabled=True,
            CsRouted=True, UsbRouted=True, EvtRouted=True, RouteConflicts=0,
            PatchExpectedMask=0x3dff, PatchAppliedMask=0x1dff,
            PatchedPages=10, PageRevalidations=2, PageOverflows=0,
            BamRemaps=1, HciInspected=42, HciResets=1,
            HciRandomAddrInjected=1, HciAdvAddrReplayed=3, HciAdvAddrCachedReplayed=3,
            EscoSent=2, EscoRenamed=2, EscoSkipped=1, EscoBusy=0, EscoAirFixed=0,
            EscoFallback=0, EscoRejected=False, EscoLastStatus=0, EscoLastComplete=0,
            EscoLastRxLen=60, EscoLastTxLen=60, EscoLastAirMode=3)
        before = bt_status.summary(bt.IDENTIFIER, [usb], [patcher_node])
        self.assertIn("unconfirmed", before["handoff"])
        self.assertEqual(before["patcher"]["missing_rules"], ["SrsScoAlt4"])
        self.assertEqual(len(before["patcher"]["applied_rules"]), 12)
        self.assertEqual(before["patcher"]["EscoSent"], 2)
        early = dict(patcher_node, PatchExpectedMask=0xfdff, PatchAppliedMask=0x3dff)
        self.assertEqual(bt_status.summary(bt.IDENTIFIER, [usb], [early])["patcher"]["missing_rules"],
                         ["EarlySrsProfile", "EarlyUsbTransport"])

        child = {"bInterfaceNumber": 0, "IORegistryEntryChildren": [
            {"IOUserClientCreator": "pid 123, bluetoothd", "serial": "private"}]}
        usb["IORegistryEntryChildren"].append(child)
        after = bt_status.summary(bt.IDENTIFIER, [usb], [patcher_node])
        self.assertNotIn("private", str(after))
        self.assertEqual(after["devices"][0]["bluetoothd_interfaces"], [0])
        self.assertIn("visible", after["handoff"])
        conflict = dict(patcher_node, RouteConflicts=1)
        self.assertIn("warning", bt_status.summary(bt.IDENTIFIER, [usb], [conflict]))
        host["FirmwareLoaded"] = False
        self.assertIn("unconfirmed", bt_status.summary(bt.IDENTIFIER, [usb])["handoff"])
        # When WhateverBTPatcher is absent, ioreg returns no bytes. parse_ioreg must return an empty tuple.
        self.assertEqual(status.parse_ioreg(b""), ())
        self.assertEqual(status.parse_ioreg(b"   \n"), ())


if __name__ == "__main__":
    unittest.main()
