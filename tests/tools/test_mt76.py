import unittest

from tools.vendors.mediatek.mt76 import difference, objects, spdx


class ImportChecks(unittest.TestCase):
    def test_conditions(self):
        text = """radio-y := core.o \\
    scan.o
ifdef CONFIG_USB
radio-y += usb.o
endif
radio-$(CONFIG_PCI) += pci.o
radio-extra-y := other.o"""
        self.assertEqual(objects(text, ["radio"], ["PCI"])["radio"],
                         ["core.c", "scan.c", "pci.c"])
        self.assertEqual(objects(text, ["radio"], ["USB"])["radio"],
                         ["core.c", "scan.c", "usb.c"])

    def test_unknown(self):
        for source in ("radio-y := $(shell no)", "radio-y := ../escape.o",
                       "radio-y := ok.o\nifdef CONFIG_USB", "radio-y := ok.o\nelse"):
            with self.assertRaises(ValueError):
                objects(source, ["radio"], [])

    def test_license(self):
        self.assertEqual(spdx(b"/* SPDX-License-Identifier: BSD-3-Clause-Clear */\n"),
                         "BSD-3-Clause-Clear")
        self.assertIsNone(spdx(b"// no tag"))

    def test_drift(self):
        a = {"files": {"x.c": {"sha256": "1", "license": "a"}, "gone.c": {}},
             "revision": "before", "modules": {"a": ["x.c"]},
             "calls": {"pci": ["f"]}, "direct_external_includes": []}
        b = dict(a, files={"x.c": {"sha256": "2", "license": "b"}, "added.c": {}},
                 revision="after", modules={}, calls={"pci": ["g"]},
                 direct_external_includes=["linux/changed.h"])
        d = difference(a, b)
        self.assertEqual(d["new_calls"]["pci"], ["g"])
        self.assertEqual(d["removed_calls"]["pci"], ["f"])
        self.assertTrue(d["changed_modules"])
        self.assertEqual(d["added"], ["added.c"])
        self.assertEqual(d["removed"], ["gone.c"])
        self.assertEqual(d["modified"], ["x.c"])
        self.assertEqual(d["license_changes"], ["x.c"])
        self.assertEqual(d["new_headers"], ["linux/changed.h"])
