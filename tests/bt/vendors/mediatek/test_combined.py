import re
import unittest

from tools.vendors.mediatek import bt


class Combined(unittest.TestCase):
    def test_one_kext_both_modules(self):
        module = (bt.ROOT / "bt/vendors/mediatek/module.c").read_text()
        self.assertIn("_realmain = WhateverBTPatcher_kern_start", module)
        self.assertIn("_antimain = WhateverBTPatcher_kern_stop", module)
        self.assertIn("KMOD_EXPLICIT_DECL(org.whateverbt.mediatek", module)
        self.assertEqual(set(bt.LIBS), set(bt.plist()["OSBundleLibraries"]))

    def test_layered_patcher_structure_and_switches(self):
        lilu_src = (bt.ROOT / "bt/vendors/mediatek/patch/lilu.cpp").read_text()
        block = re.search(r"const char \*kDisableArgs\[\]\s*=\s*\{(.*?)\};", lilu_src, re.S)
        self.assertIsNotNone(block)
        self.assertEqual(set(re.findall(r'"([^"]+)"', block.group(1))),
                         {"-wbtoff"})
        self.assertIn("KernelVersion::Tahoe,\n    KernelVersion::Tahoe,", lilu_src)
        self.assertIn("serializeProperties", lilu_src)
        self.assertFalse((bt.ROOT / "bt/patch/mediatek").exists())
        # Ensure tools/vendors/mediatek/bt.py never silences module B warnings with -w.
        bt_py = (bt.ROOT / "tools/vendors/mediatek/bt.py").read_text()
        self.assertNotIn('"-w"', bt_py)

    def test_lilu_is_the_only_non_apple_library(self):
        libraries = bt.plist()["OSBundleLibraries"]
        self.assertEqual([k for k in libraries if not k.startswith("com.apple.")],
                         ["as.vit9696.Lilu"])
        self.assertEqual(libraries["as.vit9696.Lilu"], "1.2.0")
        self.assertEqual(len(bt.LILU_IMPORTS), 11)
        self.assertIn("__ZN7LiluAPI13requestAccessEmb", bt.LILU_IMPORTS)
        self.assertNotIn("__ZN13KernelPatcher22findAndReplaceWithMaskEPvmPKvmS2_mS2_mS2_mmm",
                         bt.LILU_IMPORTS)


if __name__ == "__main__":
    unittest.main()
