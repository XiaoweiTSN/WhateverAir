"""Reject mismatches in headers, vtables and loaded components independently."""
import hashlib
import json
import struct
import unittest

from tools.apple import apple, apple_layout, kernel_collection as kc


class AppleTests(unittest.TestCase):
    def test_system_target(self):
        p = json.loads(apple.PROFILE.read_text())
        kernel = p["uuids"]["com.apple.kernel"]
        apple.check_target(p, "x86_64", "25G332", kernel)
        for arch, build, ident in [("arm64", "25G332", kernel), ("x86_64", "25G241", kernel),
                                   ("x86_64", "25G332", "other")]:
            with self.assertRaises(ValueError):
                apple.check_target(p, arch, build, ident)

    def test_live_match(self):
        bundle = "com.apple.iokit.IO80211Family"
        uuid = "12345678-9101-1121-3141-516171819202"
        item = f"1 2 {bundle} (1) {uuid.lower()} <14>"
        p = {"uuids": {bundle: uuid}}
        self.assertEqual(apple.loaded_components(p, item), [])
        self.assertEqual(apple.loaded_components(p, item.replace(bundle, bundle + "Legacy")), [bundle])
        for bad in (item + "\n" + item, item.replace(uuid, "0" * 36), bundle + " (1)"):
            with self.assertRaises(ValueError):
                apple.loaded_components(p, bad)

    def test_all_slots(self):
        spec = {"slots": 2, "anchors": {"0": "a"},
                "sha256": hashlib.sha256(b'[["a"],["b"]]').hexdigest()}
        apple.verify_table("T", spec, [["a"], ["b"]])
        for table in ([["b"], ["a"]], [["a"]], [["a"], ["c"]]):
            with self.assertRaises(ValueError):
                apple.verify_table("T", spec, table)

    def test_bad_collection(self):
        for data in (b"", b"\0" * 32, struct.pack("<8I", 0xfeedfacf, 0x01000007, 0, 12,
                                                1, 8, 0, 0) + bytes(8)):
            with self.assertRaises(ValueError):
                kc.collection(data)

    def test_rebase(self):
        names = {100: ["table"], 132: ["next"], 333: ["method"]}
        def table(word):
            return kc.vtable(struct.pack("<4Q", 0, 0, word, 0), 300, (100, 0, 32), names, "table")
        self.assertEqual(table(33 | (8 << 51)), [["method"]])
        for word in (0, 32, 33 | 1 << 30, 33 | 1 << 63):
            with self.assertRaises(ValueError):
                table(word)

    def test_declaration(self):
        args = ("int T::scan(int) [pure]", ["___cxa_pure_virtual"], ["__ZN4Test4scanEi"])
        apple_layout.compare_slot(0, *args)
        with self.assertRaises(ValueError):
            apple_layout.compare_slot(0, args[0], ["__ZN4Test4scanEi"], [])
        with self.assertRaises(ValueError):
            apple_layout.compare_slot(0, args[0], args[1], ["__ZN4Test6rescanEi"])
        with self.assertRaises(ValueError):
            apple_layout.compare_slot(8, "void T::_abi_0010()", ["opaque"], [])

    def test_borrowed_branches(self):
        # A legitimate address relocation for an import is not a direct branch.
        symbol = "__ZN17IO80211BufferPool9getBufferEv"
        direct = "00000000 True ?( 2) True BRANCH False "
        reloc = direct + "__ZN17IO80211Controller15getMgmtFramePoolEv\n"
        apple.check_branches(reloc + "00000008 False ?( 3) True UNSIGND False " + symbol)
        with self.assertRaisesRegex(ValueError, "getBuffer"):
            apple.check_branches(reloc + direct + symbol)
        with self.assertRaises(ValueError):
            apple.check_branches("unrecognized format")

    def test_calls(self):
        ir = "".join(f"define i32 @{name}(ptr %p) {{\n"
                     f"  %s = getelementptr i8, ptr %p, i64 {offset}\n}}\n"
                     for name, offset in apple_layout.CALLS.items())
        apple_layout.check_calls(ir)
        with self.assertRaises(ValueError):
            apple_layout.check_calls(ir.replace(str(apple_layout.CALLS["scan"]), "8"))
