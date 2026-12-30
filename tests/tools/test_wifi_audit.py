import json
import unittest
from tools.vendors.mediatek import wifi


class KernelAudit(unittest.TestCase):
    def test_kernel_runtime_imports(self):
        # Diagnostics once retained abstract base vtables in constructors. Host tests can link the runtime, but kexts must reject this.
        wifi.runtime_imports({"_memcpy", "_IOMallocZero"})
        for symbol in ("___cxa_pure_virtual", "___cxa_throw", "_rust_eh_personality",
                       "__ZN4core9panicking9panic_fmt", "_ieee80211_input"):
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, symbol):
                wifi.runtime_imports({symbol, "_memcpy"})

    def test_packet_imports(self):
        # Read-only class. Passive scanning does not import mbuf. The resident driver cannot change system priorities or skip packet headers.
        packets = {"_mbuf_" + s for s in ("allocpacket", "copydata", "data", "freem", "nextpkt",
                   "setnextpkt", "pkthdr_len", "pkthdr_setlen", "setdata", "get_traffic_class")}
        wifi.packet_imports({"_unrelated"}, False)
        wifi.packet_imports(packets | {"_unrelated"}, True)
        with self.assertRaises(ValueError):
            wifi.packet_imports({"_mbuf_get_traffic_class"}, False)
        for bad in (packets - {"_mbuf_pkthdr_len"}, packets | {"_mbuf_set_traffic_class"},
                    packets - {"_mbuf_get_traffic_class"}):
            with self.assertRaises(ValueError):
                wifi.packet_imports(bad, True)

    def test_library_resolution(self):
        imports = {"_i" + str(i) for i in range(len(wifi.LIBS))}
        lines = [f"_i{i} in /BootKernelExtensions.kc: {lib} ({ver})"
                 for i, (lib, ver) in enumerate(wifi.LIBS.items())]
        original = wifi.dependencies(imports, "\n".join(lines))
        self.assertEqual(sum(original.values()), len(imports))
        flipped = wifi.dependencies(imports, "\n".join(reversed(lines)))
        self.assertEqual(json.dumps(original), json.dumps(flipped))
        self.assertEqual(list(original), sorted(wifi.LIBS))
        for records in [lines[1:], lines + lines[:1], [s.replace("iokit", "other") for s in lines]]:
            with self.assertRaises(ValueError):
                wifi.dependencies(imports, "\n".join(records))
