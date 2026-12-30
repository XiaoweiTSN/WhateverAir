"""Check source boundaries. The device simulator separately checks assumptions about execution."""
import unittest

from tools.core import layers


class ModuleBoundaries(unittest.TestCase):
    def test_tree(self):
        layers.check()

    def test_bad_dependencies(self):
        for path, edge in (
            ("bridge/control.rs", '#[path = "../vendors/other/event.rs"]'),
            ("core/lib.rs", '#[path="../frontends/apple/tahoe/request.rs"]'),
            ("protocols/awdl/frame.rs", 'include!("../../targets/card/device.rs");'),
            ("bridge/receive.rs", 'const T: &[u8] = include_bytes!(r#"../vendors/card/nic.bin"#);'),
            ("core/session.rs", '#[cfg_attr(feature = "nic", path = "../targets/card/status.rs")]'),
            ("bridge/wifi.rs", 'const API: &str = include_str!("../frontends/apple/abi.h");'),
            ("bridge/flow.hpp", '#include "../vendors/other/ring.hpp"'),
            ("bridge/client.hpp", '#include <tahoe/io80211_infra.h>'),
            ("vendors/other/rx.cpp", '#include "sdk/tahoe/skywalk.h"'),
            ("bridge/direct_work.inc", '#include <targets/card/radio.h>'),
            ("bridge/station_setup.hpp", "#if defined(WA_RX_BA) || defined(OTHER)"),
            ("bridge/runtime.hpp", "#ifdef WA_HE80"),
            ("bridge/coordinator.cpp", "#if !defined(WA_RUNTIME_MSI)"),
            ("core/radio.rs", "#[cfg(wa_scan_slices)]"),
            ("protocols/wifi/phy.rs", "#[cfg(wa_ht20)]"),
            ("frontends/apple/other.hpp", '#include "vendors/other/ring.hpp"'),
            ("vendors/other/rx.cpp", '#include "frontends/apple/tahoe/discovery.hpp"'),
            ("vendors/other/tx.hpp", '#include "vendors/third/queue.hpp"'),
            ("platform/device.h", '#include "tests/wifi/model.h"'),
        ):
            with self.subTest(path=path):
                errors = list(layers.violations(layers.ROOT, layers.ROOT / "wifi" / path, "\n" + edge))
                self.assertEqual(len(errors), 1)
                self.assertIn(path + ":2", errors[0])

    def test_source_citations_and_shared_interfaces(self):
        source = layers.ROOT / "wifi/vendors/other/tx.cpp"
        text = '// #include "targets/card/radio.h"\n#include "bridge/flow.hpp"\n#include "ring.hpp"'
        self.assertEqual(list(layers.violations(layers.ROOT, source, text)), [])
        source = layers.ROOT / "wifi/bridge/observe.rs"
        text = '// include!("../targets/card/boot.rs");\n#[path = "../core/arbiter.rs"]'
        self.assertEqual(list(layers.violations(layers.ROOT, source, text)), [])
        text = "/* WA_HT20 */ #[cfg(wa_event_probe)] // WA_VHT80\n"
        self.assertEqual(list(layers.violations(layers.ROOT, source, text)), [])
        source = layers.ROOT / "wifi/vendors/other/build.hpp"
        self.assertEqual(list(layers.violations(layers.ROOT, source, "#ifdef WA_TX_BA")), [])

    def test_vendor_boundaries(self):
        for path, header, allowed in (
            ("wifi/targets/intel/kext.cpp", "vendors/mediatek/mt792x/boot.hpp", False),
            ("wifi/targets/mediatek/main.cpp", "targets/intel/board.hpp", False),
            ("wifi/targets/mediatek/main.cpp", "vendors/mediatek/mt792x/boot.hpp", True),
            ("wifi/vendors/realtek/driver/io.cpp", "../../intel/fw.h", False),
            ("wifi/vendors/intel/fw.cpp", "wifi/vendors/intel/other/io.hpp", True),
            ("wifi/bridge/io.cpp", "bt/common/usb.hpp", False),
            ("bt/common/usb.hpp", "bt/vendors/mediatek/mt7922.hpp", False),
            ("bt/common/patch/rules.hpp", "../../vendors/intel/quirk.h", False),
            ("bt/common/usb.hpp", "bt/common/hci.hpp", True),
            ("bt/vendors/mediatek/service.cpp", "bt/common/usb.hpp", True),
            ("bt/vendors/intel/service.cpp", "bt/vendors/realtek/fw.hpp", False),
            ("bt/vendors/intel/service.cpp", "vendors/mediatek/mt7922.hpp", False),
            ("bt/vendors/realtek/fw.hpp", "wifi/vendors/realtek/fw.hpp", False),
            ("bt/vendors/mediatek/service.cpp", "bridge/flow.hpp", False),
            ("bt/common/usb.hpp", "core/link.hpp", False),
            ("bt/common/usb.hpp", "frontends/apple/tahoe/native.hpp", False),
            ("bt/vendors/mediatek/service.cpp", "bt/vendors/mediatek/patch/bridge.hpp", True),
        ):
            with self.subTest(source=path, header=header):
                errors = list(layers.violations(layers.ROOT, layers.ROOT / path, f'#include "{header}"'))
                self.assertEqual(len(errors), 0 if allowed else 1, errors)
                if not allowed and header == "bridge/flow.hpp":
                    angle_errors = list(layers.violations(layers.ROOT, layers.ROOT / path, f'#include <{header}>'))
                    self.assertEqual(len(angle_errors), 1, angle_errors)

    def test_bt_kernel_flags_exclude_wifi_include(self):
        from tools.apple import apple
        _, _, wifi_flags, _ = apple.kernel_flags()
        _, _, bt_flags, _ = apple.kernel_flags(include_wifi=False)
        self.assertIn("-Iwifi", wifi_flags)
        self.assertNotIn("-Iwifi", bt_flags)
