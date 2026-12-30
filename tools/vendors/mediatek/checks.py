"""Hardware-specific checks paired with the shared software backend."""
from tools.vendors.mediatek import bt, mt76, scan, simulation, wifi
from tools.vendors.mediatek.mt7922 import direct_rx


def checks():
    return {
        "scan": ("Scan state and upstream command comparison", scan.check),
        "mt76": ("mt76 and firmware", mt76.check),
        "release": ("Release with both backends", lambda: simulation.check(extra_flags=wifi.flags(False))),
        "debug": ("Debug with both backends", lambda: simulation.check(extra_flags=wifi.flags(True))),
        "bt": ("Bluetooth modules, device matching and mutations", bt.check),
    }
