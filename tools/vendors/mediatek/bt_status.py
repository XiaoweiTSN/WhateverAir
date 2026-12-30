"""Report loader and patcher handoff without pairing data, addresses or process arguments."""
from tools.vendors.mediatek.bt import usb_ids

RULE_NAMES = (
    "BlueToolSkipAutoUpdate",
    "DisableExtScans",
    "DisableScanEnhancements",
    "DisableEnhancedConnections",
    "DisableEnhancedConnectionsV2",
    "MtkLoadRomPatch",
    "FoundUsbDongleFallback",
    "FindTransportUsbSrs",
    "BTDeviceDestroyRestart",
    None,  # Keep the removed bit 9 vacant to preserve diagnostic numbering.
    "SrsDisableWbsVsc",
    "SrsDisableSwbLc3",
    "SrsDisableUwbs",
    "SrsScoAlt4",
    "EarlySrsProfile",
    "EarlyUsbTransport",
)

PATCHER_KEYS = (
    "PatchEnabled", "CsRouted", "UsbRouted", "EvtRouted", "RouteConflicts",
    "PatchExpectedMask", "PatchAppliedMask", "PatchedPages",
    "PageRevalidations", "PageOverflows", "BamRemaps",
    "HciInspected", "HciResets", "HciRandomAddrInjected",
    "HciAdvAddrReplayed", "HciAdvAddrCachedReplayed",
    "EscoSent", "EscoRenamed", "EscoSkipped", "EscoBusy", "EscoAirFixed",
    "EscoFallback", "EscoRejected", "EscoLastStatus", "EscoLastComplete",
    "EscoLastRxLen", "EscoLastTxLen", "EscoLastAirMode",
)


def decode_rules(mask):
    return [name for i, name in enumerate(RULE_NAMES) if name and mask & (1 << i)]


def walk(node):
    yield node
    for child in node.get("IORegistryEntryChildren", []):
        yield from walk(child)


def summary(loaded, tree, patcher_tree=()):
    ours = "org.whateverbt.mediatek" in loaded
    devices = []
    supported = set(usb_ids())
    for root in tree:
        if (root.get("idVendor"), root.get("idProduct")) not in supported:
            continue
        dev = {"usb_product": "%04X" % root["idProduct"], "FirmwareLoaded": root.get("FirmwareLoaded"),
               "bluetoothd_interfaces": []}
        for node in walk(root):
            kind = node.get("IOObjectClass", node.get("IORegistryEntryName"))
            if kind == "WhateverBT":
                dev["loader"] = {k: node[k] for k in (
                    "ChipID", "ChipRevision", "FirmwareVersion", "ResetCount", "RetryCount",
                    "SkippedSections", "DownloadedBlocks", "LastCommand", "Stage", "FirmwareLoaded")
                    if k in node}
            if "bInterfaceNumber" in node and any(
                    "bluetoothd" in str(x.get("IOUserClientCreator", "")) for x in walk(node)):
                dev["bluetoothd_interfaces"].append(node["bInterfaceNumber"])
        devices.append(dev)
    result = {"WhateverBT": ours, "devices": devices}
    for root in patcher_tree:
        for node in walk(root):
            if node.get("IOObjectClass", node.get("IORegistryEntryName")) == "WhateverBTPatcher":
                p = {k: node[k] for k in PATCHER_KEYS if k in node}
                if "PatchExpectedMask" in p and "PatchAppliedMask" in p:
                    exp = int(p["PatchExpectedMask"])
                    app = int(p["PatchAppliedMask"])
                    p["applied_rules"] = decode_rules(app)
                    p["missing_rules"] = decode_rules(exp & ~app)
                result["patcher"] = p
                break
    if result.get("patcher", {}).get("RouteConflicts"):
        result["warning"] = "Bluetooth patch routing conflict detected"
    if not ours or not any(d.get("loader", {}).get("FirmwareLoaded") and d["FirmwareLoaded"]
                           and d["bluetoothd_interfaces"] for d in devices):
        result["handoff"] = "WhateverBT handoff to bluetoothd is unconfirmed"
    else:
        result["handoff"] = "Loader readiness and bluetoothd takeover are visible. Functional testing is still required."
    return result
