# Debugging & Bug Reporting Guide

<p><strong>English</strong> | <a href="DEBUGGING.zh-CN.md">简体中文</a></p>

Every vendor release ships with two archives:
- **`RELEASE`**: lean daily-use kexts with diagnostic probes stripped at compile time.
- **`DEBUG`**: enables structured, sanitized IORegistry diagnostic probes (`WAWclProbe`, `WARegionProbe`, `WARoam`, `WAMT7922Boot`, `WADiscoveryProbe`, `WABaProbe`, and `WBT_DEBUG` logs) with zero passwords, SSIDs, BSSIDs, or personal identifiers exposed.

## 1. Swap In the DEBUG Kexts

To avoid editing `config.plist`, reuse your existing `Kernel → Add` entries by renaming the `-DEBUG.kext` bundles:

1. Download the matching `WhateverAir-<Vendor>-vX.Y.Z-DEBUG.zip` archive and extract it.
2. Back up your working `RELEASE` kexts from your test EFI's `EFI/OC/Kexts/`.
3. Rename the extracted debug bundles to match the standard bundle names:
   - `WhateverAir-MediaTek-macOS26-DEBUG.kext` → `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26-DEBUG.kext` → `WhateverBT-MediaTek-macOS26.kext`
4. Replace the copies in `EFI/OC/Kexts/` on your backup USB EFI. **Never load both RELEASE and DEBUG copies simultaneously**, and keep `Lilu.kext` ordered before `WhateverBT`.
5. Reboot and reproduce the issue.

> When you finish collecting diagnostics, switch back to the `RELEASE` kexts for daily use.

## 2. Collect Sanitized Status Output

Run the built-in read-only status script from a clone of this repository:

```bash
python3 build.py status
```

To watch live state transitions (e.g., during roaming, AirDrop, or sleep/wake):

```bash
python3 build.py status --watch
```

What `build.py status` reports (and omits):
- **Reports**: loaded kext state, `debug` flag, active country code (`WACountry`), `WARegionProbe` counters (`get51`, `set51`, `applied`), `WAStation` / `WABoard` / `WAMT7922` / `WADiscoveryProbe` numeric counters, and `WhateverBT` patch mask (`PatchExpectedMask`, `PatchAppliedMask`, `missing_rules`, `BamRemaps`, eSCO/mSBC counters).
- **Omits**: Wi-Fi passwords, SSIDs, BSSIDs, MAC addresses, IP addresses, Bluetooth device names/addresses, and raw IORegistry dumps.

## 3. Collect Essential Hardware & OS Identifiers

Please include the output of these read-only commands in your bug report. **Only share the `VID:PID` pairs — never paste raw `system_profiler` output or device serial numbers:**

```bash
# macOS version & exact build number
sw_vers

# Wi-Fi PCI vendor:device ID (decodes little-endian IORegistry bytes directly)
ioreg -r -c IOPCIDevice -a | python3 -c '
import plistlib, sys
def walk(objs):
    for o in objs:
        cc = o.get("class-code", b"")
        if len(cc) >= 3 and cc[:3] == b"\x00\x80\x02":
            vid = int.from_bytes(o.get("vendor-id", b"")[:2], "little")
            pid = int.from_bytes(o.get("device-id", b"")[:2], "little")
            name = o.get("IOName", "?")
            print(f"{name}: {vid:04x}:{pid:04x}")
        walk(o.get("IORegistryEntryChildren", []))
walk(plistlib.loads(sys.stdin.buffer.read()))
'

# Bluetooth USB vendor:product ID only (omits product names, serial numbers, and location IDs)
ioreg -r -c IOUSBHostDevice -a | python3 -c '
import plistlib, sys
def walk(objs):
    for o in objs:
        vid, pid = o.get("idVendor"), o.get("idProduct")
        if isinstance(vid, int) and isinstance(pid, int):
            cls = o.get("bDeviceClass")
            name = (o.get("USB Product Name") or o.get("IORegistryEntryName", "")).lower()
            if cls == 0xe0 or vid in (0x13d3, 0x0e8d, 0x0489, 0x04ca, 0x35f5, 0x8087, 0x0bda) or any(k in name for k in ("bluetooth", "wireless", "mt79", "mediatek", "rz616")):
                print(f"{vid:04x}:{pid:04x}")
        walk(o.get("IORegistryEntryChildren", []))
walk(plistlib.loads(sys.stdin.buffer.read()))
'
```

> **Note for Hardware Reports**: When `WhateverBT` is already loaded, any auto-remapped non-BAM MediaTek OEM controller reports `13d3:3568` in IORegistry instead of its original factory PID. To confirm the factory OEM USB ID, check with `-wbtoff` or from another OS / BIOS.

## 4. Collecting Kernel Logs or Panic Reports

- **Kernel panic**: check `/Library/Logs/DiagnosticReports/` for the latest `.panic` file and attach the panic string and backtrace (**always strip personal hostnames and machine identifiers before posting**).
- **Live Wi-Fi / BT kernel logs** (last 5 minutes):
  ```bash
  /usr/bin/log show --last 5m --predicate 'eventMessage CONTAINS "WhateverAir" OR eventMessage CONTAINS "WhateverBT"'
  ```
- **Isolating Wi-Fi vs. Bluetooth**: If a boot hang or freeze occurs, test with `-waoff` (Wi-Fi disabled) or `-wbtoff` (Bluetooth disabled) in `boot-args` to identify which module triggers the issue.

## 5. Common Quick Checks

| Symptom | First Things to Check |
| --- | --- |
| Wi-Fi interface never appears | Confirm OCLP Modern Wireless patch is reverted; check `WAMT7922` `error` / `rollback` in `build.py status`; verify PCI ID is listed in [ROADMAP.md](ROADMAP.md). |
| Bluetooth loads, but AirDrop / LE fails on a newer macOS 26.x build | Check `missing_rules` and `RouteConflicts` in `python3 build.py status`, and verify `Lilu.kext` loads before `WhateverBT`. Note that `missing_rules` only indicates a rule has not matched yet (the page may not have been paged in or the rule may not match this build). If `EarlySrsProfile` or `EarlyUsbTransport` remains missing after Bluetooth starts, open a Bug Report with `sw_vers` and `build.py status` so maintainers can verify whether `bluetoothd` offsets changed. |
| Warm reboot fails to bring up Wi-Fi | Check `WAMT7922` (`error`, `rollback`, `ready`) and `WABoard` in `python3 build.py status` with the `DEBUG` kext, and attach recent `/usr/bin/log show` output. Note that `build.py status` does not print raw `WAMT7922Boot` first-boot takeover fields; maintainers may ask for `WAMT7922Boot` decoded via `tools/analysis/diagnostics.py` if needed. |
| Country code stays `00` / `XZ` | Ensure nearby APs broadcast 802.11d country IEs or Location/Wi-Fi scanning is active; check `WARegionProbe` (`get51`, `set51`, `applied`) in `build.py status`. |

## 6. Opening an Issue

Use the repository's **Bug Report** template (`.github/ISSUE_TEMPLATE/bug_report.yml`) and include:
1. Exact macOS version & build (`sw_vers`).
2. Wi-Fi PCI ID and Bluetooth USB ID.
3. Whether the issue happens on `RELEASE`, `DEBUG`, or both (and whether it happens on cold boot, warm reboot, or after sleep/wake).
4. Output of `python3 build.py status` (and panic trace if applicable).
