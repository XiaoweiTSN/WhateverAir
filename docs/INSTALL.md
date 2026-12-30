# Installation Guide

<p><strong>English</strong> | <a href="INSTALL.zh-CN.md">简体中文</a></p>

> [!WARNING]
> Always test kernel extensions from a **backup USB EFI** before modifying your internal boot drive's EFI.

## 1. Prerequisites

- **macOS 26 Tahoe (`x86_64`)** (hardware-verified baseline: macOS 26.7.2 / `25G332`; `MinKernel` `25.0.0`, `MaxKernel` `25.99.99`).
- **OpenCore** bootloader with the latest **[Lilu.kext](https://github.com/acidanthera/Lilu/releases)** (required for `WhateverBT`).
- Supported wireless hardware (currently **MediaTek MT7922 / AMD RZ616**; see [ROADMAP.md](ROADMAP.md) for PCI and USB IDs).
- An unmodified macOS 26 native wireless stack (**no OCLP root patches**).

## 2. Remove Conflicting Drivers & Patches First

Before adding WhateverAir / WhateverBT, **completely remove** any conflicting kexts, system patches, and legacy boot flags:

1. **Revert OCLP "Modern Wireless" root patches** (if previously applied) and remove any OCLP-injected `IOSkywalkFamily` / `IO80211FamilyLegacy` entries from `config.plist`.
2. **Remove legacy Wi-Fi kexts** from `EFI/OC/Kexts/` and `config.plist → Kernel → Add`:
   - `AirportItlwm.kext`, `itlwm.kext` (and forks such as `ForbiddenItlwm.kext`)
   - `AirportBrcmFixup.kext`, `AirportMtkWlan.kext`, or any other third-party Wi-Fi kext
3. **Remove legacy Bluetooth kexts** from `EFI/OC/Kexts/` and `config.plist → Kernel → Add`:
   - `IntelBluetoothFirmware.kext`, `IntelBTPatcher.kext`, `BlueToolFixup.kext`
   - `BrcmPatchRAM*.kext`, `BrcmFirmwareData.kext`, `BrcmBluetoothInjector.kext`
4. **Clean legacy `boot-args`** in `config.plist → NVRAM → Add → 7C436110-AB2A-4BBB-A880-FE41995C9F82 → boot-args`:
   - Remove old flags such as `bt_pcie_srs=1`, `bt-transport-override=0`, `-btleadv`, `-itlwm*`, etc.
   - **Do not reset NVRAM blindly** if you dual-boot Windows with Windows Hello / BitLocker; simply edit `config.plist` cleanly.

## 3. Download & Choose the Right Archive

Download the **`RELEASE`** archive for your vendor from [Releases](../../../releases), e.g.:

- `WhateverAir-MediaTek-vX.Y.Z-RELEASE.zip` — **use this for daily driving**.
- `WhateverAir-MediaTek-vX.Y.Z-DEBUG.zip` — contains diagnostic probes; use **only** when troubleshooting (see [DEBUGGING.md](DEBUGGING.md)).

Verify integrity against `SHA256SUMS.txt` if desired:

```bash
# If you only downloaded the RELEASE archive (single-file check)
grep 'RELEASE\.zip$' SHA256SUMS.txt | shasum -a 256 -c -

# If you downloaded both RELEASE and DEBUG archives
shasum -a 256 -c SHA256SUMS.txt
```

## 4. Add Kexts to OpenCore

1. Unzip the `RELEASE` archive and copy both kexts into `EFI/OC/Kexts/` on your test USB EFI:
   - `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26.kext`
2. Ensure `Lilu.kext` is already present in `EFI/OC/Kexts/` and enabled in `config.plist`.
3. Add both entries below under `Kernel → Add` in `config.plist`. **`Lilu.kext` must appear before `WhateverBT-MediaTek-macOS26.kext`:**

```xml
<dict>
    <key>Arch</key>
    <string>x86_64</string>
    <key>BundlePath</key>
    <string>WhateverAir-MediaTek-macOS26.kext</string>
    <key>Comment</key>
    <string>WhateverAir MT7922</string>
    <key>Enabled</key>
    <true/>
    <key>ExecutablePath</key>
    <string>Contents/MacOS/WhateverAir-MediaTek-macOS26</string>
    <key>MaxKernel</key>
    <string>25.99.99</string>
    <key>MinKernel</key>
    <string>25.0.0</string>
    <key>PlistPath</key>
    <string>Contents/Info.plist</string>
</dict>
<dict>
    <key>Arch</key>
    <string>x86_64</string>
    <key>BundlePath</key>
    <string>WhateverBT-MediaTek-macOS26.kext</string>
    <key>Comment</key>
    <string>WhateverBT MT7922 - load Lilu.kext first</string>
    <key>Enabled</key>
    <true/>
    <key>ExecutablePath</key>
    <string>Contents/MacOS/WhateverBT</string>
    <key>MaxKernel</key>
    <string>25.99.99</string>
    <key>MinKernel</key>
    <string>25.0.0</string>
    <key>PlistPath</key>
    <string>Contents/Info.plist</string>
</dict>
```

4. Validate `config.plist` (`plutil -lint /Volumes/EFI/EFI/OC/config.plist`) and reboot from the USB EFI.

> **Do not enable both RELEASE and DEBUG copies at the same time.**

## 5. Boot Arguments

**Zero `boot-args` are required for normal operation.**

Only two emergency kill switches exist for recovery or isolation testing:

| Boot Argument | Effect |
| --- | --- |
| `-waoff` | Completely disables `WhateverAir` Wi-Fi driver matching/startup |
| `-wbtoff` | Completely disables `WhateverBT` Bluetooth firmware loader & patcher |

## 6. Post-Boot Verification

After booting into macOS:
1. Open the native macOS Wi-Fi menu (or hold `Option` + click the Wi-Fi icon) to confirm your network joins, country code switches automatically from nearby APs, and PHY mode / channel width / Tx rate look healthy.
2. Check **System Settings → Bluetooth**, pair headphones or another Apple device, and test AirDrop / Handoff.
3. Optionally clone this repository and run the read-only status summary:
   ```bash
   python3 build.py status
   ```
4. Once cold boot, warm reboot, sleep/wake, Wi-Fi, AirDrop, and Bluetooth all behave reliably from your USB EFI, copy the exact kexts and `config.plist` entries to your internal EFI.

## 7. Uninstalling

1. Remove the `WhateverAir-*` and `WhateverBT-*` entries from `config.plist → Kernel → Add`.
2. Delete both `.kext` bundles from `EFI/OC/Kexts/`.
3. Reboot. Neither kext writes persistent files to `/System` or `/Library`.
