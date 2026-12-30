<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="WhateverAir" src="assets/logo-light.svg" width="200">
  </picture>
</p>

<p align="center">
  <em>An open-source, multi-vendor native Wi-Fi, AWDL, and Bluetooth driver framework for macOS.</em>
</p>

<p align="center">
  <img alt="macOS 26 Tahoe" src="https://img.shields.io/badge/macOS-26%20Tahoe%20(x86__64)-0F172A?logo=apple&logoColor=white">
  <img alt="License GPL-3.0+" src="https://img.shields.io/badge/driver-GPL--3.0--or--later-16A34A">
  <img alt="SDK BSD-3-Clause" src="https://img.shields.io/badge/sdk%2Ftahoe-BSD--3--Clause-0EA5E9">
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

---

**WhateverAir** (Wi-Fi + AWDL) and **WhateverBT** (Bluetooth) form a clean-slate native wireless driver framework for macOS. Rather than masquerading a wireless card as Ethernet or reverting system frameworks with OCLP root patches, WhateverAir talks directly to macOS 26 Tahoe's native `IO80211Family`, `IOSkywalkFamily`, `IO80211AWDL`, and Bluetooth stack — letting macOS treat third-party wireless hardware as native and enabling the Apple ecosystem features built on top of it.

The repository is organized under strict multi-vendor boundaries for **MediaTek, Intel, and Realtek**, sharing one common protocol, AWDL, and Apple frontend layer across all vendors.

## Why WhateverAir?

- **Built from scratch with zero legacy baggage**: Designed cleanly in Rust and modern C++, with hardware backends modeled directly on upstream Linux wireless drivers (`mt76`, and upcoming `iwlwifi` / `rtw89`) for modern Wi-Fi 6 / HE80, hardware encryption, and Block Ack throughput — free from decades-old ported-stack bottlenecks.
- **Deep integration with native Apple wireless interfaces**: Implements macOS 26 Tahoe's native `IO80211` / `IOSkywalk` / `IO80211AWDL` stack and `airportd`, `WCL`, `WiFiPolicy`, and `countryd` interactions (statically audited against 6 KernelCollection vtables and 2,162 slots). Because it speaks Apple's native interface language, the system Wi-Fi menu, Wireless Diagnostics, multi-AP roaming, dynamic country code, iMessage / FaceTime, Find My, AirDrop, Handoff, and Universal Clipboard all work natively — with no OCLP root patches, no HeliPort, and zero required `boot-args`.
- **A genuinely shared public layer**: 802.11 MLME, WPA2, 183-country dynamic regulatory tables, roaming, **AWDL / Continuity scheduling**, and the Apple frontend live in vendor-neutral layers enforced mechanically in CI (`tools/core/layers.py`). Vendor developers focus solely on their silicon without re-solving Apple private APIs or AWDL.
- **Clean boundaries for the future**: Separating the OS frontend and platform layer from core protocol logic makes future **macOS 27** support a clean new frontend directory and leaves clear architectural room for **ARM64** platforms (such as UniXNU-style environments).
- **Clean-room BSD-3-Clause SDK headers**: Apple private interface declarations under `sdk/tahoe/` are licensed separately under **BSD-3-Clause** with companion documentation so any macOS wireless developer can reuse them freely.

### Origin Story

Before starting WhateverAir, I contributed regularly to **AirportMtkWlan** and also helped maintain [nullmoth/nvidia-macos-driver](https://github.com/nullmoth/nvidia-macos-driver) for macOS. While maintaining and updating AirportMtkWlan, it became clear that most recurring stability issues and scaling roadblocks came from unclear architectural boundaries — Apple private glue, 802.11/AWDL protocol logic, and chipset code were tightly tangled together.

Instead of piling more workarounds onto an entangled codebase, WhateverAir starts fresh with hard boundaries between the **Apple OS frontend**, the **shared Wi-Fi/AWDL core**, and **isolated vendor backends**, backed by deterministic offline replays, mutation tests, and automated boundary checks — creating a durable foundation that MediaTek, Intel, and Realtek developers can all build on together.

## ⚠️ Read This First

> [!WARNING]
> **Kernel software risk**: WhateverAir and WhateverBT run inside the macOS kernel. **Always test from a backup USB EFI first** — never overwrite your only working internal EFI directly. This project is provided "as is", without warranty of any kind.

### Known Incompatibilities (Must Be Removed Before Installing)

Before loading WhateverAir / WhateverBT, **completely remove** the following conflicting kexts, patches, and legacy boot arguments from `EFI/OC/Kexts/`, `config.plist`, and macOS:

- **OCLP ("Modern Wireless") root patches**: WhateverAir requires the unmodified macOS 26 native wireless stack. Revert OCLP's Modern Wireless root patch first and remove any `IOSkywalkFamily` / `IO80211FamilyLegacy` downgrade entries injected into `config.plist`.
- **Legacy third-party Wi-Fi kexts**: `AirportItlwm.kext`, `itlwm.kext` (including forks such as `ForbiddenItlwm.kext`), `AirportBrcmFixup.kext`, `AirportMtkWlan.kext`, and any other third-party Wi-Fi kext.
- **Legacy third-party Bluetooth kexts**: `IntelBluetoothFirmware.kext`, `IntelBTPatcher.kext`, `BlueToolFixup.kext`, and `BrcmPatchRAM` / `BrcmFirmwareData` / `BrcmBluetoothInjector` (these conflict directly with `WhateverBT`'s Lilu hooks and USB device ownership).
- **Legacy boot arguments**: Remove leftover wireless/Bluetooth flags from `NVRAM → boot-args` (such as `bt_pcie_srs`, `bt-transport-override`, `-btleadv`, etc.).

### Source & Firmware Policy

- **No proprietary Apple files**: This repository contains zero Apple binaries or unlicensed firmware blobs. Redistributable upstream firmware is fetched at build time by pinned commit and SHA-256 checksum, and ships with consolidated upstream notices (`THIRD-PARTY-NOTICES.txt`) in every release archive.

## Features & AWDL Progress

Hardware-verified baseline: **macOS 26.7.2 (25G332, x86\_64)** on **MediaTek MT7922 (`14c3:7922`)**. The table below distinguishes **public-layer availability** from **real-hardware verification**; see [docs/develop/AWDL.md](docs/develop/AWDL.md) ([中文](docs/develop/AWDL.zh-CN.md)) for the full multi-vendor AWDL breakdown.

| Category | Feature | Public Layer | Hardware Verified | Notes |
| --- | --- | :---: | :---: | --- |
| **Wi-Fi** | Native Wi-Fi 6 (2.4 / 5 GHz, 80 MHz, 2×2 MIMO) | ✅ | ✅ | Native menu bar & Settings, WPA2-Personal / Open, TX/RX Block Ack |
| **Wi-Fi** | Multi-AP Same-SSID Roaming | ✅ | ✅ | System roaming profiles & host-triggered roam (`SET 430` / `SET 426`) |
| **Wi-Fi** | Dynamic Country Code (182 Countries + `00` World) | ✅ | ✅ | Cold-boot world domain; indoor regulatory tables preserve DFS / NO-IR rules and switch domains & power tables dynamically |
| **Wi-Fi** | Cold Boot, Warm Reboot & Sleep/Wake | ✅ | ✅ | Includes warm-reboot legacy DMA takeover and wake recovery |
| **AWDL** | Native `awdl0` Discovery (PSF / MIF) & Direct Data | ✅ | ✅ | 80 MHz peer-to-peer link coexisting with 5 GHz infrastructure Wi-Fi |
| **Continuity** | Bidirectional AirDrop | ✅ | ✅ | Mac ↔ iPhone send & receive while normal Wi-Fi stays connected |
| **Continuity** | Handoff, Universal Clipboard, iMessage / Find My | ✅ | ✅ | Native macOS Wi-Fi + Bluetooth stack integration |
| **Continuity** | AirPlay | 🟡 | 🟡 | Public-layer foundation in place; community hardware reports welcome |
| **Continuity** | Instant Hotspot / Continuity Camera / Sidecar / Universal Control / Watch Unlock | 🧭 | 🧭 | Planned (requires `llw0`, low-latency queues, BLE IRK sync, etc.) |
| **Bluetooth** | Native Audio & 16 kHz mSBC Voice Calls | ✅ | ✅ | In-kernel firmware load, auto BAM remap, A2DP audio, on-chip mSBC mic, zero boot-args |

## Hardware Support & Roadmap

> Legend: `✅ Verified on Hardware` · `🟡 Implemented (Needs Hardware Testing)` · `🧭 Planned`

| Stage | Vendor / Silicon | Hardware IDs / Scope | Status | Notes |
| --- | --- | --- | :---: | --- |
| **Supported** | MediaTek **MT7922** / AMD RZ616 | PCI `14c3:7922` · 33 Bluetooth USB IDs | ✅ Verified | Primary hardware baseline (macOS 26.7.2 / 25G332) |
| **Supported** | MediaTek **MT7922** OEM variants | PCI `14c3:0616`, `0b48:7922` · 33 USB IDs | 🟡 Implemented (Untested) | Please submit a Hardware Report if you test one |
| **Stage 0** | **MediaTek** Family & Shared Core | MT7921 / MT7920 / MT7925; WPA3 (SAE), 802.11r, 6 GHz, advanced Continuity | 🧭 Next Up | Expand MediaTek lineup and strengthen the shared layer |
| **Stage 1** | **Intel** Wi-Fi & Bluetooth | Aligned with Linux `iwlwifi` / `btintel` (AX200 / AX210 / AX211 / BE200, etc.) | 🧭 Planned | `wifi/vendors/intel/`, `bt/vendors/intel/` |
| **Stage 2** | **Realtek** Wi-Fi & Bluetooth | Aligned with Linux `rtw89` / `rtw88` / `btrtl` (RTL8852BE / CE / RTL8922AE, etc.) | 🧭 Planned | `wifi/vendors/realtek/`, `bt/vendors/realtek/` |
| **Future** | New OS & Architectures | **macOS 27** frontend, **ARM64** platform support | 🧭 Long-Term | Decoupled frontend and platform layers |

See [docs/ROADMAP.md](docs/ROADMAP.md) for the complete 33-entry Bluetooth USB VID:PID table (6 native BAM + 27 auto-remapped) and detailed stage milestones.

## Quick Install (3 Steps)

1. Download the latest **`RELEASE`** archive for your vendor from [Releases](../../releases) (e.g., `WhateverAir-MediaTek-vX.Y.Z-RELEASE.zip`). Use **RELEASE** for daily use and **DEBUG** only when troubleshooting.
2. Copy the following kexts to your backup USB EFI's `EFI/OC/Kexts/` and add them under `Kernel → Add` in `config.plist` (exact XML snippet in [docs/INSTALL.md](docs/INSTALL.md); **`Lilu.kext` must load before `WhateverBT`**):
   - `Lilu.kext` (provide the latest release separately)
   - `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26.kext`
3. **Add no `boot-args`** and reboot from your USB EFI.

> **Emergency kill switches**: Only `-waoff` (disable Wi-Fi) and `-wbtoff` (disable Bluetooth) are recognized for troubleshooting; leave both out for normal use. See [docs/INSTALL.md](docs/INSTALL.md) ([中文版](docs/INSTALL.zh-CN.md)) for full setup, conflict cleanup, and uninstall instructions.

## Reporting Bugs & Hardware Tests

If you encounter connectivity issues, AirDrop problems, sleep/wake failures, or a new macOS 26.x point release:

1. Follow [docs/DEBUGGING.md](docs/DEBUGGING.md) ([中文版](docs/DEBUGGING.zh-CN.md)) to swap in the two `-DEBUG.kext` bundles (renamed to the release bundle names — never enable both copies at once).
2. Reproduce the issue and run the read-only, sanitized status collector (never prints passwords, SSIDs, BSSIDs, or personal identifiers):
   ```bash
   python3 build.py status
   ```
3. Open a **Bug Report** issue with your hardware IDs, macOS build number, and `build.py status` output. If you test a variant marked `Implemented (Untested)`, please submit a **Hardware Report**!

## Architecture & Contributing

WhateverAir enforces strict one-way dependencies across its **shared protocol/core layers**, **Apple OS frontend**, and **isolated vendor backends**, verified automatically in CI by [tools/core/layers.py](tools/core/layers.py):

```mermaid
flowchart TD
    SDK["sdk/tahoe (BSD-3-Clause Clean-Room Headers)"] --> FE["wifi/frontends/apple/tahoe (macOS 26 Frontend)"]
    PROTO["wifi/protocols (802.11 / WPA2 / AWDL Wire)"] --> CORE["wifi/core (Pure State Machines · Rust)"]
    CORE --> BRIDGE["wifi/bridge (Shared Radio & AWDL Bridge)"]
    BRIDGE --> FE
    BRIDGE --> PLAT["wifi/platform (OS Abstraction + darwin)"]
    PLAT --> FE
    PLAT --> V_MTK["wifi/vendors/mediatek/mt792x"]
    PLAT --> V_INT["wifi/vendors/intel (Stage 1)"]
    PLAT --> V_RTK["wifi/vendors/realtek (Stage 2)"]
    FE --> T_MTK["wifi/targets/mediatek (WhateverAir-MediaTek.kext)"]
    V_MTK --> T_MTK
```

Bluetooth mirrors the same discipline: `bt/common/` holds only vendor-neutral HCI/USB plumbing and the generic Lilu page-patching engine, while `bt/vendors/{mediatek,intel,realtek}/` own all chipset firmware loaders and vendor-specific hooks.

**New contributors and vendor maintainers are very welcome!**

- Human contributors: start with **[CONTRIBUTING.md](CONTRIBUTING.md)** and **[docs/develop/ARCHITECTURE.md](docs/develop/ARCHITECTURE.md)**.
- AI-assisted contributors & coding agents: follow **[AGENTS.md](AGENTS.md)** strictly.
- Developers interested in macOS 26 private Wi-Fi / Skywalk / AWDL / Bluetooth internals: see **[docs/develop/APPLE-INTERFACES.md](docs/develop/APPLE-INTERFACES.md)**, **[docs/develop/AWDL.md](docs/develop/AWDL.md)**, **[docs/develop/BLUETOOTH.md](docs/develop/BLUETOOTH.md)**, and `sdk/tahoe/`.

## Known Limitations

- Currently targets the **macOS 26 Tahoe (`x86_64`)** native wireless stack and is incompatible with OCLP "Modern Wireless" root patches.
- Supports WPA2-Personal and Open networks; **WPA3 (SAE)**, **802.11r (FT)**, and **6 GHz** are not yet implemented.
- `WhateverBT`'s `bluetoothd` early-init patches include same-page witness checks: if a future macOS 26.x update shifts offsets, the patch is safely skipped instead of crashing, and new patterns can be added after verification.
- Hardware validation so far centers on `MT7922 (14c3:7922)` on macOS 26.7.2 (`25G332`); reports from additional OEM variants, motherboards, and routers are welcome.

## Documentation

### User Guides (`docs/`)

| Document | Description |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) ([中文](docs/INSTALL.zh-CN.md)) | Full installation, OpenCore config, conflict removal, and uninstall guide |
| [docs/DEBUGGING.md](docs/DEBUGGING.md) ([中文](docs/DEBUGGING.zh-CN.md)) | Swapping in DEBUG kexts, sanitized diagnostics, and filing bug reports |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Staged roadmap and full PCI / USB hardware support matrix |

### Developer Deep-Dives (`docs/develop/`)

| Document | Description |
| --- | --- |
| [docs/develop/APPLE-INTERFACES.md](docs/develop/APPLE-INTERFACES.md) ([中文](docs/develop/APPLE-INTERFACES.zh-CN.md)) | macOS 26 Tahoe private Wi-Fi / Skywalk / WCL interfaces, ABI audits, IOCTLs & state machines |
| [docs/develop/AWDL.md](docs/develop/AWDL.md) ([中文](docs/develop/AWDL.zh-CN.md)) | AWDL protocol, single-radio multi-channel coexistence, direct data path & vendor matrix |
| [docs/develop/BLUETOOTH.md](docs/develop/BLUETOOTH.md) ([中文](docs/develop/BLUETOOTH.zh-CN.md)) | macOS 26 Bluetooth stack, zero-`boot-args` `bluetoothd` patches, BLE/HCI filter & 16 kHz mSBC |
| [docs/develop/MEDIATEK.md](docs/develop/MEDIATEK.md) ([中文](docs/develop/MEDIATEK.zh-CN.md)) | MT7922 warm-reboot DMA takeover, Wi-Fi 6 throughput path & offline simulation methodology |
| [docs/develop/ARCHITECTURE.md](docs/develop/ARCHITECTURE.md) | 6-layer design, Linux driver alignment, and macOS 27 / ARM64 extensibility |
| [docs/develop/BUILDING.md](docs/develop/BUILDING.md) | Offline reproducible builds, test suites, and clean-export verification |

### Project & Community

| Document | Description |
| --- | --- |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Developer contribution guide and adding new hardware vendors |
| [AGENTS.md](AGENTS.md) | Engineering rules for AI coding agents working on this repository |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [SECURITY.md](SECURITY.md) | Private reporting guide for kernel security vulnerabilities |

## Credits & References

WhateverAir builds upon the work of the broader open-source wireless and macOS reverse-engineering community:

- **[AirportMtkWlan](https://github.com/Arxusion/AirportMtkWlan)**: Pioneering community effort bringing MediaTek Wi-Fi to macOS's native stack, providing valuable real-hardware lessons and comparisons during early research.
- **[OpenIntelWireless](https://github.com/OpenIntelWireless)** (`itlwm`, `AirportItlwm`, `IntelBluetoothFirmware`) and **[ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm)**: Trailblazing work on third-party macOS `IO80211`, AWDL, Continuity, and Bluetooth integration.
- **[Linux `mt76`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireless/mediatek/mt76)**, **[`openwrt/mt76`](https://github.com/openwrt/mt76)**, and **[`linux-firmware`](https://gitlab.com/kernel-firmware/linux-firmware)**: Authoritative register definitions, firmware boot sequences, and upstream redistributable firmware.
- **[`hostap`](https://w1.fi/hostap/)** and **[`wireless-regdb`](https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git)**: WPA2 authenticator test peer, cryptographic primitives, and 183-country regulatory database.
- **[Acidanthera](https://github.com/acidanthera)** (`Lilu`, `MacKernelSDK`, `OpenCore`, `BrcmPatchRAM`): Core macOS kernel extension tooling and bootloader ecosystem.
- **[awdl-frame-parser](https://github.com/Frostie314159/awdl-frame-parser)**, **[owly](https://github.com/t4t5/owly)**, and all open-source AWDL and macOS kernel researchers.

## License

- Core drivers, tooling, and tests are licensed under the **[GNU General Public License v3.0 or later](LICENSE)** (`GPL-3.0-or-later`).
- Clean-room system interface headers under `sdk/tahoe/` are licensed separately under the **[BSD 3-Clause License](sdk/LICENSE)** (`BSD-3-Clause`).
- Upstream redistributable firmware, cryptographic primitives, and regulatory data remain under their original licenses; complete notices are bundled in `THIRD-PARTY-NOTICES.txt` in every release archive.
