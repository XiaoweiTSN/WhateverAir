# Changelog

All notable changes to **WhateverAir** and **WhateverBT** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- **Stage 0**: MediaTek family expansion (`MT7921` / `MT7920` / `MT7925`), WPA3-Personal (SAE), 802.11r (FT), 6 GHz, and `llw0`-based Continuity features.
- **Stage 1**: Intel Wi-Fi & Bluetooth backends (`iwlwifi` / `btintel`).
- **Stage 2**: Realtek Wi-Fi & Bluetooth backends (`rtw89` / `rtw88` / `btrtl`).

---

## [1.0.0] - 2026-12-30

First public open-source release of **WhateverAir** (`org.whateverair.mediatek`) and **WhateverBT** (`org.whateverbt.mediatek`) — a clean-slate, multi-vendor native wireless driver framework for **macOS 26 Tahoe (`x86_64`)**.

### Highlights
- **Native macOS 26 Tahoe stack integration**: Directly implements `IO80211Family`, `IOSkywalkFamily`, `IO80211AWDL`, `CoreCapture`, and the native Bluetooth stack — **no OCLP root patches**, **no HeliPort**, and **zero required `boot-args`**.
- **Built from scratch with strict multi-vendor boundaries**: Shared Rust (`no_std`) + C++17 protocol, state-machine, roaming, regulatory, and AWDL layers separated cleanly from vendor silicon backends (`wifi/vendors/<vendor>/`, `bt/vendors/<vendor>/`).
- **Dual-licensed clean-room Apple SDK**: Driver, tooling, and tests are licensed under **GPL-3.0-or-later**; clean-room macOS 26 Tahoe private interface headers under `sdk/tahoe/` are licensed separately under **BSD-3-Clause**.

### Added

#### Wi-Fi (`WhateverAir-MediaTek-macOS26.kext`)
- **MediaTek MT7922 / AMD RZ616 (`mt792x` Connac2) backend**:
  - Matches PCI IDs `14c3:7922` (hardware-verified), `14c3:0616` (implemented, untested), and `0b48:7922` (implemented, untested) with live chip/revision verification.
  - Supports 2.4 / 5 GHz Wi-Fi 6 (802.11ax, 80 MHz, 2×2 MIMO), hardware AES-CCMP encryption, TX/RX Block Ack aggregation, WPA2-Personal and Open networks, Private Wi-Fi Address switching, and scan privacy.
  - Supports cold boot, sleep/wake recovery, and Linux `mt76`-aligned **warm-reboot legacy DMA takeover** with full rollback/quarantine protection on failure.
- **Dynamic regulatory domain switching**:
  - Embedded `wireless-regdb` table covering **182 countries/regions + `00` world domain** (generated with indoor profiles preserving DFS / NO-IR channel restrictions).
  - Advertises `APPLE80211_CAP_HOST_LOCALE` (bit 47 in `GET 12`), reports world domain `"00"` as `"XZ"` on Tahoe wire queries, applies `SET 51` asynchronously on hardware, and publishes `GET 51` updates with `APPLE80211_M_COUNTRY_CODE_CHANGED` (Event `11`) on both interfaces after completion.
- **Multi-AP same-SSID roaming**:
  - Implements Tahoe `SET 430` roaming profiles, `SET 426` host-triggered reassociation (`0x20`/`0x30`), `SET 372` blacklist, and `SET 428` roam lock.
  - Preserves the BSD link across reassociation, reuses the active connection's session PMK (zeroed on disconnect), falls back to the original AP on target failure, syncs `IOSkywalkNetworkInterface::setFastlaneCapable()` on `SET 502`, and posts 168-byte Roam Event `80`.
- **Honest per-connection telemetry**:
  - Reports real TX rate (`GET 8`), MCS (`GET 55`), guard interval (`GET 57`), VHT MCS (`GET 195`), and NSS (`GET 353`) from current-connection TX samples (`kIOReturnNotReady` before the first valid sample).

#### AWDL & Continuity (`awdl0`)
- **Shared public-layer AWDL stack**:
  - Pure `no_std` Rust PSF/MIF Action Frame and TLV codecs, single-radio channel arbitration (`wifi/core/arbiter.rs`), PM=1 / `TX_FREE` pre-excursion protection, hardware RX timestamp mapping with arrival fallback, 16-slot channel sequence following, and 80 MHz direct IPv6 data path with direct Block Ack.
  - Implements 19 GET / 20 SET Tahoe role-6 IOCTLs (including `GET 1` role `"awdl"`, `GET 13` `RUN`, `SET 129` 16-slot enforcement preserving active schedules on overflow, `SET 229` master handover, and the `25G332` `151 → 117(0) → 134 → 155 → 117(1)` PSF refresh cycle).
  - Verified on hardware for **bidirectional AirDrop (Mac ↔ iPhone)** while staying connected to 5 GHz Wi-Fi, alongside **Handoff**, **Universal Clipboard**, and **iMessage / Find My**.

#### Bluetooth (`WhateverBT-MediaTek-macOS26.kext`)
- **In-kernel WMT firmware loader (Module A)**: Validates chip ID `0x7922` / revision and downloads pinned 79xx section firmware with automatic subsystem reset retry on failure.
- **33-ID USB BAM support (Module B)**: Covers 6 native Apple BAM IDs (no remap) and 27 non-BAM OEM IDs automatically remapped to `13d3:3568` at runtime via Lilu USB interface hooks.
- **15 Tahoe `bluetoothd` / `BlueTool` patch rules**: Includes page-scoped witness verification for `EarlySrsProfile` and `EarlyUsbTransport` (eliminating `bt_pcie_srs=1` and `bt-transport-override=0` boot arguments), legacy LE compatibility, and USB Alt 4 mSBC bandwidth selection; safely skips via `missing_rules` if future point releases shift offsets.
- **BLE & 16 kHz mSBC voice filters**: Replays LE random-address (`0x2005`) and advertising-set random-address (`0x2036 → 0x2035 → 0x2039`) ordering for MT7922, and bridges `0x0428 ↔ 0x043D` for onboard 16 kHz mSBC HFP calls.

#### Clean-Room SDK, Multi-Vendor Architecture & Tooling
- **BSD-3-Clause `sdk/tahoe/` headers** (6 files, 1,671 lines) with automated `25G332` KernelCollection auditing across **6 vtables (2,162 slots)**, **38 object sizes**, and **12 borrowed virtual-dispatch calls** (`tools/apple/`).
- **Multi-vendor layout & mechanical boundary enforcement**: Reserved `.gitkeep` integration points for `intel` and `realtek` across `wifi/`, `bt/`, `upstream/`, `tools/`, and `tests/`, verified by `tools/core/layers.py` (including strict Wi-Fi / Bluetooth include isolation).
- **Reproducible build, test, and release CLI (`build.py`)**:
  - Unified `fetch`, `test`, `build`, `release`, `reproduce`, and `status [--watch]` commands with pinned HTTPS SHA-256 manifests (`upstream/`).
  - Ships lean dual **`RELEASE`** (daily use, probes stripped) and **`DEBUG`** (sanitized IORegistry probes + `DEBUG-SWAP-NOTE.txt`) archives with a clean top-level folder, `LICENSE`, consolidated `THIRD-PARTY-NOTICES.txt`, and an outer `SHA256SUMS.txt`.
  - Emergency boot switches limited to `-waoff` (disable Wi-Fi) and `-wbtoff` (disable Bluetooth).
  - GitHub Actions CI (`.github/workflows/ci.yml`) and tag/manual Release (`.github/workflows/release.yml`) workflows on `macos-26`.

#### Documentation & Community
- Bilingual (`English` + `简体中文`) `README`, installation guide (`docs/INSTALL*`), debugging guide (`docs/DEBUGGING*`), and 4 developer deep-dive handbooks under `docs/develop/` (`APPLE-INTERFACES`, `AWDL`, `BLUETOOTH`, `MEDIATEK`), plus `ARCHITECTURE`, `BUILDING`, `ROADMAP`, `CONTRIBUTING`, `AGENTS`, `SECURITY`, adaptive light/dark SVG logos, and GitHub issue templates.

### Compatibility & Verification Notes
- **Hardware-verified baseline**: macOS 26.7.2 (`25G332`, `x86_64`) on MediaTek MT7922 (`PCI 14c3:7922`). Other listed PCI/USB variants are implemented and offline-verified, awaiting community hardware confirmation.
- **Required clean environment**: Remove OCLP "Modern Wireless" root patches, legacy Wi-Fi/Bluetooth kexts (`AirportItlwm`, `itlwm`, `AirportMtkWlan`, `IntelBluetoothFirmware`, `BlueToolFixup`, `BrcmPatchRAM`, etc.), and legacy `boot-args` before installation. Always load `Lilu.kext` before `WhateverBT` and never enable `RELEASE` and `DEBUG` kexts simultaneously.
- **Known limitations**: WPA3-Personal (SAE), 802.11r (FT), 6 GHz, and `llw0`-dependent Continuity features (Continuity Camera, Sidecar, Universal Control, Instant Hotspot, Apple Watch Unlock) are not yet implemented.

[Unreleased]: https://github.com/XiaoweiTSN/WhateverAir/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/XiaoweiTSN/WhateverAir/releases/tag/v1.0.0
