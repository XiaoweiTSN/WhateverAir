# Repository Guidelines for AI Coding Agents

This file defines mandatory engineering rules for AI coding agents and AI-assisted workflows contributing to **WhateverAir** and **WhateverBT**.

## 1. Architecture & Layer Discipline

The repository enforces strict separation between shared layers, OS frontends, and hardware vendors via `tools/core/layers.py`.

- **Shared Wi-Fi layers**: `wifi/protocols/`, `wifi/core/`, `wifi/bridge/`, `wifi/platform/`
- **OS frontends**: `wifi/frontends/apple/tahoe/` (the **only** layer permitted to include `sdk/tahoe/`)
- **Wi-Fi vendor backends & kext targets**: `wifi/vendors/<vendor>/<family>/`, `wifi/targets/<vendor>/`
- **Shared Bluetooth layer**: `bt/common/`
- **Bluetooth vendor backends & targets**: `bt/vendors/<vendor>/`

Rules:
- **Keep the public layer genuinely public.** Never add vendor-specific branches, chipset quirks, or special-case flags to `wifi/protocols/`, `wifi/core/`, `wifi/bridge/`, `wifi/frontends/`, or `bt/common/`.
- **Never cross-include between vendors** (`mediatek`, `intel`, `realtek`) or between `wifi/` and `bt/`.
- **Respect license boundaries**: `sdk/` is **BSD-3-Clause** clean-room declarations only; the rest of the repository is **GPL-3.0-or-later**. Do not copy GPL code into `sdk/`.

## 2. Behavior Verification First

Before modifying any macOS interface or hardware control path:
1. Verify exact call ordering, struct layouts, return codes, notification timing, and cache invalidation against the target macOS build (`IO80211Family`, `IOSkywalkFamily`, `airportd`, `bluetoothd`) and upstream Linux wireless drivers (`mt76`, `iwlwifi`, `rtw89`, `btmtk`, `btintel`, `btrtl`).
2. Never fabricate success for unimplemented Apple IOCTLs or unsupported hardware capabilities.
3. Never rely on unverified assumptions about hardware DMA, MMIO, firmware state, or private ABI slots.

## 3. Anti-Defensive-Programming Rule

- Do not add speculative retries, arbitrary sleep delays, duplicate fallbacks, silent error swallowing, or redundant guard branches "just in case".
- Fix root causes at the exact layer responsible.
- Any binary patch rule targeting system daemons (`bt/vendors/*/patch/`) must use exact page-scoped witness matching so shifted offsets on future macOS builds cleanly skip rather than corrupt code.

## 4. Testing & Simulation Standards

- **Independent simulated state**: Simulators (simulated macOS / WCL / hostap / hardware cards) must maintain their own state exclusively from driver outputs and events — never read driver internals to synthesize expected results.
- **Red-before-green & mutation verification**: Write a failing test demonstrating the bug or contract gap before applying the fix, and verify with targeted mutations or negative cases that the test fails when the fix is broken.
- **Honest verification boundaries**: Always separate what passed **offline** (unit tests, sanitizers, dual-backend simulation, hostap WPA2, AWDL replay, KC ABI audit) from what passed on **real hardware**. Offline checks never prove real MMIO, DMA, IRQ, RF, firmware, or live macOS behavior.

## 5. Build, Hygiene & Safety Constraints

- Write all build outputs exclusively under `build/` (ignored by Git).
- Never commit Apple proprietary binaries, local KernelCollections, personal logs, machine identifiers, private network credentials/SSIDs/BSSIDs, or unlicensed firmware blobs.
- Never run `sudo`, modify EFI partitions, alter NVRAM, or load/unload kexts automatically; leave privileged host installation steps to the human maintainer.
- Keep source code comments, diagnostics, and commit messages in English.
- Before finishing any change, run the relevant offline verification:
  - Always run `python3 build.py test --vendor <vendor>` (which includes `tools/core/layers.py`, Rust core, AWDL corpus, hostap RSN, dual-backend release/debug with sanitizers, and Bluetooth unit/mutation checks).
  - For packaging or build-system changes, also run `python3 build.py build --vendor <vendor> --config both` and (on a clean commit) `python3 build.py reproduce --vendor <vendor>`.
