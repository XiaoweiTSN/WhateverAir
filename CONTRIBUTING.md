# Contributing to WhateverAir

Thank you for your interest in contributing to **WhateverAir** and **WhateverBT**!

This project exists so macOS wireless driver developers across **MediaTek, Intel, and Realtek** do not have to maintain separate copies of Apple's private `IO80211`/`Skywalk` frontend, 802.11 MLME/WPA2 state machines, regulatory tables, or AWDL stack. Keeping architectural boundaries sharp is the highest priority for every pull request.

## Core Design Principles

1. **Verify real macOS and Linux behavior before writing code.**
   - Every system interaction should answer: *where does macOS obtain this value, and under what exact condition does it advance to the next step?*
   - Cross-check target macOS components (`IO80211Family`, `IOSkywalkFamily`, `airportd`, `bluetoothd`) and upstream Linux drivers (`mt76`, `iwlwifi`, `rtw89`, `btmtk`, `btintel`, `btrtl`).
   - Clearly separate **offline-verified** behavior from **real-hardware-verified** behavior in PR descriptions.

2. **Keep the public layer genuinely public.**
   - Shared layers (`wifi/protocols/`, `wifi/core/`, `wifi/bridge/`, `wifi/frontends/`, `wifi/platform/`, and `bt/common/`) must never grow vendor-specific quirks, chipset IDs, or conditional workarounds to express differences between MediaTek, Intel, and Realtek.
   - If adding a second vendor makes you want to add vendor flags to `wifi/bridge/` or `bt/common/`, simplify the abstraction instead of bloating the shared layer.
   - Dependency rules are enforced mechanically by `tools/core/layers.py` on every build and CI run.

3. **No defensive programming.**
   - Do not add arbitrary retries, silent fallbacks, dummy success returns for unimplemented Apple IOCTLs, or unverified sleeps.
   - If an IOCTL, hardware capability, or system patch is not genuinely supported, return the appropriate error (or fail safely via witness checks) rather than fabricating success.

4. **Test failure modes, not just happy paths.**
   - Every functional change or bug fix should start with a failing offline test (reproducing the bug or missing contract) and include targeted mutation or counterexample checks proving the test catches regressions.
   - Keep host-side simulators independent: the simulated macOS stack must observe only what the driver actually emits over its interfaces, never internal driver state.

## Repository Boundaries

See [docs/develop/ARCHITECTURE.md](docs/develop/ARCHITECTURE.md) for the full 6-layer diagram. In short:

- **Wi-Fi**: `protocols` → `core` → `bridge` → `platform` → `frontends` / `vendors/<vendor>/<family>` → `targets/<vendor>`.
  - `sdk/tahoe/` may only be included by `wifi/frontends/apple/tahoe/`.
  - `wifi/vendors/A` and `wifi/targets/A` can never include `wifi/vendors/B` or `wifi/targets/B`.
- **Bluetooth**: `bt/common/` → `bt/vendors/<vendor>/`.
  - `bt/common/` can never include `bt/vendors/*`.
  - `wifi/` and `bt/` never include each other's headers directly.

## How to Contribute

### 1. Hardware & Bug Reports
Even without writing kernel code, testing variants marked `Implemented (Untested)` on real hardware and filing a **Hardware Report** or **Bug Report** (with `python3 build.py status` output) directly accelerates support.

### 2. Extending an Existing Vendor (e.g., MT7921 / MT7920 / MT7925)
1. Pin upstream Linux reference headers and redistributable firmware hashes in `upstream/vendors/<vendor>/`.
2. Implement chipset differences inside `wifi/vendors/<vendor>/` or `bt/vendors/<vendor>/` without leaking chipset constants into `wifi/bridge/` or `bt/common/`.
3. Add simulator, host-binary, and mutation tests under `tests/wifi/vendors/<vendor>/` or `tests/bt/vendors/<vendor>/`.

### 3. Adding a New Vendor (Intel / Realtek)
Reserved directories with `.gitkeep` already mark the exact integration points:
- `wifi/vendors/<vendor>/` — hardware register, DMA, firmware, MCU, TX/RX backend aligned with Linux (`iwlwifi` / `rtw89`) implementing the `wifi/bridge/` radio contract.
- `wifi/targets/<vendor>/` — kext assembly (`WhateverAir-<Vendor>-macOS26.kext`), PCI match table, and firmware embedding.
- `bt/vendors/<vendor>/` — USB firmware loader and vendor-specific macOS rules (`WhateverBT-<Vendor>-macOS26.kext`), reusing `bt/common/`.
- `upstream/vendors/<vendor>/` — pinned upstream firmware & reference manifests with redistributable licenses.
- `tools/vendors/<vendor>/` — vendor build, audit, and status modules registered in `tools/vendors/__init__.py`.
- `tests/wifi/vendors/<vendor>/` and `tests/bt/vendors/<vendor>/` — vendor unit, simulation, and mutation tests, plus running the shared `tests/wifi/contract/` suite against your backend.

## Licensing & Clean-Room Rules

- All code outside `sdk/` is contributed under **GPL-3.0-or-later** (`LICENSE`).
- All headers inside `sdk/` are contributed under **BSD-3-Clause** (`sdk/LICENSE`). Keep `sdk/` clean-room: minimal interface declarations and ABI layout facts only, with zero Apple source code or GPL code mixed in.
- Never commit Apple binaries, private kernel collections, personal logs, machine identifiers, SSIDs/BSSIDs, or unlicensed firmware blobs.

## Pull Request Checklist

Before opening a PR:

1. Run offline verification (see [docs/develop/BUILDING.md](docs/develop/BUILDING.md)):
   ```bash
   python3 build.py fetch --vendor mediatek
   python3 build.py test --vendor mediatek
   python3 build.py build --vendor mediatek --config both
   ```
2. Confirm zero compiler warnings (`-Wall -Wextra -Werror`) and passing `tools/core/layers.py` checks.
3. For release-bound or build-system PRs, verify clean-export reproducibility:
   ```bash
   python3 build.py release --version 1.0.0 --vendor mediatek
   python3 build.py reproduce --vendor mediatek
   ```
4. Keep commits focused, write code comments and commit messages in English, and explicitly state in the PR description:
   - What was verified **offline** (tests, sanitizers, KC audit, mutations).
   - What was verified on **real hardware** (machine/card/macOS build) vs. what still needs live hardware testing.
