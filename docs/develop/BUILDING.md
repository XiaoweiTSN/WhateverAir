# Building & Verifying From Source

WhateverAir and WhateverBT are built completely reproducibly from pinned public upstream inputs using [`build.py`](../../build.py). No private SDKs, Apple internal headers, or local reference repositories are required.

## 1. Toolchain Requirements

- **macOS 26 (Tahoe)** with **Xcode 26.x** command-line tools (`clang`, `clang++`, `ld`, `plutil`, `otool`, `nm`, `lipo`, `kmutil`).
- **Python 3.9+** (macOS built-in `python3` works out of the box).
- **Rust `1.98.1`** with the `x86_64-apple-darwin` target installed and selected:
  ```bash
  rustup toolchain install 1.98.1 --profile minimal --target x86_64-apple-darwin
  export RUSTUP_TOOLCHAIN=1.98.1
  ```
- Internet access **once** for `python3 build.py fetch`; all subsequent tests, builds, and release reproductions run 100% offline from `build/upstream/`.

> **Note on KernelCollection (KC) Auditing**: Full 25G332 KernelCollection vtable/object-size/branch audits and `bluetoothd` host-binary checks run automatically on a `macOS 26.7.2 (25G332) x86_64` machine. On other macOS 26 hosts (including GitHub Actions Apple Silicon runners), portable audits and all host-side simulations, Rust checks, sanitizers, hostap WPA2 tests, and mutation suites still run in full.

## 2. Unified CLI (`build.py`)

All commands accept `--vendor <vendor>` (`mediatek` by default, or `all` once additional vendors are active).

### Step 1: Fetch & Verify Pinned Public Dependencies

```bash
python3 build.py fetch --vendor mediatek
```

Downloads and SHA-256-verifies every pinned input declared in `upstream/common.json`, `upstream/hostap.json`, and `upstream/vendors/mediatek/` (MacKernelSDK, Lilu headers, Linux `mt76` headers/references, `openwrt/mt76` Wi-Fi firmware, `linux-firmware` MT7922 BT firmware, `hostap`, `wireless-regdb`, `awdl-frame-parser`, `owly` captures) into `build/upstream/`.

### Step 2: Run All Offline Tests

```bash
python3 build.py test --vendor mediatek
```

Runs every verification stage and records structured results in `build/test.json`:
1. `tools`: Python build, packaging, status, regulatory DB, and boot-switch unit tests (`tests/tools/`).
2. `layers`: Mechanical dependency boundary checks (`tools/core/layers.py`) for both `wifi/` and `bt/`.
3. `core`: Rust `no_std` state machines and reorder tests (`tests/wifi/core/`).
4. `corpus`: AWDL announcement and direct-data corpus replays (`tests/wifi/protocols/awdl/`).
5. `rsn`: Real `hostap` WPA2 4-way handshake & CCMP interoperability (`tests/wifi/protocols/rsn/`).
6. `mediatek/scan` & `mediatek/mt76`: Register/command/firmware plan verification against upstream Linux `mt76`.
7. `mediatek/release` & `mediatek/debug`: Dual-backend (software + MT7922 simulator) integration suites under ASan/UBSan and TSan (roaming, dynamic country code, hostap WPA2, AWDL, warm-reboot DMA takeover, sleep/wake).
8. `mediatek/bt`: Bluetooth firmware loader, USB mock, patch-core ASan/TSan, patch-bridge, host-binary checks (on 25G332), and 68/68 mutation tests.

### Step 3: Build Kexts (`release`, `debug`, or `both`)

```bash
# Build both Wi-Fi and BT kexts in both RELEASE and DEBUG configurations
python3 build.py build --vendor mediatek --target all --config both

# Build only Wi-Fi RELEASE or only BT DEBUG
python3 build.py build --vendor mediatek --target wifi --config release
python3 build.py build --vendor mediatek --target bt --config debug
```

Outputs are written under `build/products/<vendor>/<config>/<target>/`.

### Step 4: Create Release Archives

```bash
python3 build.py release --version 1.0.0 --vendor mediatek
```

Runs the full offline test suite, builds both `RELEASE` and `DEBUG` configurations with zero compiler warnings, runs ABI/import/symbol/diagnostic-marker audits, bundles `LICENSE` and consolidated `THIRD-PARTY-NOTICES.txt` inside a single top-level folder per archive, and produces deterministic archives in `build/release/`:
- `WhateverAir-MediaTek-v1.0.0-RELEASE.zip`
- `WhateverAir-MediaTek-v1.0.0-DEBUG.zip`
- `SHA256SUMS.txt`

### Step 5: Verify Clean-Export Reproducibility

Requires a clean Git working tree (`HEAD` committed) and an existing `build/release/` run:

```bash
python3 build.py reproduce --vendor mediatek
```

Exports a clean copy of `HEAD` into a temporary directory, runs `build.py release` in isolation, verifies no source files were modified, and asserts byte-for-byte identical ZIP archives and `SHA256SUMS.txt`.

## 3. GitHub Actions CI & Releases

- [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml): Runs `python3 build.py test` and `python3 build.py build --config both` on `macos-26` for every push and pull request.
- [`.github/workflows/release.yml`](../../.github/workflows/release.yml): Triggered on `v*` tags (or manual `workflow_dispatch` on an existing tag), runs `python3 build.py release`, verifies `SHA256SUMS.txt`, and publishes all vendor `RELEASE` and `DEBUG` archives to GitHub Releases.
