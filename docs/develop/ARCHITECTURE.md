# Architecture

WhateverAir and WhateverBT are built around one non-negotiable rule: **the public layer must remain genuinely public.**

Instead of porting an older BSD driver stack and bolting macOS hooks onto chipset code, WhateverAir separates protocol logic, OS interfacing, hardware buses, and vendor silicon into strict, mechanically verified layers.

## 1. Wi-Fi 6-Layer Architecture (`wifi/`)

```mermaid
flowchart TB
    subgraph Shared["Shared Vendor-Neutral Layers"]
        P["wifi/protocols (Rust + hostap primitives)\n802.11 MLME/Data/QoS/BA/RSN/CCMP & AWDL Wire"]
        C["wifi/core (Rust no_std)\nClient, Scan, Link, Radio, Arbiter, Excursion State Machines"]
        B["wifi/bridge (C++17 / Rust FFI)\nShared Radio Contract, RegDB, Roaming, AWDL & Direct BA Orchestration"]
        PL["wifi/platform (C++17)\nOS-Abstract PCI/DMA/IRQ Traits + darwin/ IOKit Impl"]
    end

    subgraph OS["Apple OS Frontend"]
        SDK["sdk/tahoe (BSD-3-Clause)\nClean-Room Apple Private Headers"]
        FE["wifi/frontends/apple/tahoe\nIO80211 / Skywalk / AWDL / WCL / airportd Adapter"]
    end

    subgraph Vendors["Isolated Chipset Backends (Linux-Aligned)"]
        VM["wifi/vendors/mediatek/mt792x\nMT7922 MMIO, DMA, MCU, FW, TX/RX"]
        VI["wifi/vendors/intel (.gitkeep)\nFuture iwlwifi Backend"]
        VR["wifi/vendors/realtek (.gitkeep)\nFuture rtw89 Backend"]
    end

    subgraph Targets["Per-Vendor Kext Assembly"]
        TM["wifi/targets/mediatek\nWhateverAir-MediaTek-macOS26.kext"]
        TI["wifi/targets/intel (.gitkeep)"]
        TR["wifi/targets/realtek (.gitkeep)"]
    end

    P --> C --> B --> PL
    B --> FE
    PL --> FE
    SDK --> FE
    B --> VM
    PL --> VM
    FE --> TM
    VM --> TM
```

### Layer Responsibilities

1. **`wifi/protocols/` (Rust `no_std` + minimal `hostap` crypto primitives)**:
   - Pure wire-level frame encoding/decoding: 802.11 management/data/QoS/Block Ack/HT/VHT/HE elements, WPA2 RSN/CCMP, and AWDL discovery/direct data frames.
   - Zero OS dependencies, zero hardware dependencies.
2. **`wifi/core/` (Rust `no_std`)**:
   - Deterministic, allocation-free state machines: `client`, `scan`, `link`, `radio`, `arbiter`, `excursion`.
   - Compiled for the kernel with strict constraints verified on LLVM IR (`noredzone`, `nounwind`, zero floating-point/SIMD instructions, zero panic/unwind runtime imports).
3. **`wifi/bridge/` (C++17 + Rust FFI)**:
   - Connects pure Rust state machines to concrete OS frontends and radio backends via clean abstract contracts (`radio.hpp`, `backend.hpp`, `runtime.hpp`).
   - Owns shared features that every vendor needs: 183-country `wireless-regdb` lookup, roaming coordination, Block Ack / reorder buffers, AWDL discovery/direct scheduling.
4. **`wifi/platform/` (C++17)**:
   - Abstract `Pci`, `Transfer`, and `Interrupt` interfaces with macOS IOKit implementations under `wifi/platform/darwin/`.
   - Enables running the entire driver + vendor state machines on the host against software card simulators (with ASan/UBSan/TSan) without touching real hardware.
5. **`wifi/frontends/apple/tahoe/` (C++17 + Rust ABI encoders)**:
   - The **only** directory allowed to include `sdk/tahoe/`.
   - Translates macOS 26 Tahoe `IO80211Controller` / `IO80211InfraInterface` / `IO80211AWDLInterface` / `IOSkywalkNetworkInterface` IOCTLs, Skywalk packet pools, and events into vendor-neutral `wifi/bridge/` calls.
6. **`wifi/vendors/<vendor>/<family>/` & `wifi/targets/<vendor>/`**:
   - Chipset-specific register maps, DMA ring management, firmware download, MCU commands, and TX/RX descriptors aligned with upstream Linux drivers (`mt76` today; `iwlwifi` and `rtw89` next).
   - `wifi/targets/<vendor>/` assembles one vendor-specific kext (`WhateverAir-MediaTek-macOS26.kext`) with its own PCI match table, firmware images, and upstream `NOTICE` files.

## 2. Bluetooth 2-Layer Architecture (`bt/`)

```text
bt/
├── common/                 # Vendor-neutral USB HCI plumbing & generic Lilu CS-page patch engine
│   ├── hci.hpp             # Standard Bluetooth HCI definitions
│   ├── usb.hpp             # IOKit IOUSBHost control/interrupt transfer wrapper
│   └── patch/
│       ├── rules.hpp       # Page-scoped pattern + witness matcher/applier
│       └── page_store.hpp  # APFS zero-dirty-write page tracker & CS revalidation store
└── vendors/
    ├── mediatek/           # MT7922 WMT firmware loader, 33 USB IDs, 15 Tahoe rules, 16 kHz mSBC filter
    ├── intel/.gitkeep      # Future btintel loader & rules
    └── realtek/.gitkeep    # Future btrtl loader & rules
```

MediaTek, Intel, and Realtek Bluetooth controllers use completely different firmware protocols (`WMT` vs. `btintel` vs. `btrtl`) and different macOS quirks. Keeping `bt/common/` strictly limited to generic USB/HCI/page-patching infrastructure prevents vendor quirks from bleeding across drivers.

## 3. Mechanical Boundary Enforcement (`tools/core/layers.py`)

Architecture rules are not just documentation — they are enforced automatically on every `test` and `release` run by `tools/core/layers.py`:

| Origin Layer | Allowed Internal Dependencies | Explicitly Forbidden |
| --- | --- | --- |
| `wifi/protocols` | `protocols` | Everything else |
| `wifi/core` | `protocols`, `core` | `bridge`, `platform`, `frontends`, `vendors`, `targets`, `sdk` |
| `wifi/bridge` | `protocols`, `core`, `bridge` | `platform`, `frontends`, `vendors`, `targets`, `sdk`, target build flags |
| `wifi/platform` | Shared + `platform` | `frontends`, `vendors`, `targets`, `sdk` |
| `wifi/frontends/apple/tahoe` | Shared + `platform` + `frontends` + `sdk/tahoe` | `vendors`, `targets` |
| `wifi/vendors/<v>/*` | Shared + `platform` + same vendor `<v>` | `frontends`, `targets`, `sdk`, other vendors |
| `wifi/targets/<v>` | Shared + `platform` + `frontends` + same vendor `<v>` | Other vendors' `vendors/` or `targets/`, `sdk` |
| `bt/common` | `bt/common` | `bt/vendors/*`, `wifi/*`, `sdk/*` |
| `bt/vendors/<v>` | `bt/common` + same vendor `<v>` | Other BT vendors, `wifi/*`, `sdk/*` |

## 4. Why Linux Drivers as the Hardware Reference?

- **Modern protocol support**: Upstream Linux drivers (`mt76`, `iwlwifi`, `rtw89`) actively support Wi-Fi 6/6E/7, modern firmware ABIs, hardware offload, and active chipset errata fixes.
- **Clean separation**: Linux's hardware drivers already separate chip/MCU/DMA mechanics from `mac80211`, aligning naturally with WhateverAir's `vendors/` vs. `bridge/` split.
- **Verifiable inputs**: Upstream register headers and redistributable firmware are pinned by exact Git commit and SHA-256 checksum in `upstream/`.

## 5. Designed for macOS 27 & ARM64

- **New macOS versions (e.g., macOS 27)**: Because `sdk/tahoe/` and `wifi/frontends/apple/tahoe/` are completely isolated from `wifi/core/`, `wifi/protocols/`, `wifi/bridge/`, and `wifi/vendors/`, supporting macOS 27 means adding `sdk/<macos27>/` and `wifi/frontends/apple/<macos27>/` without rewriting any chipset backend.
- **ARM64 platforms**: Core Rust state machines, C++ bridge, protocol codecs, and hardware register/MCU layers are free of x86\_64 assumptions; adding ARM64 support focuses cleanly on `wifi/platform/` and build target configuration.
