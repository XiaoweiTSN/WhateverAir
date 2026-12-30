# Apple macOS 26 Tahoe Native Wi-Fi Interfaces

<p><strong>English</strong> | <a href="APPLE-INTERFACES.zh-CN.md">简体中文</a></p>

> **License Note**: All clean-room interface headers under [`sdk/tahoe/`](../../sdk/tahoe/) are licensed separately under the **[BSD 3-Clause License](../../sdk/LICENSE)** so third-party macOS wireless developers can study and reuse them independently of WhateverAir's GPL-3.0-or-later core.

WhateverAir does not emulate Ethernet and does not rely on OCLP legacy wireless stacks. Instead, `wifi/frontends/apple/tahoe/` directly implements the native macOS 26 Tahoe wireless stack (`IO80211Family`, `IOSkywalkFamily`, `CoreCapture`, `WCL`, `airportd`, `WiFiPolicy`, and `countryd`).

This handbook documents what we verified against **macOS 26.7.2 (`25G332`, `x86_64`)** and implemented in production: **where macOS reads each state, what exact contract advances the next step, which IOCTLs are implemented, and which are intentionally left unsupported.**

---

## 1. Clean-Room Header Map (`sdk/tahoe/`)

All six headers (1,671 lines total) are isolated from vendor code and statically audited against the `25G332` BootKernelExtensions KernelCollection:

| Header | Lines | Scope |
| --- | :---: | --- |
| [`apple80211_wire.h`](../../sdk/tahoe/apple80211_wire.h) | 254 | Core IOCTL wire structs, capability bits (including `APPLE80211_CAP_HOST_LOCALE = 47`), channel flags, RSSI / MCS / VHT / NSS / rate payloads, country codes, and key material layouts. |
| [`skywalk.h`](../../sdk/tahoe/skywalk.h) | 367 | `IOSkywalkInterface`, `IOSkywalkNetworkInterface` (including `setFastlaneCapable(bool)` and `reportLinkStatus`), `IOSkywalkPacketBufferPool`, `IOSkywalkPacketQueue`, and `IOSkywalkNetworkPacket`. |
| [`corecapture.h`](../../sdk/tahoe/corecapture.h) | 67 | `CCPipe`, `CCStream`, `CCLogStream`, `CCDataStream`, `CCFaultReporter`, and `IO80211FaultReporter` startup interfaces. |
| [`io80211_controller.h`](../../sdk/tahoe/io80211_controller.h) | 350 | `IO80211Controller` / `IO80211ControllerV2`, command-gate helpers, `CreatePostOffice`, interface registration, and the 12 controller-level pure-virtual IOCTL slots. |
| [`io80211_infra.h`](../../sdk/tahoe/io80211_infra.h) | 289 | `IO80211SkywalkInterface` and `IO80211InfraInterface` (primary station interface, `setMacAddress`, link/LQM reporting, and the 199 station IOCTL dispatch slots). |
| [`io80211_awdl.h`](../../sdk/tahoe/io80211_awdl.h) | 344 | `IO80211AWDLInterface`, `IO80211PeerManager`, `IO80211P2PDataPathManager`, `IO80211Peer`, `IO80211AWDLPeer`, `IO80211BufferPool`, `IO80211Buffer`, and the 63 AWDL IOCTL slots. |

---

## 2. ABI Invariants & Automated Auditing

Private C++ kernel interfaces have no official ABI stability guarantee. A single shifted vtable slot, missing `virtual` keyword, or return-width mismatch causes immediate kernel panics.

### Verified `25G332` Audit Targets (`tools/apple/apple.py`, `tools/apple/tahoe.py`)

| Audit Check | Scope | What It Guarantees |
| --- | --- | --- |
| **6-Vtable Layout Audit** | **2,162 slots** total (`Controller` 463, `Infra` 668, `AWDL` 568, `BSD` 340, `PacketPool` 51, `NetworkPacket` 72) | Every declared slot index in `sdk/tahoe/` matches the `25G332` KernelCollection byte-for-byte (`tests/apple/layout.cpp`). |
| **Object Size Audit** | **38 Apple classes** | `sizeof(...)` for every mirrored class matches the KernelCollection `OSMetaClass` allocation size (`tests/apple/objects.cpp`). |
| **Pure-Virtual Request Sets** | **12 / 199 / 63** | All Controller, Infra, and AWDL pure-virtual IOCTL dispatch tables align cleanly with Tahoe's dispatch switch. |
| **Borrowed Virtual-Dispatch Audit** | **12 borrowed instance calls** | Inspects both compiled LLVM IR and final Mach-O relocations to guarantee **0 accidental direct calls** into KernelCollection virtual methods. |

### Two Critical ABI Pitfalls Uncovered During Development

1. **Borrowed objects MUST dispatch virtually (`_panic` traps in base classes)**:
   - Methods on system-allocated borrowed objects — notably `IO80211BufferPool::getBuffer()` and `IO80211Buffer` (`returnBuffer`, `setLength`, `getCapacity`, `getBytesNoCopy`), as well as command-gate, PostOffice, Skywalk, `CCPipe`, and AWDL helpers — are implemented in derived Apple classes, while the base class implementation invokes `_panic()` unconditionally.
   - If a clean-room header forgets `virtual`, Clang emits a direct call to the base-class symbol instead of an indirect vtable call, triggering a fatal panic at runtime. WhateverAir's branch audit (`check_branches`) catches any such regression statically at build time.
2. **Return-type width matters (`IOReturn` vs. `bool`)**:
   - Functions such as `isCommandProhibited` return a 32-bit `IOReturn`, not an 8-bit `bool`. Declaring the wrong return type corrupts register interpretation across the C++ ABI boundary.

---

## 3. Object Lifecycle, Registration & Concurrency

```mermaid
flowchart LR
    PCI["IOPCIDevice"] --> CTRL["IO80211Controller\n(native.cpp)"]
    CTRL --> CC["CoreCapture\nCCPipe / FaultReporter"]
    CTRL --> PO["PostOffice / Glue / WCL\n(CommandGate serialized)"]
    CTRL --> INFRA["IO80211InfraInterface\n(enX · Skywalk + BSD ifnet)"]
    CTRL -->|SET VIRTUAL_IF_CREATE role 6| AWDL["IO80211AWDLInterface\n(awdl0 · PeerManager + P2PDataPath)"]
```

- **Startup & Registration**: `IO80211Controller` initializes hardware via `wifi/bridge/`, publishes permanent hardware MAC and capabilities, creates `PostOffice` / `CoreCapture` plumbing, and attaches `IO80211InfraInterface` paired with its `IOSkywalkNetworkInterface` and BSD `ifnet` (`RegistrationInfo`).
- **Command-Gate Discipline**: All Apple-borrowed pointers (`IO80211Peer *`, `IO80211BufferPool *`, `IO80211Buffer *`, interface pointers) are accessed strictly under the system workloop/command gate and never retained across asynchronous callbacks.
- **Role 6 Dynamic Virtual Interface**: When `airportd` requests `setVIRTUAL_IF_CREATE` for role `6` (`APPLE80211_VIF_AWDL`), the controller attaches `IO80211AWDLInterface` (`awdl0`) sharing the same underlying radio arbiter (`wifi/core/arbiter.rs`).

---

## 4. Implemented Tahoe IOCTL & Event Surface

### A. Controller-Level Entry Points (`WhateverAirController`, `native.cpp`)

| Category | Implemented Handlers | Notes |
| --- | --- | --- |
| **Identity & Capabilities** | `getDRIVER_VERSION`, `getHARDWARE_VERSION`, `getCARD_CAPABILITIES` (`GET 12`) | `GET 12` advertises WPA2/AES-CCM, dual-band/HE, and **bit 47 (`APPLE80211_CAP_HOST_LOCALE`)**. |
| **Power & Regulatory** | `getPOWER`, `setPOWER`, `getCOUNTRY_CODE` (`GET 51`), `setCOUNTRY_CODE` (`SET 51`) | Radio power events post `APPLE80211_M_POWER_CHANGED` (`1`); async country switches publish `GET 51` and Event `11` after hardware completion. (`setGET_DEBUG_INFO` returns `kIOReturnUnsupported`.) |

### B. Primary Station (`WhateverAirInfra`, `native.cpp` & `station_methods.inc`)

| Category | Implemented Handlers | Behavior |
| --- | --- | --- |
| **Identity, Channels & Scan** | `getOP_MODE`, `getHW_ADDR`, `getSUPPORTED_CHANNELS`, `getHW_SUPPORTED_CHANNELS`, `getCHANNELS_INFO`, `getWCL_CHANNELS_INFO`, `setWCL_SCAN_REQ` (`SET 441`), `setWCL_SCAN_ABORT`, `setVIRTUAL_IF_CREATE` | Reports station mode and permanent MAC, dynamically reflects the active regulatory domain (world `"00"` encoded as `"XZ"` on Tahoe wire), drives the 4-state scan FSM (`201`/`237` completion notifications), and creates `awdl0` on role `6`. |
| **Association & Lifecycle** | `setWCL_ASSOCIATE`, `setWCL_JOIN_ABORT`, `setWCL_LEAVE_NETWORK`, `setINFRA_ENUMERATED`, `setWCL_LINK_UP_DONE`, `setMacAddress`, `setPRIVATE_MAC`, `setWCL_ARP_MODE`, `setLQM` | Full join/leave, Private Wi-Fi Address switching, scan privacy, ARP keepalive, and link state transitions. |
| **Roaming & QoS** | `setWCL_ROAM_PROFILE_CONFIG` (`SET 430`), `setWCL_REASSOC` (`SET 426`), `setWCL_SET_ROAM_LOCK` (`SET 428`), `setBSS_BLACKLIST` (`SET 372`), `getWCL_FW_HOT_CHANNELS`, `setWCL_QOS_PARAMS`, `setWCL_UPDATE_FAST_LANE` (`SET 502`), `setWCL_LIMITED_AGGREGATION`, `setWCL_REAL_TIME_MODE`, `setWCL_SET_SCAN_HOME_AWAY_TIME` | Complete Tahoe multi-AP roam pipeline and FastLane Skywalk synchronization. |
| **Link Telemetry & PHY** | `getCHANNEL`, `getCOUNTRY_CHANNELS` (`GET 237`), `getRSSI`, `getRATE` (`GET 8`), `getMCS` (`GET 55`), `getGUARD_INTERVAL` (`GET 57`), `getMCS_VHT` (`GET 195`), `getNSS` (`GET 353`), `getHT_CAPABILITY`, `getVHT_CAPABILITY`, `getHE_CAPABILITY`, `getBEACON_INFO`, `getWCL_BSS_INFO` (`GET 433`), `getWCL_EXTENDED_BSS_INFO` (`GET 460`), `getWCL_TRAFFIC_COUNTERS`, `getWCL_LOW_LATENCY_INFO` | Reports real per-connection TX telemetry, per-query country channel lookup (`GET 237`), and exact BSS/PHY capabilities. |
| **Power Management** | `getPOWERSAVE`, `setPOWERSAVE`, `setPM_MODE` | Follows macOS dynamic power-save policy and sleep/wake recovery. |

### C. AWDL Interface (`IO80211AWDLInterface`)

Implements **19 GET** and **20 SET** handlers: read-only `1, 4, 9, 13, 130` (with conditional `GET 4`/`9`), write-only `125, 143, 149, 151, 225, 229`, and bidirectional `116, 117, 118, 122, 126, 129, 132, 134, 135, 136, 155, 205, 208, 213` (`208`/`213` store and return cached values without altering on-air TX mode/rate). See [`AWDL.md`](AWDL.md) for the full breakdown.

### D. Deliberate `kIOReturnUnsupported` Discipline

Apple's own `AppleBCMWLANCoreMac` leaves 32+ dispatch slots returning `kIOReturnUnsupported`. WhateverAir follows the same strict rule: **never return fake success for unimplemented features.**

- Legacy roaming profiles (`429`/`431`), WNM (`437`), background scan offload (`476`/`477`), UL OFDMA (`461`), hardware coexistence power caps (`255`/`259`), `llw0` companion creation (`293`/`414`), and unbacked statistics remain `Unsupported` until backed by real protocol and hardware code.
- `GET 12` capability bits are never inflated to "unlock" features that are not genuinely implemented.

---

## 5. Five Verified End-to-End System State Machines

### Flow 1: Host-Driven 183-Country Dynamic Regulatory Domain

```mermaid
sequenceDiagram
    participant AD as airportd / WiFiPolicy
    participant FE as Tahoe Frontend
    participant HW as Hardware Backend

    AD->>FE: GET 12 (Capabilities)
    FE-->>AD: bit 47 (HOST_LOCALE) = 1
    Note over AD: Instantiates WiFiLocaleManagerUser
    AD->>FE: GET 51 (Country Code)
    FE-->>AD: "XZ" (world domain "00" on HW)
    AD->>FE: SET 51 ("CN" / "US" / ...)
    FE-->>AD: Queue async region switch & return kIOReturnSuccess
    FE->>HW: Program regdb domain & TX power table
    HW-->>FE: Domain & power applied
    FE->>FE: Publish new GET 51 snapshot
    FE-->>AD: Post Event 11 (COUNTRY_CODE_CHANGED) on enX & awdl0
```

Key verified facts from `25G332`:
1. Without zero-based **bit 47** (`byte +9 & 0x80`) in `GET 12`, `airportd` never creates `WiFiLocaleManagerUser` and never pushes country updates.
2. `airportd`'s `getDeviceCountryCode` recognizes `XZ`, `X0`, `X2`, `X3` as undetermined — **not `"00"`**. WhateverAir runs the radio in world domain `"00"` at cold boot while encoding `"00"` as `"XZ"` on Tahoe's `GET 51` and channel-list wire responses.
3. `SET 51` (`station_endpoint.hpp`) validates the target code, queues the asynchronous switch, and returns `kIOReturnSuccess` immediately (or `kIOReturnBusy` if a scan/roam or conflicting change is in flight). `GET 51` keeps returning the previous snapshot during handoff and publishes the new country code alongside Event `11` on both interfaces **only after** hardware programming completes. Separately, `GET 237` (`getCOUNTRY_CHANNELS`) queries channels directly from the embedded 183-country `regdb` table for whatever country code the caller passes.

### Flow 2: Multi-AP Seamless Roaming & FastLane Handoff

```mermaid
sequenceDiagram
    participant WCL as WCL / airportd
    participant FE as Tahoe Frontend
    participant CORE as Bridge + Radio

    WCL->>FE: SET 430 (572 B: 3×184 B band profiles)
    WCL->>FE: SET 426 (188 B: chanspecs, 7 BSSIDs, prune RSSI)
    FE->>CORE: Drain TX_FREE → 802.11 Reassoc (0x20/0x30) + reuse session PMK
    Note over CORE: Preserves BSD link; falls back to original AP if target fails
    CORE-->>FE: Reassociated on target AP
    WCL->>FE: GET 433 → GET 460 → SET 454 → SET 502 (FastLane)
    FE->>FE: IOSkywalkNetworkInterface::setFastlaneCapable(p[0])
    FE-->>WCL: Post Event 80 (168 B Roam Complete)
```

Key verified facts:
- `SET 430` packs 3 bands × 184 B (up to 3 brackets terminated by `trigger == 0`); bands without 2.4/5 GHz coverage are skipped.
- Reassociation reuses the active connection's 32-byte WPA2 PMK (zeroed on disconnect), keeps the BSD interface link up, rejects back to normal association if the target rejects `0x20`, and automatically falls back to the original AP if the target fails.
- On `SET 502`, the frontend forwards `p[0]` directly to `IOSkywalkNetworkInterface::setFastlaneCapable(bool)` (exported by `IOSkywalkFamily`), preventing FastLane APs from stalling `454 → 502 → Event 80` settlement or leaving subsequent `SET 426` calls stuck in `Busy`.

### Flow 3: Permanent MAC, Private Wi-Fi Address & Scan Privacy

- macOS caches the hardware's permanent MAC after firmware-ready notification. When the user toggles **Private Wi-Fi Address** off, the system reverts via `setMacAddress` using that cached permanent address — the driver must report the real permanent MAC accurately before link bring-up.
- During unassociated scanning, `SET 238` / scan privacy configures randomized probe addresses without corrupting the station's permanent or active link address.
- Internal roam scans preempted by an external host scan request (`SET 441` / `setWCL_SCAN_REQ`) clean up without leaking spurious `201`/`237` completion events.

### Flow 4: Honest Per-Connection TX Rate, MCS & NSS Telemetry

- `GET 8` (rate), `GET 55` (MCS), `GET 57` (guard interval), `GET 195` (VHT MCS), and `GET 353` (NSS) read strictly from the **current connection's most recent valid TX completion sample**, with no arbitrary 2-second expiry that breaks idle links.
- Before the first valid TX sample arrives on a new AP (or after roaming/reconnecting), these queries return `kIOReturnNotReady` rather than carrying over a previous AP's rate, faking negotiated capability streams as current TX NSS, or stuffing 802.11ax (HE) values into VHT fields.

### Flow 5: Sleep / Wake & Dynamic Power Management

- System power-save policy (`SET 43` / `SET 20` / `setPM_MODE`) is followed dynamically without hardcoded overrides.
- On wake, the frontend and bridge coordinate link teardown/re-enumeration, AWDL sleep reset (`DiscoverySettings::sleep()`), and hardware re-initialization cleanly.

---

## 6. Reusing `sdk/tahoe/` in Other Drivers

1. Copy `sdk/tahoe/` and `sdk/LICENSE` into your repository.
2. Include `sdk/tahoe/` **only** inside your macOS 26 OS-adapter layer — keep protocol logic and chipset backends strictly free of Apple types.
3. Re-run vtable, object-size, and branch-dispatch audits (`tools/apple/`) whenever targeting a new major macOS release (e.g., macOS 27).
