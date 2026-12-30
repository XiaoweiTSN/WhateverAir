# AWDL & Continuity Architecture

<p><strong>English</strong> | <a href="AWDL.zh-CN.md">简体中文</a></p>

**AWDL (Apple Wireless Direct Link)** is Apple's proprietary peer-to-peer Wi-Fi protocol powering AirDrop and working alongside Bluetooth Low Energy (BLE) to drive macOS Continuity features.

One of WhateverAir's core architectural goals is keeping AWDL **entirely in the shared vendor-neutral layers** so that MediaTek, Intel, and Realtek backends inherit the same verified discovery engine, channel arbiter, and 80 MHz direct data path instead of re-implementing AWDL per chipset.

---

## 1. Layer Breakdown

```mermaid
flowchart TB
    PROTO["wifi/protocols/awdl (Rust no_std)\nPSF/MIF Action Frames · TLV Codecs · Direct Data Encapsulation"]
    CORE["wifi/core (Rust no_std)\nRadio Arbiter · Off-Channel Excursion · Link & Scan Coordination"]
    BRIDGE["wifi/bridge (C++17)\nPeer Table · Visit Scheduler · Discovery Work · Direct Block Ack"]
    FE["wifi/frontends/apple/tahoe\nIO80211AWDLInterface · PeerManager · P2PDataPath · Skywalk Direct Rings"]
    VEN["wifi/vendors/<vendor>/ (Minimal Chip Surface)\nOMAC Peer Slots · Off-Channel Tuning · HW RX Timestamps · Direct TX/RX"]

    PROTO --> CORE --> BRIDGE --> FE
    BRIDGE --> VEN
```

| Layer | Key Files | Responsibility |
| --- | --- | --- |
| **Wire Protocol** | `wifi/protocols/awdl/{discovery,data,record,sequence_probe}.rs` | Pure `no_std` Rust encoders/decoders for PSF/MIF Action Frames, AWDL TLVs, election/sync fields, and 802.11 AWDL IPv6 direct data encapsulation. |
| **Radio Arbitration** | `wifi/core/{arbiter,excursion}.rs` | Single-radio time slicing coordinating infrastructure home channel traffic, background scans, and AWDL social/direct channel visits. |
| **Shared Bridge** | `wifi/bridge/{discovery_work.cpp,visit.cpp,direct_aggregation.cpp,direct_ba.hpp,peers.hpp}` | Vendor-neutral peer cache, visit scheduling, sequence following, and direct TX/RX Block Ack aggregation. |
| **Tahoe Frontend** | `wifi/frontends/apple/tahoe/{discovery.cpp,proximity*.inc,direct*.inc}` | Native `IO80211AWDLInterface` (`awdl0`), `IO80211PeerManager`, `IO80211P2PDataPathManager`, Skywalk direct packet rings, and Tahoe AWDL IOCTLs. |
| **Vendor Backend** | `wifi/vendors/<vendor>/` | Minimal hardware primitives: virtual peer WCID/OMAC table entries, off-channel excursions, hardware RX timestamps, and direct TX/RX submission. |

---

## 2. Implemented Tahoe AWDL IOCTLs (`discovery.cpp`, `proximity_native.inc`)

Of the 63 role-6 dispatch slots (`27 GET + 36 SET`), WhateverAir implements **19 GET** and **20 SET** handlers matching `25G332` caller struct sizes (avoiding legacy `sizeof` truncations on `116`, `126`, and `135`):

| Group | Direction & IOCTL IDs | Verified Behavior on `25G332` |
| --- | --- | --- |
| **Role, State & Active Link** | **Read-only (`GET`)**: `1`, `4`, `9`, `13`, `130` | `GET 1` (`"awdl"`, 40 B), `GET 13` (`RUN = 4`), and `GET 130` (peer cache max size) report role state independently of infrastructure or sync switch `117`; `GET 4` (active channel/width) and `GET 9` (AWDL BSSID) return conditionally when active/configured (`kIOReturnNotReady` otherwise). |
| **Sync & Timing** | **Bidirectional (`GET`/`SET`)**: `116`, `117`, `118`, `132`, `134`, `136`, `205` · **Write-only (`SET`)**: `125` | Controls AW/period/extension/interval (`116`), sync enable (`117`), extension state machine (`118`), AWDL BSSID (`SET 125`), primary/secondary master channels (`132`/`205`), sync state (`134`), and presence mode (`136`). |
| **Channel Sequence** | **Bidirectional (`GET`/`SET`)**: `129` | Encodes 20/40/80 MHz slots using IEEE 802.11 Annex E global operating classes (`81`, `115–117`, `124–128`), validating each channel against the active regulatory map. Control plane defines up to 32 entries, while executable scheduling and announcements support 16 slots; requests with `count > 16` are cleanly rejected (`kIOReturnBadArgument`) while **preserving the previously active schedule**. |
| **Election & Master Handover** | **Bidirectional (`GET`/`SET`)**: `122`, `126`, `135`, `155` · **Write-only (`SET`)**: `229` | Stores election ID, metric, RSSI thresholds, and election parameters. `SET 229` (`programChipWithNewMaster`, 44 B) reads the direct parent MAC at `+0x26` without retaining borrowed pointers or disturbing active TX. |
| **Peer Cache** | **Write-only (`SET`)**: `143` | 464-byte peer add / update / delete path updating the vendor-neutral peer table and direct BA state. |
| **Templates, OOB & Cached Parameters** | **Write-only (`SET`)**: `149`, `151`, `225` · **Bidirectional (`GET`/`SET`)**: `208`, `213` | Manages Periodic Synchronization Frame (`SET 151`), one-shot / unicast OOB MIF (`SET 149`), and automatic OOB (`SET 225`). `208` (AF TX mode) and `213` (min rate) are currently stored and returned on read-back only and do not alter on-air TX rate selection. |

### Verified `25G332` PSF Refresh Sequence

When macOS refreshes the AWDL synchronization state (`setAwdlSyncState`), `25G332` issues the exact sequence:

```text
SET 151 (new PSF) → SET 117 (0: pause) → SET 134 (sync state) → SET 155 (election params) → SET 117 (1: resume)
```

`DiscoverySettings::advanceRefresh()` tracks this state machine so that the newly written PSF survives the `117(0)` pause while stale one-shot (`149`) and periodic (`225`) templates expire cleanly.

---

## 3. Single-Radio Multi-Channel Coexistence & Direct Data Path

Maintaining an active **5 GHz 80 MHz infrastructure link** simultaneously with **AWDL discovery (channels 6, 44, 149) and 80 MHz direct AirDrop transfers** on a single-radio chipset requires strict choreography:

1. **Pre-excursion protection**: `wifi/core/arbiter.rs` arbitrates when the radio may leave the infrastructure home channel for an AWDL availability window, and the target/radio layer (`wifi/targets/mediatek/machine.cpp`) executes `Null-Data PM=1` protection and `TX_FREE` draining so AP frames are buffered rather than lost.
2. **Hardware timestamp alignment with bounded arrival fallback**: Incoming PSF/MIF frames map MT7922 hardware RX counter ticks onto host time (`wifi/vendors/mediatek/mt792x/rx_clock.hpp`, `RxMoment::Mapped`) so peer AW clocks and 16-slot channel sequences stay synchronized across hops; when a frame lacks a hardware timestamp or the clock is re-anchoring, the bridge falls back cleanly to dequeue/arrival timing (`RxMoment::Arrival`, `wifi/bridge/discovery_work.cpp`).
3. **80 MHz Direct Data & Block Ack**: Once peers agree on a direct channel (e.g., channel 44 or 149 at 80 MHz), `IO80211P2PDataPathManager` and Skywalk direct rings pass IPv6 payloads through `wifi/bridge/direct_aggregation.cpp`, negotiating direct ADDBA/Block Ack sessions per peer (`wifi/bridge/direct_ba.hpp`) while preserving home Wi-Fi connectivity between windows.
4. **Borrowed-object safety**: All `IO80211Peer`, `IO80211BufferPool`, and `IO80211Buffer` calls dispatch virtually inside the system command gate (see [APPLE-INTERFACES.md](APPLE-INTERFACES.md)).

---

## 4. Feature & Multi-Vendor Progress Matrix

> Legend: `✅ Implemented & Verified` · `🟡 Implemented / Partial (Needs More Testing)` · `🧭 Planned` · `⏳ Awaiting Vendor Backend`

| Capability | Shared Public Layer | MediaTek (MT7922) | Intel (Stage 1) | Realtek (Stage 2) | Notes |
| --- | :---: | :---: | :---: | :---: | --- |
| Native `awdl0` Registration (`IO80211AWDLInterface`) | ✅ | ✅ | ⏳ | ⏳ | Native Tahoe `PeerManager` + `P2PDataPathManager` |
| Role & State Queries (`GET 1` / `GET 13`) | ✅ | ✅ | ⏳ | ⏳ | Reports logical role `awdl` and `RUN` state |
| PSF / MIF Discovery & Sequence Following | ✅ | ✅ | ⏳ | ⏳ | Replayed against 4,893+ iOS 26.x / `owly` announcements |
| Multi-Channel Coexistence (Home 5 GHz + AWDL 6/44/149) | ✅ | ✅ | ⏳ | ⏳ | Home Wi-Fi stays online during AirDrop |
| Direct IPv6 Data Path (80 MHz + Direct Block Ack) | ✅ | ✅ | ⏳ | ⏳ | Replayed against 4,424 data frames + live MT7922 tests |
| Bidirectional AirDrop (Mac ↔ iPhone) | ✅ | ✅ | ⏳ | ⏳ | Verified both directions over live 5 GHz Wi-Fi |
| Handoff & Universal Clipboard | ✅ | ✅ | ⏳ | ⏳ | Paired with `WhateverBT` BLE advertising |
| AirPlay | 🟡 | 🟡 | ⏳ | ⏳ | Core path present; community testing welcome |
| Instant Hotspot | 🧭 | 🧭 | ⏳ | ⏳ | Needs additional BLE IRK / local-key coordination |
| Continuity Camera (`llw0`) | 🧭 | 🧭 | ⏳ | ⏳ | Needs `llw0` companion interface (`SET 293` / `SET 414`) |
| Sidecar & Universal Control | 🧭 | 🧭 | ⏳ | ⏳ | Needs `llw0` + low-latency state chain (`164 → Event 208 → 427`) |
| Apple Watch Unlock | 🧭 | 🧭 | ⏳ | ⏳ | Needs secure ranging / FTM timing research |

### Next-Phase Continuity Interface Research Boundaries

Our `25G332` audit identified the exact Apple interfaces required for the next tier of Continuity features (currently kept `Unsupported` so nothing is faked):
- **`llw0` Companion Interface**: `SET 293` creates and pairs the low-latency `llw` virtual interface; `SET 414` programs `slot_bss`.
- **Low-Latency Traffic Coordination**: AWDL `SET 164` → system Event `208` → Infrastructure `GET 427` low-latency state reporting (currently returning zero until `llw0` is implemented).
- **AWDL Secondary Capabilities (`341`)**: Capability bits `0/1/3/4` map to additional features (`342`/`338`/`432`/`418`) and remain clear until implemented.

---

## 5. Bluetooth Synergy & Offline Verification

- **BLE → AWDL Wakeup**: macOS Continuity begins over BLE advertisements before waking `awdl0`. See [`BLUETOOTH.md`](BLUETOOTH.md) for how `WhateverBT` guarantees extended LE advertising initialization without `boot-args` and repairs MediaTek `0x2036 → 0x2035 → 0x2039` advertising-set ordering.
- **Offline Replay Suite (`python3 build.py test`)**: Replays pinned `awdl-frame-parser` TLV vectors, `owly` iOS 26.x captures (4,893 announcements / 4,424 data frames), and sanitized multi-peer traces under ASan/UBSan and TSan.
