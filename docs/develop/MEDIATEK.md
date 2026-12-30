# MediaTek MT7922 Hardware Engineering & Offline Verification

<p><strong>English</strong> | <a href="MEDIATEK.zh-CN.md">简体中文</a></p>

`wifi/vendors/mediatek/mt792x/` is WhateverAir's reference hardware backend — aligned directly with upstream Linux **`mt76`** (`mt7921` / `mt792x`) and implementing the vendor-neutral `wifi/bridge/` radio contract for **MediaTek MT7922 / AMD RZ616** (Connac2).

This document explains the hardest hardware problems solved in the MT7922 backend — especially **warm-reboot DMA takeover**, **Wi-Fi 6 / HE80 high-throughput data paths**, and our **independent-state offline simulation & mutation testing methodology** — to serve as a concrete blueprint for upcoming MT7921/MT7920/MT7925, Intel (`iwlwifi`), and Realtek (`rtw89`) backends.

---

## 1. Upstream Alignment & Vendor Isolation

- Upstream Linux register definitions (`mt7921/regs.h`) are imported **only** inside `wifi/vendors/mediatek/mt792x/registers.hpp` from pinned public fetches (`tools/vendors/mediatek/mt76.py`).
- `tools/core/layers.py` verifies mechanically that zero MediaTek headers, register offsets, WCID layouts, or MCU opcodes ever leak into `wifi/bridge/`, `wifi/core/`, `wifi/protocols/`, `wifi/frontends/`, or `bt/`.
- Supported PCI identities (`14c3:7922`, `14c3:0616`, `0b48:7922`) are verified both at PCI match time and against live silicon chip/revision registers (`revision == 0x10`) before any DMA or firmware action runs.

---

## 2. Cold Boot vs. Warm-Reboot DMA Takeover (`attach.cpp`, `boot.cpp`)

One of the trickiest real-world PCIe Wi-Fi failure modes on multi-OS machines (macOS ↔ Windows / Linux) is **warm reboot** when the motherboard keeps PCIe slot power alive across resets:

| Boot Path | PCI Bus Master | LPCTL Ownership (`owner`) | Firmware State (`fwState`) | WFDMA Flags (`dmaFlags`) |
| --- | :---: | :---: | :---: | :---: |
| **Cold Boot** | Off (`0`) | Firmware (`1`) | ROM Ready (`1`) | Idle (`0`) |
| **Warm Reboot (Real-World Observed)** | Off (`0`) | Host (`2`) | Running N9 (`3`) | `0x5` (TX/RX\_EN set, BUSY clear) |

A naive driver that refuses any non-zero `dmaFlags` before reset immediately aborts on warm reboot with `dma-active`, leaving the system without Wi-Fi until a full power-off.

### Verified Linux-Aligned Takeover Sequence (`Claim::run`, `Firmware::resetRadio`)

Following Linux `drivers/net/wireless/mediatek/mt76/mt7921/pci.c`, WhateverAir enforces a strict staged handover — with **PCI Bus Mastering kept disabled** until all legacy DMA state is cleared and rings are reprogrammed:

```mermaid
flowchart TD
    A["Open PCIe BAR0 (Bus Master = OFF)"] --> B["Acquire LPCTL Host Ownership & Sample fwState / dmaFlags"]
    B --> C{"Resident Attach with\nBus Master = OFF?"}
    C -->|No + non-zero DMA| FAIL["Reject cleanly (dma-active / cold-baseline)"]
    C -->|Yes| D["Identify Chip & Revision (0x10)\nIf host-owned: cycleOwner() give → take"]
    D --> E["WFSYS Reset (resetRadio)\nAssert → 50 ms → Release → Poll initDone"]
    E --> F["Confirm Stable ROM (confirmResetRom)\nTwo consecutive ROM reads + drained IO"]
    F --> G["Stop Legacy WFDMA (stopped)\nClear TX/RX_EN → Poll real EN+BUSY = 0 (100 ms)"]
    G --> H["Reset DMA Logic (resetDma) & Program Prefetch + Rings"]
    H --> I["Enable PCI Bus Master & MSI → Load Patch/RAM Firmware"]
```

Strict safety invariants enforced by `attach.cpp` and `boot.cpp`:
1. **Never bypass real hardware checks**: If PCI Bus Master is *already* enabled on entry, if `Origin != Attach` (e.g., `AfterReset` or read-only probe), if genuine `BUSY` fails to clear, or if `confirmResetRom()` does not see two consecutive valid ROM reads, takeover is rejected.
2. **Rollback & Quarantine (`Claim::finish()`)**: On any failure, the driver restores the L1 remap window, returns LPCTL ownership to firmware, unmaps BAR0, and verifies the exact PCI command register word. If interrupt teardown or DMA stop cannot be confirmed, the device is **quarantined** rather than left half-initialized for unsafe reuse.

---

## 3. Wi-Fi 6 / HE80 High-Throughput Architecture

Earlier legacy-ported macOS Wi-Fi drivers suffered severe throughput bottlenecks from software crypto, single-frame serialization, broken Block Ack negotiation, and heavy lock contention. WhateverAir's MT7922 backend designs the fast path around hardware offload from day one:

### A. WFDMA Ring & Prefetch Layout (`boot_rings.cpp`, `boot.cpp`)
- **MT7922 RX queues**: Programs prefetch offsets for RX rings `0, 2, 3, 4, 5` (skipping unused `RX1`) with exact 0x40 stride spacing.
- **MT7922 TX queues**: Programs TX rings `0–6` plus MCU command/firmware rings `16` and `17` (`0x03400004` / `0x03800004`), then clears interrupt delay and validates DMA options before arming interrupts.

### B. Connac2 `STA_REC`, `WTBL` & Hardware Block Ack (`wcid.hpp`, `ba.hpp`, `station.cpp`)
- **WCID allocation**: Reserves verified 8-bit unicast/group WCID entries for the infrastructure station while allocating separate dynamic entries for AWDL direct peers (`direct_table.inc`).
- **Distinct Connac2 BA encodings (`ba.hpp`)**: Encodes separate 28-byte `WTBL_BA` and 12-byte `STA_REC_BA` TLV descriptors for TX (`dir=1`) and RX (`dir=2`) Block Ack sessions, paired with the shared `wifi/bridge/reorder.hpp` and `wifi/bridge/aggregation.cpp` state machines.
- **EDCA queue alignment (`qos.hpp`)**: Maps 802.11 WMM ACI parameters directly into Connac2 MCU `0x1d` order (`BE, BK, VI, VO`) without inheriting Linux `mac80211`'s reversed queue swap.

### C. TX Admission, Hardware Crypto & Reassociation (`transmit.cpp`, `station.cpp`)
- **Hardware AES-CCMP**: Pairwise and group keys install directly into Connac2 key tables; per-frame TX descriptors offload encryption and report real per-connection TX rate, MCS, guard interval, and NSS back to Tahoe.
- **Management & Reassociation TXD admission**: `transmit.cpp` validates management frame subtypes — including `0x20` (Reassociation Request) for seamless multi-AP roaming — and tracks every in-flight frame to `TX_FREE` completion.
- **Clean reconfiguration (`station.cpp`)**: Switching APs or bandwidths follows a deterministic `clear → prepare → bind` sequence resetting BA sessions, keys, WCID mappings, BSS parameters, and channel width cleanly.
- **Single-radio coexistence**: Supports fast channel switching and off-channel excursions driven by `wifi/core/arbiter.rs` so 5 GHz 80 MHz infrastructure, background scans, and AWDL 80 MHz direct windows share the radio cleanly.

---

## 4. Offline Simulation & Mutation Testing Methodology

Kernel debugging on live hardware is slow and risky. WhateverAir catches almost every protocol, concurrency, ABI, and hardware-takeover regression **offline** before a binary ever touches EFI:

1. **Three-Way State Separation**: The simulated macOS stack (`WCL` / `airportd`), the driver under test, and the simulated MT7922 hardware/firmware maintain strictly independent state. Simulated macOS only learns values through real IOCTL replies and posted events — never by peeking at driver internals.
2. **Dual-Backend Execution**: Every high-level integration scenario runs against **both** the pure Software radio backend and the MT7922 hardware/WFDMA/MCU simulator in both `RELEASE` and `DEBUG` configurations.
3. **Real External Counterparts**:
   - **WPA2-Personal**: Tests run full 4-way handshakes, key installs, and multi-AP roaming against real pinned **`hostap`** (`tests/wifi/protocols/rsn/`).
   - **AWDL**: Replays pinned `awdl-frame-parser` vectors and `owly` iOS 26.x captures (4,893 announcements / 4,424 data frames).
   - **Regulatory**: Verifies C++ decompression of all 183 countries against `wireless-regdb` rules one-by-one.
4. **Sanitizers & Mutation Verification**:
   - Every `python3 build.py test` runs Wi-Fi dual-backend and Bluetooth patch-core/filter suites under **ASan / UBSan** and **TSan**, plus **68/68 automated Bluetooth mutations** (`tests/bt/vendors/mediatek/mutate.py`, built without sanitizers).
   - During feature development (warm-reboot takeover, roaming handoff, dynamic country code, and Tahoe IOCTL fixes), we additionally ran targeted one-off Wi-Fi mutation checks (e.g., omitting Event `11`, skipping `SET 502` confirmation, retaining stale rates, or bypassing `stopped()` DMA drain) to verify the test suites fail when invariants are broken; those Wi-Fi mutations are historical verification exercises rather than part of routine `build.py test`.

> **Honest Boundary**: Offline checks prove state machines, memory safety, ABI layout, and protocol conformance — **real MMIO, DMA, IRQ, RF, firmware, and live macOS behavior are always confirmed separately on physical hardware.**

---

## 5. Blueprint for Intel (`iwlwifi`) & Realtek (`rtw89`) Backends

Contributors building Stage 1 (Intel) or Stage 2 (Realtek) can mirror the MT7922 structure directly:
1. Pin upstream Linux reference headers and redistributable firmware in `upstream/vendors/<vendor>/`.
2. Implement `wifi/vendors/<vendor>/<family>/` against `wifi/bridge/radio.hpp` & `wifi/platform/` (attach/warm-reboot reset, firmware load, rings/IRQ, station `clear → prepare → bind`, TX/RX + `TX_FREE`, off-channel excursions, hardware RX timestamps).
3. Assemble the vendor kext in `wifi/targets/<vendor>/` and pass the shared `tests/wifi/contract/` suite plus vendor simulator/mutation tests in `tests/wifi/vendors/<vendor>/`.
