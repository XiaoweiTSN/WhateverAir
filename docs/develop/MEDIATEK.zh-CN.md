# MediaTek MT7922 硬件工程实战与离线验证体系

<p><a href="MEDIATEK.md">English</a> | <strong>简体中文</strong></p>

`wifi/vendors/mediatek/mt792x/` 是 WhateverAir 的首个参考硬件后端，直接对齐上游 Linux **`mt76`**（`mt7921` / `mt792x`），为 **MediaTek MT7922 / AMD RZ616**（Connac2）实现厂商无关的 `wifi/bridge/` 无线电契约。

本文复盘 MT7922 后端中攻克的最硬核工程问题——尤其是**热重启遗留 DMA 接管**、**Wi-Fi 6 / HE80 高吞吐数据通路**以及**三方独立状态的离线仿真与变异验证体系**，供后续 MT7921 / MT7920 / MT7925 以及 Intel（`iwlwifi`）、Realtek（`rtw89`）后端直接参考。

---

## 1. 对齐上游 Linux 与严格厂商隔离

- 上游 Linux 寄存器定义（`mt7921/regs.h`）经固定版本校验拉取（`tools/vendors/mediatek/mt76.py`），**仅允许**在 `wifi/vendors/mediatek/mt792x/registers.hpp` 中引入。
- `tools/core/layers.py` 在每次构建与 CI 中机械校验：任何 MediaTek 寄存器偏移、WCID 布局或 MCU 命令号都不得渗入 `wifi/bridge/`、`wifi/core/`、`wifi/protocols/`、`wifi/frontends/` 或 `bt/`。
- 受支持的 PCI 设备号（`14c3:7922`、`14c3:0616`、`0b48:7922`）除在匹配阶段校验外，还在执行任何 DMA 或固件操作前读取芯片硬件身份与修订寄存器（`revision == 0x10`）。

---

## 2. 冷启动与热重启遗留 DMA 接管（`attach.cpp`、`boot.cpp`）

在双系统或多系统热重启场景（macOS ↔ Windows / Linux）中，主板常常保持 PCIe 槽供电不断，导致网卡以“半运行遗留状态”进入 macOS：

| 启动场景 | PCI 总线主控 | LPCTL 归属（`owner`） | 固件状态（`fwState`） | WFDMA 标志（`dmaFlags`） |
| --- | :---: | :---: | :---: | :---: |
| **冷启动** | 关闭（`0`） | 固件侧（`1`） | ROM 就绪（`1`） | 空闲（`0`） |
| **热重启实测状态** | 关闭（`0`） | 宿主侧（`2`） | N9 运行中（`3`） | `0x5`（TX/RX\_EN 置位，BUSY 全零） |

如果驱动在复位前机械要求 `dmaFlags == 0`，热重启时就会直接因 `dma-active` 中止，只能断电冷启动恢复。

### 对齐 Linux `mt76` 的安全接管序列

参照 Linux `drivers/net/wireless/mediatek/mt76/mt7921/pci.c`，WhateverAir 在**全程保持 PCI 总线主控关闭**的前提下，分步完成接管与复位：

```mermaid
flowchart TD
    A["打开 PCIe BAR0（保持总线主控关闭）"] --> B["获取 LPCTL 宿主归属并采样 fwState / dmaFlags"]
    B --> C{"是否为首次常驻 Attach\n且总线主控关闭？"}
    C -->|否且 DMA 非零| FAIL["直接拒绝（dma-active / cold-baseline）"]
    C -->|是| D["复核芯片身份与修订版 0x10\n若原属宿主则执行 cycleOwner 先还后取"]
    D --> E["执行 WFSYS 复位（resetRadio）\n拉低 → 50 ms → 释放 → 轮询 initDone"]
    E --> F["确认复位后进入 ROM（confirmResetRom）\n连续两次有效 ROM 读数且 IO 排空"]
    F --> G["主动停止遗留 WFDMA（stopped）\n清 TX/RX_EN → 100 ms 内轮询真实 EN+BUSY 归零"]
    G --> H["复位 DMA 逻辑（resetDma）并配置 Prefetch 与收发环"]
    H --> I["核对队列后开启 PCI 总线主控与 MSI → 下载 Patch/RAM 固件"]
```

关键安全红线：
1. **绝不做无条件放行**：若进入时 PCI 总线主控已经打开，或属于 `AfterReset` / 只读探测路径，或真实 `BUSY` 位无法消退，或 `confirmResetRom()` 未读到连续两次有效 ROM 状态，一律拒绝继续。
2. **失败回滚与隔离保护（`Claim::finish()`）**：任一步骤失败时，严格按逆序恢复 L1 地址窗口、归还 LPCTL 归属、解除 BAR0 映射并核对原始 PCI 命令字；若无法确认中断关闭或 DMA 停机，则将设备标记为隔离状态，防止半初始化硬件被错误复用。

---

## 3. Wi-Fi 6 / HE80 高吞吐数据通路

旧式移植架构的吞吐瓶颈通常源于软件加解密、单帧阻塞、Block Ack 协商残缺与锁争用。MT7922 后端从零面向硬件卸载设计：

### A. WFDMA 收发环与 Prefetch 布局（`boot_rings.cpp`、`boot.cpp`）
- **RX 队列**：为 RX 环 `0、2、3、4、5` 配置 Prefetch 偏移（跳过未使用的 `RX1`），严格保持 0x40 步进。
- **TX 队列**：配置数据 TX 环 `0–6` 以及 MCU 命令/固件环 `16`、`17`（`0x03400004` / `0x03800004`），清中断延迟并核对 DMA 选项后才使能中断。

### B. Connac2 `STA_REC`、`WTBL` 与硬件 Block Ack（`wcid.hpp`、`ba.hpp`、`station.cpp`）
- **WCID 管理**：为主站点保留经核验的 8 位单播/组播 WCID 槽位，并为 AWDL 直连对端独立分配表项（`direct_table.inc`）。
- **Connac2 双表 BA 编码（`ba.hpp`）**：分别生成 28 字节 `WTBL_BA` 与 12 字节 `STA_REC_BA` 描述符来启用/撤销 TX（`dir=1`）与 RX（`dir=2`）聚合，与公共层 `wifi/bridge/reorder.hpp` 及 `wifi/bridge/aggregation.cpp` 协作。
- **EDCA 队列直映射（`qos.hpp`）**：将 802.11 WMM ACI 参数直接按 Connac2 MCU `0x1d` 的 `BE、BK、VI、VO` 顺序编码，不沿用 Linux `mac80211` 反转队列的二次交换。

### C. TX 准入、硬件加密与重关联（`transmit.cpp`、`station.cpp`）
- **硬件 AES-CCMP**：单播与组播密钥直接写入 Connac2 密钥表；硬件回传真实发射速率、MCS、保护间隔与 NSS，供 Tahoe 前端准确上报。
- **管理帧与重关联准入**：`transmit.cpp` 校验管理帧子型（含用于多 AP 漫游的 `0x20` 重关联请求），并跟踪在途帧直至 `TX_FREE` 排空。
- **无残留切换（`station.cpp`）**：切换 AP 或信道带宽时统一走 `clear → prepare → bind` 流程，彻底重设 BA、密钥、WCID 映射、BSS 与带宽，并与 `wifi/core/arbiter.rs` 配合支撑单射频主网、扫描与 AWDL 80 MHz 直连并发。

---

## 4. 三方独立状态的离线仿真与变异验证体系

实机内核排障周期长且风险高。WhateverAir 通过四层离线验证把绝大多数协议、并发、ABI 与热重启缺陷拦截在上机之前：

1. **三方状态严格解耦**：模拟 macOS（`WCL` / `airportd`）、被测驱动与模拟 MT7922 硬件/固件各自独立维护状态；模拟系统只能通过真实 IOCTL 返回值与事件通知获取数据，绝不偷读驱动内部状态构造预期。
2. **双后端同步回归**：所有高层集成场景同时在纯软件无线电后端与 MT7922 硬件/WFDMA/MCU 仿真器上，以 `RELEASE` 和 `DEBUG` 双配置完整运行。
3. **真实外部对端与语料**：
   - **WPA2-Personal**：直接对接固定版本真实 **`hostap`** 完成四次握手、密钥安装与多 AP 漫游互操作（`tests/wifi/protocols/rsn/`）。
   - **AWDL**：回放固定版本 `awdl-frame-parser` 向量与 `owly` iOS 26.x 实采样本（4,893 条公告与 4,424 帧数据）。
   - **监管域**：将全部 183 国的 C++ 压缩表还原结果逐国与 `wireless-regdb` 原始规则核对。
4. **消毒器与变异验证**：
   - 每次 `python3 build.py test` 都会自动在 **ASan / UBSan** 与 **TSan** 下运行 Wi-Fi 双后端仿真与蓝牙补丁核心/过滤器测试，并运行 **68/68 项蓝牙自动变异用例**（`tests/bt/vendors/mediatek/mutate.py`，未开消毒器）。
   - 在开发热重启接管、漫游交接、动态国家码与 Tahoe IOCTL 修复期间，还针对性做过专项 Wi-Fi 变异反例验证（如故意漏发 Event `11`、跳过 `SET 502` 确认、沿用旧速率或绕过 `stopped()` 排空）以证实测试能抓出回归；这类 Wi-Fi 专项变异属于开发期验收手段，不随常规 `build.py test` 重复执行。

> **诚实边界**：离线测试可以证明状态机正确性、内存安全、ABI 布局与协议一致性，但**真实 MMIO、DMA、中断、射频、固件与实机系统行为永远必须通过物理机单独验证**。

---

## 5. 给 Intel（`iwlwifi`）与 Realtek（`rtw89`）后端的参考清单

接入 Stage 1（Intel）或 Stage 2（Realtek）后端时，可直接按 MT7922 的结构推进：
1. 在 `upstream/vendors/<vendor>/` 中以固定提交与 SHA-256 锁定 Linux 参考头文件与可再分发固件。
2. 在 `wifi/vendors/<vendor>/<family>/` 中实现 `wifi/bridge/radio.hpp` 与 `wifi/platform/` 契约：冷/热启动接管、固件下载、收发环与中断、站点 `clear → prepare → bind`、收发与 `TX_FREE`、离信道游走及硬件 RX 时间戳。
3. 在 `wifi/targets/<vendor>/` 组装对应厂商 kext，并在 `tests/wifi/vendors/<vendor>/` 中跑通公共 `tests/wifi/contract/` 契约测试与本厂商仿真/变异用例。
