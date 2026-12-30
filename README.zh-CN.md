<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="WhateverAir" src="assets/logo-light.svg" width="200">
  </picture>
</p>

<p align="center">
  <em>面向 macOS 原生网络栈的开源多厂商 Wi-Fi、AWDL 与蓝牙驱动框架。</em>
</p>

<p align="center">
  <img alt="macOS 26 Tahoe" src="https://img.shields.io/badge/macOS-26%20Tahoe%20(x86__64)-0F172A?logo=apple&logoColor=white">
  <img alt="License GPL-3.0+" src="https://img.shields.io/badge/driver-GPL--3.0--or--later-16A34A">
  <img alt="SDK BSD-3-Clause" src="https://img.shields.io/badge/sdk%2Ftahoe-BSD--3--Clause-0EA5E9">
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

---

**WhateverAir**（Wi-Fi 与 AWDL）与 **WhateverBT**（蓝牙）是一套从零设计的 macOS 原生无线驱动框架。它不靠把无线网卡伪装成以太网，也不靠 OCLP 回退旧系统驱动，而是直接对接 macOS 26 Tahoe 原生的 `IO80211Family`、`IOSkywalkFamily`、`IO80211AWDL` 与系统蓝牙栈——让 macOS 把第三方网卡真正当作原生无线硬件来驱动，从而让系统原生体验与苹果官方生态应用自然工作。

项目按严格的多厂商分层架构组织，面向 **MediaTek、Intel 与 Realtek** 无线网卡共同演进，各厂商共享同一套公共协议栈、AWDL 与 Apple 系统前端。

## 为什么选择 WhateverAir？

- **从零重写，零历史包袱**：基于 Rust 与现代 C++ 全新设计，芯片后端直接对齐上游 Linux 无线驱动 `mt76` 及后续的 `iwlwifi`、`rtw89`，原生面向 Wi-Fi 6 / HE80、硬件加密与 Block Ack 高吞吐路径，不背负老旧移植栈的性能瓶颈与代码债务。
- **深度对接苹果原生无线接口，官方应用都能用**：直接实现 macOS 26 Tahoe 原生 `IO80211`、`IOSkywalk`、`IO80211AWDL` 以及 `airportd`、`WCL`、`WiFiPolicy`、`countryd` 等大量系统接口，并经 KernelCollection 6 张虚表、2162 个槽位完成 ABI 核验。这让原生 Wi-Fi 菜单、无线诊断、多 AP 漫游、动态国家码、iMessage / FaceTime、查找、AirDrop、Handoff 与通用剪贴板都能自然工作，同时也无需 OCLP 根补丁、无需 HeliPort、零必填 `boot-args`。
- **公共层真正公共，一次维护三家受益**：802.11 协议、WPA2、183 国动态监管域、漫游、**AWDL / Continuity 调度**与 Apple 系统前端全部收敛在公共层，并由机械分层检查守住边界——后续厂商后端开发者只需专注自家芯片，不必重复维护苹果接口与 AWDL。
- **面向未来的清晰扩展边界**：系统前端与核心逻辑彻底解耦，后续适配 **macOS 27** 只需新增前端目录，也天然保留向 UniXNU 等 **ARM64 平台**演进的架构空间。
- **纯净 BSD-3-Clause 系统接口头**：`sdk/tahoe/` 下的 Apple 私有接口纯净声明头独立采用 **BSD-3-Clause** 协议，并配套接口说明文档，方便第三方 macOS 无线开发者直接复用。

### 项目缘起

在此之前，我一直作为贡献者参与 **AirportMtkWlan** 的开发与维护，同时也参与维护过 [nullmoth/nvidia-macos-driver](https://github.com/nullmoth/nvidia-macos-driver) 的 macOS NVIDIA 显卡驱动。在持续给 AirportMtkWlan 修复问题和推进功能迭代的过程中，我越来越清晰地看到：许多反复出现的稳定性故障与扩展难题，本质上都源于早期架构边界不清晰——苹果私有接口、802.11/AWDL 协议逻辑与芯片底层代码缠在一起，牵一发而动全身。

与其在旧骨架上不断打补丁，不如彻底推倒重来，把 **Apple 系统前端、协议/AWDL 公共层、芯片硬件后端** 从第一天起就彻底划清边界，并加上严格的离线回放、状态机测试与机械分层检查。这就是 WhateverAir 诞生的原因——先跑通并打磨好一套真正干净的底座，再让 MediaTek、Intel、Realtek 的开发者都能站在同一套公共层上往前走。

## ⚠️ 上手前必读

> [!WARNING]
> **内核驱动风险提示**：WhateverAir 与 WhateverBT 运行在 macOS 内核态。请务必**先使用备份好的 U 盘 EFI 测试**，切勿直接覆盖你唯一可启动的内置 EFI。项目按“现状”提供，作者不对任何数据丢失或系统故障承担责任。

### 安装前必须彻底移除的不兼容项

启用 WhateverAir / WhateverBT 前，**必须**在 `EFI/OC/Kexts/`、`config.plist` 以及系统中彻底移除以下旧驱动、补丁与遗留参数，否则会导致无法加载、Wi-Fi/蓝牙失效或内核冲突：

- **OCLP（OpenCore Legacy Patcher）“Modern Wireless”根补丁**：本驱动直接工作在 macOS 26 原生无线栈上，必须先用 OCLP 还原无线根补丁，并清理其在 `config.plist` 中注入的 `IOSkywalkFamily` / `IO80211FamilyLegacy` 降级项。
- **旧版第三方 Wi-Fi 驱动**：`AirportItlwm.kext`、`itlwm.kext`（含 `ForbiddenItlwm.kext` 等衍生版）、`AirportBrcmFixup.kext`、`AirportMtkWlan.kext` 以及其他同类无线网卡 kext。
- **旧版第三方蓝牙驱动与补丁**：`IntelBluetoothFirmware.kext`、`IntelBTPatcher.kext`、`BlueToolFixup.kext`，以及 `BrcmPatchRAM`、`BrcmFirmwareData`、`BrcmBluetoothInjector` 等旧蓝牙固件加载或系统补丁 kext；这些组件会与 `WhateverBT` 的 Lilu 钩子及 USB 控制权直接冲突。
- **旧驱动遗留启动参数**：请从 `NVRAM → boot-args` 中移除旧方案遗留的无线与蓝牙参数，例如 `bt_pcie_srs`、`bt-transport-override`、`-btleadv` 等。

### 源码与固件合规说明

- **不内置任何 Apple 专有文件**：仓库不包含 Apple 专有二进制或未授权闭源镜像；上游可再分发固件均在构建时按固定提交与 SHA-256 校验拉取，并在发行包中随附汇总的原厂许可声明 `THIRD-PARTY-NOTICES.txt`。

## 功能与 AWDL 支持进度

实机验证基线：**macOS 26.7.2**（`25G332`，`x86_64`），**MediaTek MT7922**（`14c3:7922`）。下表同时标注**公共层实现状态**与**当前实机状态**；AWDL 协议细节与各厂商详细进度见 [docs/develop/AWDL.zh-CN.md](docs/develop/AWDL.zh-CN.md) / [English](docs/develop/AWDL.md)。

| 类别 | 功能 / 特性 | 公共层 | 实机状态 | 说明 |
| --- | --- | :---: | :---: | --- |
| **Wi-Fi** | 原生 Wi-Fi 6（2.4 / 5 GHz，80 MHz，2×2 MIMO） | ✅ | ✅ | 原生菜单栏与设置、WPA2-Personal / 开放网络、Block Ack 收发聚合 |
| **Wi-Fi** | 多 AP 同名网络漫游 | ✅ | ✅ | 支持系统 `SET 430` / `SET 426` 漫游配置与无缝切换 |
| **Wi-Fi** | 动态国家/地区码（182 个国家/地区与 `00` 世界域） | ✅ | ✅ | 冷启动世界域，按室内规则表生成并保留 DFS / NO-IR 等信道限制，随周边 AP 与系统地区实时切换监管域与功率表 |
| **Wi-Fi** | 冷启动、热重启与休眠唤醒 | ✅ | ✅ | 含热重启遗留 DMA 接管与恢复链路 |
| **AWDL** | `awdl0` 原生发现（PSF / MIF）与双向直连数据 | ✅ | ✅ | 80 MHz 直连与 5 GHz 主网并发共存 |
| **连续互通** | 双向隔空投送（AirDrop） | ✅ | ✅ | Mac ↔ iPhone 双向发送与接收，主网不断线 |
| **连续互通** | 接力（Handoff）、通用剪贴板、iMessage / 查找 | ✅ | ✅ | 走 macOS 原生 Wi-Fi 与蓝牙协同栈 |
| **连续互通** | 隔空播放（AirPlay） | 🟡 | 🟡 | 公共层具备基础，欢迎社区实测反馈 |
| **连续互通** | 即时热点 / 连续互通相机 / 随航 / 通用控制 / Apple Watch 解锁 | 🧭 | 🧭 | 列入后续阶段，需补齐 `llw0`、低延迟队列与 BLE IRK 等链路 |
| **蓝牙** | 原生蓝牙音频与语音通话（16 kHz mSBC） | ✅ | ✅ | 内核固件加载、自动 BAM 映射、A2DP 音频、芯片侧 mSBC 麦克风通话，零启动参数 |

## 硬件支持与路线图

> 状态说明：`✅ 已实机验证` · `🟡 代码已接入，待实机验证` · `🧭 规划中`

| 阶段 | 厂商 / 芯片 | 硬件 ID / 目标范围 | 状态 | 备注 |
| --- | --- | --- | :---: | --- |
| **已支持** | MediaTek **MT7922** / AMD RZ616 | PCI `14c3:7922` · 蓝牙 33 组 USB ID | ✅ 已实机验证 | 主力实测基线：macOS 26.7.2 / 25G332 |
| **已支持** | MediaTek **MT7922** 衍生子型号 | PCI `14c3:0616`、`0b48:7922` · 33 组 USB ID | 🟡 代码已接入，待实机验证 | 欢迎使用 Hardware Report 模板反馈 |
| **Stage 0** | **MediaTek** 同族扩展 & 公共层补强 | MT7921 / MT7920 / MT7925；WPA3（SAE）、802.11r、6 GHz、AWDL 进阶连续互通 | 🧭 下一阶段 | 优先扩展 MediaTek 家族并补强公共层 |
| **Stage 1** | **Intel** Wi-Fi & 蓝牙 | 对齐 Linux `iwlwifi` / `btintel`，覆盖 AX200、AX210、AX211、BE200 等 | 🧭 规划中 | 落位 `wifi/vendors/intel/`、`bt/vendors/intel/` |
| **Stage 2** | **Realtek** Wi-Fi & 蓝牙 | 对齐 Linux `rtw89` / `rtw88` / `btrtl`，覆盖 RTL8852BE、RTL8852CE、RTL8922AE 等 | 🧭 规划中 | 落位 `wifi/vendors/realtek/`、`bt/vendors/realtek/` |
| **Future** | 新系统与新架构 | **macOS 27** 前端适配、**ARM64** 平台扩展 | 🧭 长期规划 | 前端与平台层独立演进 |

完整 33 组蓝牙 USB VID:PID（6 组原生 BAM 与 27 组自动重映射）及各阶段详细拆解见 [docs/ROADMAP.md](docs/ROADMAP.md)。

## 3 步快速安装

1. 前往 [Releases](../../releases) 下载对应厂商最新版本的 **`RELEASE`** 压缩包，例如 `WhateverAir-MediaTek-vX.Y.Z-RELEASE.zip`。日常使用请选 **RELEASE**，排障时再换 **DEBUG**。
2. 将以下驱动放入 U 盘测试 EFI 的 `EFI/OC/Kexts/`，并按 [安装指南](docs/INSTALL.zh-CN.md) 中的 `Kernel → Add` 片段添加到 `config.plist`，其中 **`Lilu.kext` 必须排在 `WhateverBT` 之前**：
   - `Lilu.kext`：需自行下载最新版
   - `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26.kext`
3. **无需添加任何 `boot-args`**，直接从 U 盘 EFI 重启即可。

> **排障逃生开关**：仅保留 `-waoff`（禁用 Wi-Fi）与 `-wbtoff`（禁用蓝牙），用于异常排查，日常无需填写。详细安装、冲突清理与卸载步骤见 [docs/INSTALL.zh-CN.md](docs/INSTALL.zh-CN.md) / [English](docs/INSTALL.md)。

## 遇到问题如何反馈？

如果你遇到无法联网、AirDrop 异常、休眠唤醒故障或新 macOS 26.x 小版本不兼容：

1. 请先阅读 [docs/DEBUGGING.zh-CN.md](docs/DEBUGGING.zh-CN.md) / [English](docs/DEBUGGING.md)，将 `DEBUG` 包中的两个 `-DEBUG.kext` **改名替换**为正式版名称，切勿同时启用两版；
2. 重启复现后运行只读状态采集命令，输出会自动脱敏，不包含密码、SSID、BSSID 或个人标识：
   ```bash
   python3 build.py status
   ```
3. 使用仓库的 **Bug Report** 模板提交 Issue，附上硬件 ID、macOS 版本号与状态输出。如果你手上有标注“待实机验证”的子型号，也非常欢迎通过 **Hardware Report** 模板回报测试结果！

## 架构概览与参与贡献

WhateverAir 将驱动严格划分为 **公共协议/核心层**、**Apple 系统前端** 与 **按厂商隔离的芯片后端**，并由 [tools/core/layers.py](tools/core/layers.py) 在 CI 中机械校验，杜绝跨厂商耦合与公共层污染：

```mermaid
flowchart TD
    SDK["sdk/tahoe（BSD-3-Clause 纯净系统头）"] --> FE["wifi/frontends/apple/tahoe（macOS 26 前端）"]
    PROTO["wifi/protocols（802.11 / WPA2 / AWDL 线协议）"] --> CORE["wifi/core（纯状态机 · Rust）"]
    CORE --> BRIDGE["wifi/bridge（公共无线电与 AWDL 桥接层）"]
    BRIDGE --> FE
    BRIDGE --> PLAT["wifi/platform（OS 抽象与 darwin）"]
    PLAT --> FE
    PLAT --> V_MTK["wifi/vendors/mediatek/mt792x"]
    PLAT --> V_INT["wifi/vendors/intel（Stage 1）"]
    PLAT --> V_RTK["wifi/vendors/realtek（Stage 2）"]
    FE --> T_MTK["wifi/targets/mediatek（WhateverAir-MediaTek.kext）"]
    V_MTK --> T_MTK
```

蓝牙模块采用同样的公共/厂商分离结构：`bt/common/` 仅保留标准 HCI/USB 封装与通用 Lilu 页补丁引擎，`bt/vendors/{mediatek,intel,realtek}/` 各自独立实现芯片固件加载与专属规则。

**非常欢迎新的驱动开发者与社区贡献者加入！**

- 人类开发者请先阅读 **[CONTRIBUTING.md](CONTRIBUTING.md)** 与 **[docs/develop/ARCHITECTURE.md](docs/develop/ARCHITECTURE.md)**；
- 使用 AI 编程工具协作时，请先让工具遵循 **[AGENTS.md](AGENTS.md)** 中的边界与验证规范；
- 想深入研究 macOS 26 私有 Wi-Fi、Skywalk、AWDL 或蓝牙栈接口的开发者，可直接查阅 **[docs/develop/APPLE-INTERFACES.zh-CN.md](docs/develop/APPLE-INTERFACES.zh-CN.md)**、**[docs/develop/AWDL.zh-CN.md](docs/develop/AWDL.zh-CN.md)**、**[docs/develop/BLUETOOTH.zh-CN.md](docs/develop/BLUETOOTH.zh-CN.md)** 与 `sdk/tahoe/`。

## 已知限制

- 当前主要面向 **macOS 26 Tahoe**（`x86_64`）原生无线栈，不兼容 OCLP 的“Modern Wireless”根补丁；
- 当前已支持 WPA2-Personal 与开放网络，**WPA3**（SAE）、**802.11r**（FT）与 **6 GHz** 尚未实装；
- 蓝牙的 `bluetoothd` 早期初始化补丁带有同页字节校验，如遇后续 macOS 26.x 小版本偏移变化会安全跳过而非崩溃，需按新版本核对后补充规则；
- 实机验证目前集中于 **MT7922**（`14c3:7922`）平台基线，其他 OEM 子型号和不同主板/路由器组合仍在收集社区实测反馈。

## 文档索引

### 用户指南（`docs/`）

| 文档 | 内容说明 |
| --- | --- |
| [docs/INSTALL.zh-CN.md](docs/INSTALL.zh-CN.md) / [English](docs/INSTALL.md) | 完整安装、OpenCore 配置、冲突排查与卸载指南 |
| [docs/DEBUGGING.zh-CN.md](docs/DEBUGGING.zh-CN.md) / [English](docs/DEBUGGING.md) | DEBUG 包替换、脱敏诊断采集与提 Bug 规范 |
| [docs/ROADMAP.md](docs/ROADMAP.md) | 分 Stage 路线图、完整 PCI / USB 子型号支持状态表 |

### 开发者深度文档（`docs/develop/`）

| 文档 | 内容说明 |
| --- | --- |
| [docs/develop/APPLE-INTERFACES.zh-CN.md](docs/develop/APPLE-INTERFACES.zh-CN.md) / [English](docs/develop/APPLE-INTERFACES.md) | macOS 26 Tahoe 原生 Wi-Fi / Skywalk / WCL 接口、ABI 审计、已对接 IOCTL 与系统状态机 |
| [docs/develop/AWDL.zh-CN.md](docs/develop/AWDL.zh-CN.md) / [English](docs/develop/AWDL.md) | AWDL 线协议、单射频多信道共存、80 MHz 直连数据面与各厂商进度矩阵 |
| [docs/develop/BLUETOOTH.zh-CN.md](docs/develop/BLUETOOTH.zh-CN.md) / [English](docs/develop/BLUETOOTH.md) | macOS 26 蓝牙栈、零 `boot-args` `bluetoothd` 补丁、BLE / HCI 过滤与 16 kHz mSBC 语音 |
| [docs/develop/MEDIATEK.zh-CN.md](docs/develop/MEDIATEK.zh-CN.md) / [English](docs/develop/MEDIATEK.md) | MT7922 热重启 DMA 接管、Wi-Fi 6 高吞吐通路与离线仿真/变异验证体系 |
| [docs/develop/ARCHITECTURE.md](docs/develop/ARCHITECTURE.md) | 6 层架构、Linux 驱动对齐策略与 macOS 27 / ARM64 扩展设计 |
| [docs/develop/BUILDING.md](docs/develop/BUILDING.md) | 本地离线构建、全量测试与干净导出可复现验证 |

### 项目与社区规范

| 文档 | 内容说明 |
| --- | --- |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发者贡献指南与新增厂商接入流程 |
| [AGENTS.md](AGENTS.md) | 面向 AI 编程助手的仓库开发与验证规范 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录 |
| [SECURITY.md](SECURITY.md) | 内核安全漏洞私密上报指引 |

## 致谢与参考

WhateverAir 站在大量优秀的开源无线驱动与逆向社区成果之上，特此致谢：

- **[AirportMtkWlan](https://github.com/Arxusion/AirportMtkWlan)**：最早探索 MediaTek Wi-Fi 接入 macOS 原生无线栈的社区项目，在研发早期为我们提供了大量宝贵的实机对照经验与问题教训；
- **[OpenIntelWireless](https://github.com/OpenIntelWireless)**（`itlwm`、`AirportItlwm`、`IntelBluetoothFirmware`）与 **[ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm)**：在 macOS 第三方无线网卡接入 `IO80211` / `AWDL` / `Continuity` 与蓝牙栈上的先行探索与对照参考；
- **[Linux `mt76`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireless/mediatek/mt76)**、**[`openwrt/mt76`](https://github.com/openwrt/mt76)** 与 **[`linux-firmware`](https://gitlab.com/kernel-firmware/linux-firmware)**：权威的硬件寄存器定义、固件加载流程与上游可再分发固件；
- **[`hostap`](https://w1.fi/hostap/)** 与 **[`wireless-regdb`](https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git)**：WPA2 认证互操作测试对端、密码学原语与全球 183 国无线监管域数据库；
- **[Acidanthera](https://github.com/acidanthera)**（`Lilu`、`MacKernelSDK`、`OpenCore`、`BrcmPatchRAM`）：macOS 内核扩展生态与引导基础设施；
- **[awdl-frame-parser](https://github.com/Frostie314159/awdl-frame-parser)**、**[owly](https://github.com/t4t5/owly)** 以及所有开源 AWDL、macOS 无线与内核社区研究者。

## 许可证

- 驱动主体、工具链与测试代码采用 **[GNU General Public License v3.0 or later](LICENSE)**（`GPL-3.0-or-later`）。
- `sdk/tahoe/` 下的纯净系统接口声明头文件独立采用 **[BSD 3-Clause License](sdk/LICENSE)**（`BSD-3-Clause`）。
- 构建产物中包含的上游可再分发固件、密码原语与监管域数据均遵循各自原始许可证，完整声明汇总在发行包内的 `THIRD-PARTY-NOTICES.txt`。
