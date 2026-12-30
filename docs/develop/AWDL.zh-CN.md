# AWDL 协议、多信道共存与连续互通架构

<p><a href="AWDL.md">English</a> | <strong>简体中文</strong></p>

**AWDL**（Apple Wireless Direct Link）是苹果私有的点对点 Wi-Fi 协议，负责隔空投送高速直连，并与低功耗蓝牙（BLE）协同支撑 macOS 连续互通生态。

WhateverAir 的核心目标之一，就是把 AWDL **完整沉淀在公共层**：无论后续接入 MediaTek、Intel 还是 Realtek 后端，都直接复用同一套经过验证的发现引擎、射频仲裁器与 80 MHz 直连数据面，不必按芯片重复造轮子。

---

## 1. 分层设计

```mermaid
flowchart TB
    PROTO["wifi/protocols/awdl（Rust no_std）· PSF/MIF 动作帧、TLV 编解码与直连封装"]
    CORE["wifi/core（Rust no_std）· 射频仲裁器、离信道游走与链路/扫描协调"]
    BRIDGE["wifi/bridge（C++17）· 对端表、窗口调度、发现任务与直连 Block Ack"]
    FE["wifi/frontends/apple/tahoe · IO80211AWDLInterface、PeerManager、P2PDataPath 与 Skywalk 直连环"]
    VEN["wifi/vendors/<vendor>/（极小芯片接口面）· OMAC 对端槽、离信道调谐、硬件 RX 时间戳与直连收发"]

    PROTO --> CORE --> BRIDGE --> FE
    BRIDGE --> VEN
```

| 层级 | 关键目录与文件 | 职责 |
| --- | --- | --- |
| **线协议层** | `wifi/protocols/awdl/{discovery,data,record,sequence_probe}.rs` | 纯 `no_std` Rust 实现 PSF/MIF 动作帧、AWDL TLV、选举/同步字段以及 802.11 AWDL IPv6 直连封装编解码。 |
| **射频仲裁核心** | `wifi/core/{arbiter,excursion}.rs` | 单射频时分调度器，统筹主网基础架构信道、后台扫描与 AWDL 社交/直连信道窗口。 |
| **公共桥接层** | `wifi/bridge/{discovery_work.cpp,visit.cpp,direct_aggregation.cpp,direct_ba.hpp,peers.hpp}` | 厂商无关的对端缓存、窗口访问调度、信道序列跟随与直连 TX/RX Block Ack 聚合。 |
| **Tahoe 前端** | `wifi/frontends/apple/tahoe/{discovery.cpp,proximity*.inc,direct*.inc}` | 原生 `IO80211AWDLInterface`（`awdl0`）、`IO80211PeerManager`、`IO80211P2PDataPathManager`、Skywalk 直连包环与 Tahoe AWDL IOCTL。 |
| **芯片后端** | `wifi/vendors/<vendor>/` | 仅提供硬件原语：对端 WCID/OMAC 表项、离信道切换、硬件 RX 时间戳与直连帧收发。 |

---

## 2. 已对接的 Tahoe AWDL IOCTL 清单

在角色 6 的 63 个分发槽位（27 GET + 36 SET）中，WhateverAir 实际实现了 **19 项 GET** 与 **20 项 SET**，并按 `25G332` 真实调用方结构长度对齐，避免沿用旧版 `sizeof` 导致 `116`、`126`、`135` 截断：

| 分组 | 方向与 IOCTL 编号 | `25G332` 已验证行为 |
| --- | --- | --- |
| **角色、状态与当前链路** | **只读（`GET`）**：`1`、`4`、`9`、`13`、`130` | `GET 1`（`"awdl"`，40 B）、`GET 13`（`RUN = 4`）与 `GET 130`（对端缓存上限）独立于主网状态与同步开关 `117`；`GET 4`（当前信道/带宽）与 `GET 9`（AWDL BSSID）在已有活动信道或已配置 BSSID 时返回，否则返回 `kIOReturnNotReady`。 |
| **同步与时序** | **双向（`GET`/`SET`）**：`116`、`117`、`118`、`132`、`134`、`136`、`205` · **只写（`SET`）**：`125` | 管理 AW/周期/扩展/间隔（`116`）、同步开关（`117`）、扩展状态机（`118`）、AWDL BSSID（`SET 125`）、主/副主控信道（`132`/`205`）、同步状态（`134`）与在场模式（`136`）。 |
| **信道序列** | **双向（`GET`/`SET`）**：`129` | 按 IEEE 802.11 Annex E 全球工作类别（`81`、`115–117`、`124–128`）编码 20/40/80 MHz，并逐信道校验当前监管域权限。控制面最多可传 32 项，而实际调度与公告仅执行 16 槽；当 `count > 16` 时明确返回 `kIOReturnBadArgument`，同时**保留原计划继续开窗**，绝不截断谎报。 |
| **选举与主控交接** | **双向（`GET`/`SET`）**：`122`、`126`、`135`、`155` · **只写（`SET`）**：`229` | 维护选举 ID、度量值、RSSI 门限与选举参数。`SET 229`（`programChipWithNewMaster`，44 B）仅读取 `+0x26` 处的直连父节点 MAC，不缓存借用指针、不干扰在途发包。 |
| **对端缓存** | **只写（`SET`）**：`143` | 464 字节对端增删改入口，联动更新公共对端表与直连 BA 状态。 |
| **帧模板、带外发送与缓存项** | **只写（`SET`）**：`149`、`151`、`225` · **双向（`GET`/`SET`）**：`208`、`213` | 管理周期同步帧 PSF（`SET 151`）、单次/单播带外 MIF（`SET 149`）与自动带外帧（`SET 225`）。`208`（AF 发送模式）与 `213`（最低速率）目前仅保存并供回读，尚未作用于实际空口发包调速。 |

### `25G332` 已验证的 PSF 刷新时序

当系统刷新同步状态（`setAwdlSyncState`）时，`25G332` 按固定序列下发：

```text
SET 151（写入新 PSF）→ SET 117（0：暂停）→ SET 134（同步状态）→ SET 155（选举参数）→ SET 117（1：恢复）
```

`DiscoverySettings::advanceRefresh()` 精确追踪该状态机：仅本次新写入的 PSF 会在 `117(0)` 暂停期间保留，而过期的单次（`149`）与周期（`225`）模板会在暂停点自动失效。

---

## 3. 单射频多信道共存与直连数据面

要在单射频芯片上让 **5 GHz 80 MHz 主网**与 **AWDL 社交信道发现（6 / 44 / 149）及 80 MHz 隔空投送高速直连**长期并发且主网不断线，核心依赖四项机制：

1. **离信道前的主网保护**：由 `wifi/core/arbiter.rs` 裁决何时可以离开主网信道切往 AWDL 可用窗口，并由目标/射频执行层（`wifi/targets/mediatek/machine.cpp`）实际下发 `Null-Data PM=1` 通知 AP 缓存下行帧，同时追踪 `TX_FREE` 排空在途队列，避免切信道丢包。
2. **硬件 RX 时间戳与到达时间回退**：收到的 PSF / MIF 帧优先将 MT7922 硬件 RX 计数器映射为宿主时间（`wifi/vendors/mediatek/mt792x/rx_clock.hpp`，`RxMoment::Mapped`），用来校准对端 AW 时钟与 16 槽信道序列；当帧无硬件戳或时钟重新定锚时，桥接层会回退到出队到达时间路径（`RxMoment::Arrival`，`wifi/bridge/discovery_work.cpp`）。
3. **80 MHz 直连数据与 Block Ack**：双方在信道 44 或 149 等 80 MHz 直连信道建立数据路径后，`IO80211P2PDataPathManager` 与 Skywalk 直连包环经由 `wifi/bridge/direct_aggregation.cpp` 按对端独立协商直连 ADDBA / Block Ack（`wifi/bridge/direct_ba.hpp`），同时在窗口间隙回切主网保持正常上网。
4. **借用对象虚分派纪律**：所有 `IO80211Peer`、`IO80211BufferPool` 与 `IO80211Buffer` 调用全部在系统命令门内通过虚表分派，详见 [APPLE-INTERFACES.zh-CN.md](APPLE-INTERFACES.zh-CN.md)。

---

## 4. 公共层与各厂商进度矩阵

> 图例：`✅ 已实现并验证` · `🟡 已具备基础，待更多实测` · `🧭 规划中` · `⏳ 等待厂商后端`

| 能力项 | 公共层 | MediaTek（MT7922） | Intel（Stage 1） | Realtek（Stage 2） | 说明 |
| --- | :---: | :---: | :---: | :---: | --- |
| 原生 `awdl0` 接口注册（`IO80211AWDLInterface`） | ✅ | ✅ | ⏳ | ⏳ | 原生 Tahoe `PeerManager` + `P2PDataPathManager` |
| 角色与状态查询（`GET 1` / `GET 13`） | ✅ | ✅ | ⏳ | ⏳ | 返回逻辑角色 `awdl` 与 `RUN` 状态 |
| PSF / MIF 发现与信道序列跟随 | ✅ | ✅ | ⏳ | ⏳ | 通过 4,893 条 iOS 26.x / `owly` 公告语料回放 |
| 多信道并发共存（5 GHz 主网 + AWDL 6/44/149） | ✅ | ✅ | ⏳ | ⏳ | 隔空投送期间主网保持在线不断线 |
| 80 MHz 直连 IPv6 数据面与直连 Block Ack | ✅ | ✅ | ⏳ | ⏳ | 通过 4,424 帧数据回放与 MT7922 实机验证 |
| 双向隔空投送（AirDrop） | ✅ | ✅ | ⏳ | ⏳ | Mac ↔ iPhone 双向实机验证通过 |
| 接力（Handoff）与通用剪贴板 | ✅ | ✅ | ⏳ | ⏳ | 配合 `WhateverBT` BLE 广播稳定触发 |
| 隔空播放（AirPlay） | 🟡 | 🟡 | ⏳ | ⏳ | 公共层已具备基础，欢迎社区实测反馈 |
| 即时热点 | 🧭 | 🧭 | ⏳ | ⏳ | 需补齐蓝牙本地密钥 / IRK 协同 |
| 连续互通相机（`llw0`） | 🧭 | 🧭 | ⏳ | ⏳ | 需实现 `llw0` 低延迟伴随接口（`SET 293` / `SET 414`） |
| 随航与通用控制 | 🧭 | 🧭 | ⏳ | ⏳ | 需 `llw0` 与低延迟状态链（`164 → Event 208 → 427`） |
| Apple Watch 解锁 | 🧭 | 🧭 | ⏳ | ⏳ | 需安全测距 / FTM 时序研究 |

### 后续连续互通接口的预研边界

`25G332` 二进制核对已明确下一阶段连续互通所需的原生接口边界，实装前均严格保持拒绝：
- **`llw0` 伴随虚接口**：原生驱动在 `SET 293` 中实际创建并配对 `llw` 虚接口，在 `SET 414` 中下发 `slot_bss`。
- **低延迟业务联动**：AWDL `SET 164` → 系统 Event `208` → 主站点 `GET 427` 低延迟状态查询；未实现前 `427` 返回零。
- **扩展能力位（`341`）**：能力位 `0 / 1 / 3 / 4` 分别对应额外特性（`342 / 338 / 432 / 418`），未实现前不得虚置。

---

## 5. 蓝牙协同与离线回放验证

- **BLE 唤醒 `awdl0`**：macOS 连续互通先通过 BLE 广播发现附近苹果设备，再拉起 `awdl0` 走 Wi-Fi 高速传输。关于 `WhateverBT` 如何实现零 `boot-args` 启动扩展广播并修复 MT7922 的 `0x2036 → 0x2035 → 0x2039` 顺序，见 [BLUETOOTH.zh-CN.md](BLUETOOTH.zh-CN.md)。
- **离线语料回归**：每次运行 `python3 build.py test` 都会在 ASan / UBSan 与 TSan 下回放固定版本的 `awdl-frame-parser` TLV 向量、`owly` iOS 26.x 实采语料（4,893 条公告与 4,424 帧数据）及脱敏多对端轨迹。
