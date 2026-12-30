# Apple macOS 26 Tahoe 原生 Wi-Fi 接口全解

<p><a href="APPLE-INTERFACES.md">English</a> | <strong>简体中文</strong></p>

> **许可证说明**：[`sdk/tahoe/`](../../sdk/tahoe/) 下的纯净系统接口声明头独立采用 **[BSD 3-Clause License](../../sdk/LICENSE)**，方便第三方 macOS 无线驱动开发者脱离 WhateverAir 主体的 GPL-3.0-or-later 协议单独查阅与复用。

WhateverAir 不靠伪装以太网，也不依赖 OCLP 回退旧系统驱动，而是在 `wifi/frontends/apple/tahoe/` 中直接对接 macOS 26 Tahoe 原生无线栈——覆盖 `IO80211Family`、`IOSkywalkFamily`、`CoreCapture`、`WCL`、`airportd`、`WiFiPolicy` 与 `countryd`。

本文系统梳理我们在 **macOS 26.7.2**（`25G332`，`x86_64`）上完成核验并已全部落地的系统契约，重点回答：**系统从哪里读取状态、满足什么条件才会推进下一步、我们对接了哪些 IOCTL，以及为什么刻意拒绝未实现的接口。**

---

## 1. 纯净接口头分布（`sdk/tahoe/`）

6 份头文件合计 1,671 行，与芯片后端彻底隔离，并全部通过 `25G332` BootKernelExtensions KernelCollection 静态核验：

| 头文件 | 行数 | 声明范围 |
| --- | :---: | --- |
| [`apple80211_wire.h`](../../sdk/tahoe/apple80211_wire.h) | 254 | 核心 IOCTL 线协议结构、能力位定义（含 `APPLE80211_CAP_HOST_LOCALE = 47`）、信道标志、RSSI / MCS / VHT / NSS / 速率载荷、国家码与密钥布局。 |
| [`skywalk.h`](../../sdk/tahoe/skywalk.h) | 367 | `IOSkywalkInterface`、`IOSkywalkNetworkInterface`（含 `setFastlaneCapable(bool)` 与 `reportLinkStatus`）、`IOSkywalkPacketBufferPool`、`IOSkywalkPacketQueue` 与 `IOSkywalkNetworkPacket`。 |
| [`corecapture.h`](../../sdk/tahoe/corecapture.h) | 67 | `CCPipe`、`CCStream`、`CCLogStream`、`CCDataStream`、`CCFaultReporter` 与 `IO80211FaultReporter` 启动接口。 |
| [`io80211_controller.h`](../../sdk/tahoe/io80211_controller.h) | 350 | `IO80211Controller` / `IO80211ControllerV2` 基类层次、命令门辅助接口、`CreatePostOffice`、接口注册及 12 组控制器级纯虚 IOCTL 入口。 |
| [`io80211_infra.h`](../../sdk/tahoe/io80211_infra.h) | 289 | `IO80211SkywalkInterface` 与 `IO80211InfraInterface`，包含主站点接口、`setMacAddress`、链路/LQM 上报以及 199 项站点 IOCTL 分发槽位。 |
| [`io80211_awdl.h`](../../sdk/tahoe/io80211_awdl.h) | 344 | `IO80211AWDLInterface`、`IO80211PeerManager`、`IO80211P2PDataPathManager`、`IO80211Peer`、`IO80211AWDLPeer`、`IO80211BufferPool`、`IO80211Buffer` 及 63 项 AWDL IOCTL 槽位。 |

---

## 2. ABI 红线与自动化审计

macOS 私有 C++ 内核接口没有官方 SDK 稳定性保证。只要漏掉一个 `virtual` 关键字、偏移错一位虚槽，或返回值宽度不一致，进内核就会立刻崩溃。

### `25G332` 自动化核验项（`tools/apple/apple.py`、`tools/apple/tahoe.py`）

| 审计项 | 覆盖规模 | 校验内容 |
| --- | --- | --- |
| **6 张虚表槽位审计** | 共 **2,162 槽**（`Controller` 463、`Infra` 668、`AWDL` 568、`BSD` 340、`PacketPool` 51、`NetworkPacket` 72） | 编译 `tests/apple/layout.cpp`，逐槽比对 `sdk/tahoe/` 声明与实机 KernelCollection 虚表布局。 |
| **对象大小审计** | **38 个 Apple 类** | 编译 `tests/apple/objects.cpp`，逐字节核对 `sizeof(...)` 与 KernelCollection `OSMetaClass` 分配大小一致。 |
| **纯虚请求表核验** | **12 / 199 / 63** | 核验 Controller、Infra 与 AWDL 三组纯虚 IOCTL 分发表完整对齐。 |
| **借用对象虚分派审计** | **12 处借用实例调用** | 同时扫描编译期 LLVM IR 与最终 Mach-O 重定位，确保 **0 处误直调** KernelCollection 虚方法。 |

### 开发中踩过并彻底锁死的两条 ABI 红线

1. **借用对象方法必须声明 `virtual`，否则直调基类会触发 `_panic`**
   - 系统分配并借给驱动使用的对象——典型如 `IO80211BufferPool::getBuffer()` 以及 `IO80211Buffer` 的 `returnBuffer`、`setLength`、`getCapacity`、`getBytesNoCopy`，还包括命令门、PostOffice、Skywalk、`CCPipe` 与 AWDL 辅助对象——真实实现在 Apple 派生类中，而基类符号里往往是无条件 `_panic()` 陷阱。
   - 一旦头文件中遗漏 `virtual`，Clang 就会生成直接跳转到基类符号的调用，上机触发崩溃。构建链的 `check_branches` 审计会在打包阶段直接拦截此类误直调。
2. **返回值宽度必须精确匹配**
   - 例如 `isCommandProhibited` 的真实返回类型是 32 位 `IOReturn` 而非 8 位 `bool`；声明宽度出错会导致调用方寄存器高位状态误判。

---

## 3. 对象生命周期、注册与并发边界

```mermaid
flowchart LR
    PCI["IOPCIDevice"] --> CTRL["IO80211Controller（native.cpp）"]
    CTRL --> CC["CoreCapture（CCPipe / FaultReporter）"]
    CTRL --> PO["PostOffice / Glue / WCL（CommandGate 串行）"]
    CTRL --> INFRA["IO80211InfraInterface（enX · Skywalk + BSD ifnet）"]
    CTRL -->|SET VIRTUAL_IF_CREATE role 6| AWDL["IO80211AWDLInterface（awdl0 · PeerManager + P2PDataPath）"]
```

- **启动与注册链**：`IO80211Controller` 通过 `wifi/bridge/` 初始化芯片，发布永久硬件 MAC 与能力位，建立 `PostOffice` 与 `CoreCapture` 管道，再挂接 `IO80211InfraInterface`，完成 `IOSkywalkNetworkInterface` 与 BSD `ifnet` 的配对注册。
- **命令门并发纪律**：所有从系统借入的指针（`IO80211Peer *`、`IO80211BufferPool *`、`IO80211Buffer *` 与接口指针）只能在系统 WorkLoop / CommandGate 内访问，严禁跨异步回调缓存裸指针。
- **Role 6 动态虚接口**：当 `airportd` 通过 `setVIRTUAL_IF_CREATE` 请求创建角色 `6`（`APPLE80211_VIF_AWDL`）时，控制器挂接 `IO80211AWDLInterface`（`awdl0`），并与主站点共享同一套底层射频仲裁器 `wifi/core/arbiter.rs`。

---

## 4. 已对接的 Tahoe IOCTL 与事件清单

### A. 控制器入口（`WhateverAirController`、`native.cpp`）

| 分类 | 已实现入口 | 说明 |
| --- | --- | --- |
| **身份与能力** | `getDRIVER_VERSION`、`getHARDWARE_VERSION`、`getCARD_CAPABILITIES`（`GET 12`） | `GET 12` 声明 WPA2/AES-CCM、双频/HE 与 **bit 47**（`APPLE80211_CAP_HOST_LOCALE`）。 |
| **开关与国家码** | `getPOWER`、`setPOWER`、`getCOUNTRY_CODE`（`GET 51`）、`setCOUNTRY_CODE`（`SET 51`） | 电源切换上报 Event `1`；国家码切换异步排队后在硬件生效时更新 `GET 51` 并双接口上报 Event `11`；`setGET_DEBUG_INFO` 明确返回 `kIOReturnUnsupported`。 |

### B. 主站点接口（`WhateverAirInfra`、`native.cpp` 与 `station_methods.inc`）

| 分类 | 已实现入口 | 行为说明 |
| --- | --- | --- |
| **身份、信道与扫描** | `getOP_MODE`、`getHW_ADDR`、`getSUPPORTED_CHANNELS`、`getHW_SUPPORTED_CHANNELS`、`getCHANNELS_INFO`、`getWCL_CHANNELS_INFO`、`setWCL_SCAN_REQ`（`SET 441`）、`setWCL_SCAN_ABORT`、`setVIRTUAL_IF_CREATE` | 上报 STA 模式与永久 MAC，随当前监管域实时返回信道表（冷启世界域 `"00"` 在 Tahoe 线协议表达为 `"XZ"`），驱动 4 态扫描机（含 `201` / `237` 完成事件）并按角色 `6` 动态创建 `awdl0`。 |
| **入网与生命周期** | `setWCL_ASSOCIATE`、`setWCL_JOIN_ABORT`、`setWCL_LEAVE_NETWORK`、`setINFRA_ENUMERATED`、`setWCL_LINK_UP_DONE`、`setMacAddress`、`setPRIVATE_MAC`、`setWCL_ARP_MODE`、`setLQM` | 完整入网/断网、专用无线局域网地址切换、扫描隐私、ARP 保活与链路状态迁移。 |
| **漫游与 QoS** | `setWCL_ROAM_PROFILE_CONFIG`（`SET 430`）、`setWCL_REASSOC`（`SET 426`）、`setWCL_SET_ROAM_LOCK`（`SET 428`）、`setBSS_BLACKLIST`（`SET 372`）、`getWCL_FW_HOT_CHANNELS`、`setWCL_QOS_PARAMS`、`setWCL_UPDATE_FAST_LANE`（`SET 502`）、`setWCL_LIMITED_AGGREGATION`、`setWCL_REAL_TIME_MODE`、`setWCL_SET_SCAN_HOME_AWAY_TIME` | 完整支撑 Tahoe 多 AP 漫游配置、主动切换与 Skywalk FastLane 同步。 |
| **速率、PHY 与遥测** | `getCHANNEL`、`getCOUNTRY_CHANNELS`（`GET 237`）、`getRSSI`、`getRATE`（`GET 8`）、`getMCS`（`GET 55`）、`getGUARD_INTERVAL`（`GET 57`）、`getMCS_VHT`（`GET 195`）、`getNSS`（`GET 353`）、`getHT_CAPABILITY`、`getVHT_CAPABILITY`、`getHE_CAPABILITY`、`getBEACON_INFO`、`getWCL_BSS_INFO`（`GET 433`）、`getWCL_EXTENDED_BSS_INFO`（`GET 460`）、`getWCL_TRAFFIC_COUNTERS`、`getWCL_LOW_LATENCY_INFO` | 按本连接真实 TX 样本上报速率与流数，按请求国家查表返回信道（`GET 237`），并准确报告当前 BSS 与 PHY 能力。 |
| **省电管理** | `getPOWERSAVE`、`setPOWERSAVE`、`setPM_MODE` | 动态跟随 macOS 省电策略与休眠唤醒流程。 |

### C. AWDL 接口（`IO80211AWDLInterface`）

共对接 **19 项 GET / 20 项 SET**：只读 `1、4、9、13、130`（其中 `GET 4` 与 `GET 9` 为有条件返回），只写 `125、143、149、151、225、229`，其余 `116、117、118、122、126、129、132、134、135、136、155、205、208、213` 为双向读写（`208` / `213` 仅缓存读回，不改变实际空口调速）。完整清单与 `151 → 117(0) → 134 → 155 → 117(1)` 刷新状态机详见 [AWDL.zh-CN.md](AWDL.zh-CN.md)。

### D. 坚持“未实现就明确拒绝”，绝不造假成功

即使是苹果原生的 `AppleBCMWLANCoreMac`，也有 32 个以上分发槽直接返回 `kIOReturnUnsupported`。WhateverAir 遵循同样原则：

- 对尚未落地的旧版漫游接口（`429` / `431`）、WNM（`437`）、后台扫描卸载（`476` / `477`）、UL OFDMA（`461`）、硬件共存功率限制（`255` / `259`）及 `llw0` 伴随接口（`293` / `414`）一律维持拒绝，避免“空成功”把系统状态机带偏。
- 不靠在 `GET 12` 中虚报未实现的能力位去强行触发上层分支。

---

## 5. 五条已实机验证的系统端到端状态机

### 状态机一：183 国动态国家码与监管域切换

```mermaid
sequenceDiagram
    participant AD as airportd / WiFiPolicy
    participant FE as Tahoe 前端
    participant HW as 芯片后端

    AD->>FE: GET 12（查询能力位）
    FE-->>AD: bit 47（HOST_LOCALE）= 1
    Note over AD: 实例化 WiFiLocaleManagerUser
    AD->>FE: GET 51（读取设备国家码）
    FE-->>AD: "XZ"（硬件实际运行世界域 "00"）
    AD->>FE: SET 51（下发 "CN" / "US" 等目标码）
    FE-->>AD: 排队异步切换并立即返回 kIOReturnSuccess
    FE->>HW: 设备任务串行编程监管域与功率表
    HW-->>FE: 硬件下发完成
    FE->>FE: 发布新的 GET 51 快照
    FE-->>AD: 向 enX 与 awdl0 发送 Event 11
```

`25G332` 关键实证：
1. 若 `GET 12` 未置零起点 **bit 47**（`byte +9 & 0x80`），`airportd` 不会创建 `WiFiLocaleManagerUser`，系统也就不会向驱动下发地区更新。
2. `airportd` 的 `getDeviceCountryCode` 只把 `XZ`、`X0`、`X2`、`X3` 视作未定地区，**不认 `"00"`**。因此冷启动时芯片按世界域 `"00"` 工作，而 Tahoe 前端在 `GET 51` 与信道表线协议上返回 `"XZ"`。
3. `SET 51`（`station_endpoint.hpp`）校验目标码后会先排队异步任务并立即返回 `kIOReturnSuccess`（若正在扫描、漫游或已有冲突切换则返回 `kIOReturnBusy`）；交接期间 `GET 51` 继续返回旧快照，待硬件完成域规则与功率表写入后才更新 `GET 51` 并向双接口发送 Event `11`。另外，`GET 237`（`getCOUNTRY_CHANNELS`）直接按调用方传入的国家码从内置 183 国监管域表查表返回信道。

### 状态机二：多 AP 无缝漫游与 FastLane 交接

```mermaid
sequenceDiagram
    participant WCL as WCL / airportd
    participant FE as Tahoe 前端
    participant CORE as Bridge 与射频

    WCL->>FE: SET 430（572 B：3×184 B 频段漫游档位）
    WCL->>FE: SET 426（188 B：50 信道、7 目标与 prune 门限）
    FE->>CORE: 排空 TX_FREE → 发送 802.11 重关联（0x20/0x30）并复用会话 PMK
    Note over CORE: 保持 BSD 连接号；目标失败自动回切原 AP
    CORE-->>FE: 目标 AP 重关联成功
    WCL->>FE: GET 433 → GET 460 → SET 454 → SET 502（FastLane）
    FE->>FE: 调用 IOSkywalkNetworkInterface::setFastlaneCapable
    FE-->>WCL: 上报 Event 80（168 B 漫游完成）
```

关键细节：
- `SET 430` 打包 3 段 × 184 B 档位表，每段以 `trigger == 0` 终止，自动跳过不含 2.4 / 5 GHz 的档位。
- 重关联复用本连接的 32 字节 WPA2 会话 PMK（断开时清零），全程不断开 BSD 连接号；目标明确拒收 `0x20` 时回退普通关联，目标失败则自动重连原 AP，双败才下线。
- 收到 `SET 502` 时同步调用 `IOSkywalkFamily` 导出的 `IOSkywalkNetworkInterface::setFastlaneCapable(p[0])`，避免启用 FastLane 的路由器阻塞 `454 → 502 → Event 80` 交接或令后续 `SET 426` 卡在 `Busy`。

### 状态机三：永久 MAC、专用无线局域网地址与扫描隐私

- 固件加载完成通知发出后，系统会查询并缓存网卡的永久 MAC；用户关闭“专用无线局域网地址”时，系统会用这份缓存地址调用 `setMacAddress` 切回。驱动必须在注册阶段准确提供永久硬件地址。
- 扫描隐私通过 `SET 238` 配置随机探针地址，与主连接 MAC 严格隔离。
- 内部漫游扫描被外部宿主扫描请求（`SET 441` / `setWCL_SCAN_REQ`）抢占时，能干净收敛且不向外泄漏多余的 `201` / `237` 完成事件。

### 状态机四：真实 TX 速率、MCS 与 NSS 上报

- `GET 8`（速率）、`GET 55`（MCS）、`GET 57`（保护间隔）、`GET 195`（VHT MCS）与 `GET 353`（NSS）均取自**当前连接最近一次有效 TX 样本**，去掉人为的 2 秒过期截断，避免空闲连接误报 `NotReady`。
- 新入网或换 AP 后尚未收到首个有效 TX 样本前返回 `kIOReturnNotReady`，不沿用旧 AP 速率、不用协商流数冒充当前 TX NSS，也不把 802.11ax（HE）参数硬塞进 VHT 字段。

### 状态机五：动态省电与休眠唤醒

- 省电策略完全跟随系统下发（`SET 43`、`SET 20` 与 `setPM_MODE`），不做硬编码覆盖。
- 休眠时同步重置 AWDL 模板与同步状态（`DiscoverySettings::sleep()`），唤醒后按标准序列重新初始化硬件并恢复网络连接。

---

## 6. 如何在其他项目中复用 `sdk/tahoe/`

1. 复制 `sdk/tahoe/` 与 `sdk/LICENSE` 到你的项目。
2. 仅在你的 macOS 26 前端适配单元中引入 `sdk/tahoe/`，避免 Apple 私有类型渗入协议层或硬件后端。
3. 面向未来新大版本（如 macOS 27）时，务必使用 `tools/apple/` 重新执行虚表、对象大小与借用虚分派审计。
