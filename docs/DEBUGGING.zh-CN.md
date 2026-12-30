# 排障与提 Bug 指南

<p><a href="DEBUGGING.md">English</a> | <strong>简体中文</strong></p>

每次发版都会同时提供两个压缩包：
- **`RELEASE`**：日常使用版，编译期已剔除所有诊断探针。
- **`DEBUG`**：开启结构化、已脱敏的 IORegistry 诊断探针，包含 `WAWclProbe`、`WARegionProbe`、`WARoam`、`WAMT7922Boot`、`WADiscoveryProbe`、`WABaProbe` 与 `WBT_DEBUG` 日志，不输出任何密码、SSID、BSSID 或个人隐私信息。

## 1. 替换为 DEBUG 版驱动

为了不用反复修改 `config.plist`，只需要把 `-DEBUG.kext` **改回正式版名字** 替换即可：

1. 下载对应版本的 `WhateverAir-<厂商>-vX.Y.Z-DEBUG.zip` 并解压。
2. 备份你测试 EFI 中现有的 `RELEASE` 版 kext。
3. 将解压出的两个调试版 kext 重命名为正式版目录名：
   - `WhateverAir-MediaTek-macOS26-DEBUG.kext` → `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26-DEBUG.kext` → `WhateverBT-MediaTek-macOS26.kext`
4. 替换进备份 U 盘 EFI 的 `EFI/OC/Kexts/`。**切勿同时启用正式版和调试版**，并保持 `Lilu.kext` 排在 `WhateverBT` 之前。
5. 重启并复现问题。

> 采集完诊断信息后，请换回 `RELEASE` 版用于日常使用。

## 2. 采集脱敏状态报告

在克隆的本仓库目录下运行内置只读诊断脚本：

```bash
python3 build.py status
```

如需持续观察漫游、AirDrop 或睡醒时的状态变化，可加 `--watch`：

```bash
python3 build.py status --watch
```

`build.py status` 输出范围说明：
- **包含**：驱动加载状态、`debug` 版本标记、当前国家码 `WACountry`、`WARegionProbe` 的 `get51` / `set51` / `applied` 计数、`WAStation` / `WABoard` / `WAMT7922` / `WADiscoveryProbe` 数值状态，以及 `WhateverBT` 的 `PatchExpectedMask`、`PatchAppliedMask`、`missing_rules`、`BamRemaps` 与 mSBC 计数。
- **不包含**：Wi-Fi 密码、SSID、BSSID、MAC 地址、IP 地址、蓝牙设备名称/地址以及原始 IORegistry 节点。

## 3. 采集系统版本与硬件 ID

提 Bug 时请附上以下只读命令的输出。**请仅提交 `VID:PID` 编号，切勿直接粘贴原始 `system_profiler` 输出或设备序列号：**

```bash
# macOS 版本与精确构建号
sw_vers

# Wi-Fi PCI 厂商:设备 ID（直接按小端解码 IORegistry 字节，不受属性顺序影响）
ioreg -r -c IOPCIDevice -a | python3 -c '
import plistlib, sys
def walk(objs):
    for o in objs:
        cc = o.get("class-code", b"")
        if len(cc) >= 3 and cc[:3] == b"\x00\x80\x02":
            vid = int.from_bytes(o.get("vendor-id", b"")[:2], "little")
            pid = int.from_bytes(o.get("device-id", b"")[:2], "little")
            name = o.get("IOName", "?")
            print(f"{name}: {vid:04x}:{pid:04x}")
        walk(o.get("IORegistryEntryChildren", []))
walk(plistlib.loads(sys.stdin.buffer.read()))
'

# 仅输出蓝牙 USB 厂商:产品 ID（不输出产品名、序列号与位置标识）
ioreg -r -c IOUSBHostDevice -a | python3 -c '
import plistlib, sys
def walk(objs):
    for o in objs:
        vid, pid = o.get("idVendor"), o.get("idProduct")
        if isinstance(vid, int) and isinstance(pid, int):
            cls = o.get("bDeviceClass")
            name = (o.get("USB Product Name") or o.get("IORegistryEntryName", "")).lower()
            if cls == 0xe0 or vid in (0x13d3, 0x0e8d, 0x0489, 0x04ca, 0x35f5, 0x8087, 0x0bda) or any(k in name for k in ("bluetooth", "wireless", "mt79", "mediatek", "rz616")):
                print(f"{vid:04x}:{pid:04x}")
        walk(o.get("IORegistryEntryChildren", []))
walk(plistlib.loads(sys.stdin.buffer.read()))
'
```

> **提交硬件测试报告时注意**：`WhateverBT` 加载后，自动重映射的非 BAM OEM 网卡在 IORegistry 中会显示为 `13d3:3568`，不能直接代表出厂原厂 PID；如需回报新子型号的原厂 USB ID，请在临时加 `-wbtoff` 或其他系统下确认。

## 4. 采集内核日志或 Panic 报告

- **如果发生内核崩溃（Kernel Panic）**：查看 `/Library/Logs/DiagnosticReports/` 下最新的 `.panic` 文件，附上崩溃原因与调用栈，**提交前务必脱敏主机名与机器标识**。
- **抓取最近 5 分钟驱动内核日志**：
  ```bash
  /usr/bin/log show --last 5m --predicate 'eventMessage CONTAINS "WhateverAir" OR eventMessage CONTAINS "WhateverBT"'
  ```
- **区分是 Wi-Fi 还是蓝牙导致卡死**：可在 `boot-args` 中临时单独加入 `-waoff`（禁用 Wi-Fi）或 `-wbtoff`（禁用蓝牙）来二分定位。

## 5. 常见现象快速自查

| 现象 | 优先排查项 |
| --- | --- |
| 进系统后完全没有 Wi-Fi 接口 | 确认已彻底还原 OCLP 的“Modern Wireless”根补丁并清理旧驱动；看 `build.py status` 里的 `WAMT7922` `error` / `rollback`；确认 PCI ID 在 [ROADMAP.md](ROADMAP.md) 中。 |
| 蓝牙已加载，但升级 macOS 26.x 新小版本后 AirDrop 或广播失效 | 查看 `build.py status` 中的 `missing_rules` 与 `RouteConflicts`，并确认 `Lilu.kext` 排在 `WhateverBT` 之前。`missing_rules` 只表示对应规则尚未命中，不一定直接说明偏移已变化；若蓝牙完成启动后 `EarlySrsProfile` 或 `EarlyUsbTransport` 仍长期缺失，请附带 `sw_vers` 与 `build.py status` 输出提 Issue，由维护者核对目标版本的 `bluetoothd` 偏移。 |
| 热重启后 Wi-Fi 未拉起，冷启动正常 | 换 `DEBUG` 版复现，查看 `build.py status` 中的 `WAMT7922`（`error`、`rollback`、`ready`）与 `WABoard` 计数，并附最近 5 分钟驱动内核日志。注：`build.py status` 目前不直接输出 `WAMT7922Boot` 首次接管字段，如需深入分析，可按维护者指引通过 `tools/analysis/diagnostics.py` 解码。 |
| 国家/地区码一直停在 `00` / `XZ` | 确认周边路由器广播了 802.11d 国家信息且已开启扫描/定位，查看 `build.py status` 中的 `WARegionProbe`。 |

## 6. 提交 Issue 必填信息

请使用仓库的 **Bug Report** 模板并尽量提供：
1. 精确的 macOS 版本与构建号（`sw_vers`）。
2. Wi-Fi PCI ID 与蓝牙 USB ID。
3. 出现场景：冷启动、热重启或休眠唤醒，以及使用的是 `RELEASE` 还是 `DEBUG` 版。
4. `python3 build.py status` 的完整输出；如发生崩溃，请一并附上 `.panic` 中的关键调用栈。
