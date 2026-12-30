# 安装指南

<p><a href="INSTALL.md">English</a> | <strong>简体中文</strong></p>

> [!WARNING]
> 在修改内置启动盘的 EFI 之前，请务必先使用**备份好的 U 盘 EFI** 完成测试。

## 1. 环境要求

- **macOS 26 Tahoe（`x86_64`）**：实机验证基线为 macOS 26.7.2 / `25G332`，内核版本范围为 `MinKernel` `25.0.0` 至 `MaxKernel` `25.99.99`。
- **OpenCore 引导与 [Lilu.kext](https://github.com/acidanthera/Lilu/releases)**：请使用最新版 `Lilu.kext`，供 `WhateverBT` 依赖。
- **受支持的无线网卡**：当前为 MediaTek MT7922 / AMD RZ616，完整 PCI 与 USB ID 见 [ROADMAP.md](ROADMAP.md)。
- **未经降级修改的 macOS 26 原生无线栈**：不可混用 OCLP 无线根补丁。

## 2. 安装前先清理冲突驱动与补丁

在放入 WhateverAir / WhateverBT 之前，请务必先彻底清除以下冲突项：

1. **还原 OCLP 的“Modern Wireless”根补丁**：如曾打过无线根补丁，请先使用 OCLP 还原，并清理 `config.plist` 中注入的 `IOSkywalkFamily` / `IO80211FamilyLegacy` 回退条目。
2. **移除旧版 Wi-Fi 驱动**：同时删除 `EFI/OC/Kexts/` 下的文件与 `config.plist → Kernel → Add` 对应条目，包括：
   - `AirportItlwm.kext`、`itlwm.kext`（含 `ForbiddenItlwm.kext` 等衍生版）
   - `AirportBrcmFixup.kext`、`AirportMtkWlan.kext` 或其他第三方 Wi-Fi kext
3. **移除旧版蓝牙驱动与补丁**：
   - `IntelBluetoothFirmware.kext`、`IntelBTPatcher.kext`、`BlueToolFixup.kext`
   - `BrcmPatchRAM*.kext`、`BrcmFirmwareData.kext`、`BrcmBluetoothInjector.kext`
4. **清理旧驱动遗留的 `boot-args`**：
   - 在 `config.plist → NVRAM → Add → 7C436110-AB2A-4BBB-A880-FE41995C9F82 → boot-args` 中删除 `bt_pcie_srs=1`、`bt-transport-override=0`、`-btleadv`、`-itlwm*` 等旧参数。
   - **如果双系统启用了 Windows Hello / BitLocker，请勿随意重置整个 NVRAM**，直接修改 `config.plist` 即可。

## 3. 下载并选对发行包

前往 [Releases](../../../releases) 下载对应厂商的 **`RELEASE`** 压缩包，例如：

- `WhateverAir-MediaTek-vX.Y.Z-RELEASE.zip` —— **日常使用请选此包**。
- `WhateverAir-MediaTek-vX.Y.Z-DEBUG.zip` —— 包含诊断探针，**仅在排障提 Bug 时使用**，详见 [DEBUGGING.zh-CN.md](DEBUGGING.zh-CN.md)。

可用同页的 `SHA256SUMS.txt` 校验完整性：

```bash
# 仅下载了 RELEASE 包时，单独校验该压缩包
grep 'RELEASE\.zip$' SHA256SUMS.txt | shasum -a 256 -c -

# 若同时下载了 RELEASE 与 DEBUG 两个压缩包，可一次校验全部
shasum -a 256 -c SHA256SUMS.txt
```

## 4. 添加到 OpenCore

1. 解压 `RELEASE` 压缩包，将两个 kext 复制到测试 U 盘的 `EFI/OC/Kexts/`：
   - `WhateverAir-MediaTek-macOS26.kext`
   - `WhateverBT-MediaTek-macOS26.kext`
2. 确认 `Lilu.kext` 已在 `EFI/OC/Kexts/` 中并已启用。
3. 将以下两个条目添加到 `config.plist → Kernel → Add`。**注意：`Lilu.kext` 必须排在 `WhateverBT-MediaTek-macOS26.kext` 之前**：

```xml
<dict>
    <key>Arch</key>
    <string>x86_64</string>
    <key>BundlePath</key>
    <string>WhateverAir-MediaTek-macOS26.kext</string>
    <key>Comment</key>
    <string>WhateverAir MT7922</string>
    <key>Enabled</key>
    <true/>
    <key>ExecutablePath</key>
    <string>Contents/MacOS/WhateverAir-MediaTek-macOS26</string>
    <key>MaxKernel</key>
    <string>25.99.99</string>
    <key>MinKernel</key>
    <string>25.0.0</string>
    <key>PlistPath</key>
    <string>Contents/Info.plist</string>
</dict>
<dict>
    <key>Arch</key>
    <string>x86_64</string>
    <key>BundlePath</key>
    <string>WhateverBT-MediaTek-macOS26.kext</string>
    <key>Comment</key>
    <string>WhateverBT MT7922 - load Lilu.kext first</string>
    <key>Enabled</key>
    <true/>
    <key>ExecutablePath</key>
    <string>Contents/MacOS/WhateverBT</string>
    <key>MaxKernel</key>
    <string>25.99.99</string>
    <key>MinKernel</key>
    <string>25.0.0</string>
    <key>PlistPath</key>
    <string>Contents/Info.plist</string>
</dict>
```

4. 执行 `plutil -lint /Volumes/EFI/EFI/OC/config.plist` 检查语法无误后，从 U 盘 EFI 重启。

> **切勿同时启用 RELEASE 版和 DEBUG 版两个 kext。**

## 5. 启动参数说明

**正常使用无需任何 `boot-args`。**

驱动仅保留两个排障逃生开关，日常不要填写：

| 启动参数 | 作用 |
| --- | --- |
| `-waoff` | 完全禁用 `WhateverAir` Wi-Fi 驱动加载 |
| `-wbtoff` | 完全禁用 `WhateverBT` 蓝牙固件加载与系统补丁 |

## 6. 启动后验证

进入桌面后建议按顺序确认：
1. 点击或按住 `Option` 点击系统右上角原生 Wi-Fi 图标，确认正常连网、国家/地区代码已自动切换，且 PHY 模式（802.11ax）、信道带宽与 Tx 速率显示正常。
2. 打开 **系统设置 → 蓝牙**，测试配对耳机或苹果设备，并测试双向隔空投送（AirDrop）与接力（Handoff）。
3. 如需查看驱动健康摘要，可克隆本仓库运行只读命令：
   ```bash
   python3 build.py status
   ```
4. 确认 U 盘 EFI 下冷启动、热重启、休眠唤醒、Wi-Fi、AirDrop 和蓝牙均稳定后，再同步到内置盘 EFI。

## 7. 卸载

1. 从 `config.plist → Kernel → Add` 中删除 `WhateverAir-*` 与 `WhateverBT-*` 条目。
2. 从 `EFI/OC/Kexts/` 删除对应 `.kext` 文件夹。
3. 重启即可。两个驱动不会向 `/System` 或 `/Library` 写入任何常驻系统文件。
