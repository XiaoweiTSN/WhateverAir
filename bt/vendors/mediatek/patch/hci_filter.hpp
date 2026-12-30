#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace bt::patch {

// Standard HCI control opcodes, independent of driver policy and kernel headers.
namespace hci {
constexpr uint16_t kReset               = 0x0c03;
constexpr uint16_t kLeSetRandomAddr     = 0x2005;
constexpr uint16_t kLeSetScanParam      = 0x200b;
constexpr uint16_t kLeSetAdvSetRandAddr = 0x2035;
constexpr uint16_t kLeSetExtAdvParams   = 0x2036;
constexpr uint16_t kLeSetExtAdvEnable   = 0x2039;
constexpr uint16_t kLeRemoveAdvSet      = 0x203c;
constexpr uint16_t kLeClearAdvSets      = 0x203d;
constexpr uint16_t kLeSetExtScanParams  = 0x2041;
}  // namespace hci

struct HciCommand {
    uint8_t bytes[16]{};
    uint8_t length{};
};

struct HciPlan {
    HciCommand before[8]{};
    uint8_t count{};
    uint16_t opcode{};
};

// Per-device HCI control parser and replay planner.
// Compute state without locking or USB I/O. The adapter executes plan.before[] after unlocking.
template<size_t kMaxDevices = 4>
class HciFilter {
public:
    static constexpr size_t kMaxAdvHandles = 8;

    struct Stats {
        uint32_t inspected{};
        uint32_t resets{};
        uint32_t randomAddrInjected{};
        uint32_t advAddrReplayed{};
        uint32_t advAddrCachedReplayed{};
    };

    void reset() {
        for (size_t i = 0; i < kMaxDevices; ++i) devices_[i] = {};
        tick_ = 0;
        stats_ = {};
    }

    void forgetDevice(uintptr_t key) {
        if (!key) return;
        for (size_t i = 0; i < kMaxDevices; ++i) {
            if (devices_[i].used && devices_[i].key == key) {
                devices_[i] = {};
                return;
            }
        }
    }

    HciPlan inspect(uintptr_t deviceKey, const uint8_t *buf, size_t len) {
        HciPlan plan{};
        if (!deviceKey || !buf || len < 3) return plan;

        const uint16_t opcode = static_cast<uint16_t>(buf[0] | (uint16_t(buf[1]) << 8));
        const uint8_t paramLen = buf[2];
        const uint8_t *data = buf + 3;
        plan.opcode = opcode;
        ++stats_.inspected;

        Device &dev = slotFor(deviceKey);

        if (opcode == hci::kReset) {
            ++stats_.resets;
            dev.randomAddrInit = false;
            for (size_t h = 0; h < kMaxAdvHandles; ++h) {
                dev.handles[h].paramsSet = false;
                dev.handles[h].addrSent = false;
            }
        } else if (opcode == hci::kLeSetRandomAddr) {
            // The host set a random address. Leave it intact on subsequent scans.
            dev.randomAddrInit = true;
        } else if (opcode == hci::kLeClearAdvSets) {
            for (size_t h = 0; h < kMaxAdvHandles; ++h) {
                dev.handles[h].paramsSet = false;
                dev.handles[h].addrSent = false;
            }
        } else if (opcode == hci::kLeRemoveAdvSet && paramLen >= 1 && len >= 4) {
            const uint8_t h = data[0];
            if (h < kMaxAdvHandles) {
                dev.handles[h].paramsSet = false;
                dev.handles[h].addrSent = false;
            }
        } else if (opcode == hci::kLeSetAdvSetRandAddr && paramLen == 7 && len >= 10) {
            const uint8_t h = data[0];
            if (h < kMaxAdvHandles) {
                memcpy(dev.handles[h].lastAddr, data + 1, 6);
                dev.handles[h].hasLastAddr = true;
                // MT7922 needs a handle from 0x2036 before 0x2035. Replay an early 0x2035 just before 0x2039.
                if (dev.handles[h].paramsSet)
                    dev.handles[h].addrSent = true;
            }
        } else if (opcode == hci::kLeSetExtAdvParams && paramLen == 25 && len >= 28) {
            const uint8_t h = data[0];
            if (h < kMaxAdvHandles) {
                dev.handles[h].ownAddrType = data[10];
                dev.handles[h].paramsSet = true;
            }
        } else if ((opcode == hci::kLeSetScanParam || opcode == hci::kLeSetExtScanParams) &&
                   !dev.randomAddrInit) {
            dev.randomAddrInit = true;
            static constexpr uint8_t kFallbackRand[9] = {
                0x05, 0x20, 0x06, 0x94, 0x50, 0x64, 0xd0, 0x78, 0x6b
            };
            appendCommand(plan, kFallbackRand, sizeof(kFallbackRand));
            ++stats_.randomAddrInjected;
        } else if (opcode == hci::kLeSetExtAdvEnable && paramLen >= 2 && len >= 5) {
            const uint8_t enable = data[0];
            const uint8_t numSets = data[1];
            if (enable == 1) {
                for (uint8_t i = 0; i < numSets && plan.count < 8; ++i) {
                    const size_t off = 2u + size_t(i) * 4u;
                    if (off >= paramLen || 3u + off >= len) break;
                    const uint8_t h = data[off];
                    if (h >= kMaxAdvHandles) continue;
                    auto &st = dev.handles[h];
                    if ((st.ownAddrType == 1 || st.ownAddrType == 3) && !st.addrSent) {
                        st.addrSent = true;
                        uint8_t cmd[10] = {
                            0x35, 0x20, 0x07, h,
                            0x6b, 0x78, 0xd0, 0x64, 0x50, static_cast<uint8_t>(0xc0u | h)
                        };
                        if (st.hasLastAddr) {
                            memcpy(cmd + 4, st.lastAddr, 6);
                            ++stats_.advAddrCachedReplayed;
                        }
                        appendCommand(plan, cmd, sizeof(cmd));
                        ++stats_.advAddrReplayed;
                    }
                }
            }
        }

        return plan;
    }

    Stats stats() const { return stats_; }

    size_t activeDeviceCount() const {
        size_t n = 0;
        for (size_t i = 0; i < kMaxDevices; ++i)
            if (devices_[i].used) ++n;
        return n;
    }

private:
    struct AdvHandle {
        uint8_t ownAddrType{};
        bool paramsSet{};
        bool addrSent{};
        bool hasLastAddr{};
        uint8_t lastAddr[6]{};
    };

    struct Device {
        bool used{};
        uintptr_t key{};
        uint64_t lastUsed{};
        bool randomAddrInit{};
        AdvHandle handles[kMaxAdvHandles]{};
    };

    static void appendCommand(HciPlan &plan, const uint8_t *bytes, uint8_t len) {
        if (plan.count >= 8 || len > sizeof(plan.before[0].bytes)) return;
        auto &slot = plan.before[plan.count++];
        memcpy(slot.bytes, bytes, len);
        slot.length = len;
    }

    Device &slotFor(uintptr_t key) {
        ++tick_;
        size_t freeIdx = kMaxDevices;
        size_t oldestIdx = 0;
        for (size_t i = 0; i < kMaxDevices; ++i) {
            if (devices_[i].used && devices_[i].key == key) {
                devices_[i].lastUsed = tick_;
                return devices_[i];
            }
            if (!devices_[i].used && freeIdx == kMaxDevices)
                freeIdx = i;
            if (devices_[i].used && devices_[i].lastUsed < devices_[oldestIdx].lastUsed)
                oldestIdx = i;
        }
        const size_t idx = (freeIdx < kMaxDevices) ? freeIdx : oldestIdx;
        devices_[idx] = {};
        devices_[idx].used = true;
        devices_[idx].key = key;
        devices_[idx].lastUsed = tick_;
        return devices_[idx];
    }

    Device devices_[kMaxDevices]{};
    uint64_t tick_{};
    Stats stats_{};
};

}  // namespace bt::patch
