#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Onboard 16 kHz mSBC setup. No kernel headers or heap allocation, so host ASan and TSan can exercise it directly.
// For mSBC (codec 2), macOS sends 0x0428 (Setup Synchronous Connection, transparent airMode=3)
// and exchanges 16 kHz 16-bit PCM over HCI (32000 B/s). Substitute 0x043D
// (Enhanced Setup Synchronous Connection) for 60-byte mSBC on air and linear 16 kHz 16-bit PCM over HCI.
// Map 0x043D back to 0x0428 in Command Status and Command Complete events (0x0F and 0x0E).
// If Synchronous Connection Complete (0x2C) reports airMode=5, translate it to 3 for bluetoothd.
// See Bluetooth Core Spec Vol 4 Part E 7.1.45 and BrcmPatchRAM.
namespace bt::patch {

class EscoMsbcFilter {
public:
    static constexpr uint32_t kScoSetupLen = 20;           // 3-byte HCI header + 17 parameter bytes (0x0428)
    static constexpr uint32_t kEnhancedSetupLen = 62;      // 3-byte HCI header + 59 parameter bytes (0x043D)
    static constexpr uint64_t kArmTimeoutNs = 5000000000ULL;

    struct EventPatch {
        bool apply{};
        uint32_t offset{};
        uint8_t value{};
    };

    struct Stats {
        uint32_t sent{};
        uint32_t renamed{};
        uint32_t skipped{};
        uint32_t busy{};
        uint32_t airFixed{};
        uint32_t fallback{};
        bool rejected{};
        uint32_t lastStatus{0xff};
        uint32_t lastComplete{0xff};
        uint32_t lastRxLen{};
        uint32_t lastTxLen{};
        uint32_t lastAirMode{0xff};
    };

    void reset() {
        armed_ = false;
        armedNs_ = 0;
        stats_ = {};
    }

    bool isArmed() const { return armed_; }
    Stats stats() const { return stats_; }

    // Try converting transparent 20-byte 0x0428 to 62-byte 0x043D (mSBC and 16 kHz PCM).
    // Pass other commands, nontransparent modes (e.g. CVSD airMode=2) and permanent rejections through unchanged.
    bool buildEnhancedSetup(const uint8_t *cmd, uint32_t len, uint64_t nowNs,
                            uint8_t out[kEnhancedSetupLen]) {
        if (!cmd || !out || len != kScoSetupLen) return false;
        if (cmd[0] != 0x28u || cmd[1] != 0x04u || cmd[2] != 17u) return false;
        if ((cmd[15] & 0x03u) != 0x03u) {
            ++stats_.skipped;
            return false;
        }
        if (stats_.rejected) {
            ++stats_.fallback;
            return false;
        }

        memset(out, 0, kEnhancedSetupLen);
        out[0] = 0x3du;
        out[1] = 0x04u;
        out[2] = 59u;
        uint8_t *p = out + 3;
        p[0] = cmd[3];                    // Connection_Handle
        p[1] = cmd[4];
        memcpy(p + 2, cmd + 5, 4);        // Transmit_Bandwidth (8000 B/s)
        memcpy(p + 6, cmd + 9, 4);        // Receive_Bandwidth (8000 B/s)
        p[10] = 0x05u;                    // Transmit_Coding_Format: mSBC
        p[15] = 0x05u;                    // Receive_Coding_Format: mSBC
        putLe16(p + 20, 60u);             // Transmit_Codec_Frame_Size
        putLe16(p + 22, 60u);             // Receive_Codec_Frame_Size
        putLe32(p + 24, 32000u);          // Input_Bandwidth: 16 kHz * 16-bit PCM
        putLe32(p + 28, 32000u);          // Output_Bandwidth: 16 kHz * 16-bit PCM
        p[32] = 0x04u;                    // Input_Coding_Format: Linear PCM
        p[37] = 0x04u;                    // Output_Coding_Format: Linear PCM
        putLe16(p + 42, 16u);             // Input_Coded_Data_Size (bits)
        putLe16(p + 44, 16u);             // Output_Coded_Data_Size (bits)
        p[46] = 2u;                       // Input_PCM_Data_Format: 2's complement
        p[47] = 2u;                       // Output_PCM_Data_Format: 2's complement
        p[48] = 0u;                       // Input_PCM_Sample_Payload_MSB_Position
        p[49] = 0u;                       // Output_PCM_Sample_Payload_MSB_Position
        p[50] = 0u;                       // Input_Data_Path: HCI
        p[51] = 0u;                       // Output_Data_Path: HCI
        p[52] = 1u;                       // Input_Transport_Unit_Size
        p[53] = 1u;                       // Output_Transport_Unit_Size
        p[54] = cmd[13];                  // Max_Latency
        p[55] = cmd[14];
        p[56] = cmd[18];                  // Packet_Type
        p[57] = cmd[19];
        p[58] = cmd[17];                  // Retransmission_Effort

        armed_ = true;
        armedNs_ = nowNs;
        ++stats_.sent;
        return true;
    }

    // If synchronous submission fails, undo the pending state and count so the original 0x0428 can proceed.
    void cancelPending() {
        armed_ = false;
        armedNs_ = 0;
        if (stats_.sent > 0) --stats_.sent;
    }

    // Inspect complete HCI events only within the 5 s window. Require exactly 2 + paramLen bytes.
    EventPatch inspectEvent(const uint8_t *ev, uint32_t actualBytes,
                            uint32_t availBytes, uint64_t nowNs) {
        if (!armed_ || !ev || actualBytes < 6u || availBytes < 6u) return {};
        if (nowNs >= armedNs_ && (nowNs - armedNs_) > kArmTimeoutNs) {
            armed_ = false;
            return {};
        }
        if (actualBytes != 2u + static_cast<uint32_t>(ev[1])) return {};

        // 0x0F Command Status: [0f][04][status][numCmd][opLo][opHi]
        if (ev[0] == 0x0fu && ev[1] == 4u && ev[4] == 0x3du && ev[5] == 0x04u) {
            stats_.lastStatus = ev[2];
            ++stats_.renamed;
            if (ev[2] != 0u) {
                armed_ = false;
                noteErrorStatus(ev[2]);
            }
            return {true, 4u, 0x28u};
        }

        // Some controllers report rejection via Command Complete. Layout [0e][len][numCmd][opLo][opHi][status]
        if (ev[0] == 0x0eu && ev[3] == 0x3du && ev[4] == 0x04u) {
            stats_.lastStatus = ev[5];
            ++stats_.renamed;
            armed_ = false;
            if (ev[5] != 0u) noteErrorStatus(ev[5]);
            return {true, 3u, 0x28u};
        }

        // 0x2C Synchronous Connection Complete (19 B):
        // [2c][11][status][handle 2][bdaddr 6][linkType][txInt][retxWin][rxLen 2][txLen 2][airMode]
        if (ev[0] == 0x2cu && ev[1] == 17u && availBytes >= 19u) {
            stats_.lastComplete = ev[2];
            stats_.lastRxLen = static_cast<uint32_t>(ev[14]) | (static_cast<uint32_t>(ev[15]) << 8);
            stats_.lastTxLen = static_cast<uint32_t>(ev[16]) | (static_cast<uint32_t>(ev[17]) << 8);
            stats_.lastAirMode = ev[18];
            armed_ = false;
            if (ev[2] == 0u && ev[18] == 0x05u) {
                ++stats_.airFixed;
                return {true, 18u, 0x03u};
            }
            return {};
        }

        return {};
    }

private:
    static void putLe16(uint8_t *p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    }

    static void putLe32(uint8_t *p, uint32_t v) {
        putLe16(p, static_cast<uint16_t>(v & 0xffffu));
        putLe16(p + 2, static_cast<uint16_t>((v >> 16) & 0xffffu));
    }

    void noteErrorStatus(uint8_t st) {
        // Fall back permanently on 0x01 Unknown HCI Command, 0x11 Unsupported Feature/Param or 0x12 Invalid HCI Params.
        // Transient errors such as 0x0A Max SCO Connections allow another attempt on reconnect.
        if (st == 0x01u || st == 0x11u || st == 0x12u)
            stats_.rejected = true;
        else
            ++stats_.busy;
    }

    bool armed_{};
    uint64_t armedNs_{};
    Stats stats_{};
};

}  // namespace bt::patch
