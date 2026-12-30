#pragma once
#include "region.hpp"
#include "channel.hpp"
#include "local_phy.hpp"

namespace wa {
enum class Setting : uint8_t { Applied, Refused, Fault };
// Backends interpret result codes. A cache hit, missing status word or failed command cannot turn zero into
// a device acknowledgment.
struct SettingResult {
    Setting state;
    bool hasStatus=false;
    uint32_t status=0;
};
struct LinkRefusals {
    bool rts=false,power=false;
    bool operator!=(LinkRefusals b) const { return rts!=b.rts || power!=b.power; }
};
// STA BA only. Zero window preserves the limit. Disabling TX aggregation leaves RX intact.
struct AggregationPolicy {
    uint8_t window=0;
    bool disableTx=false;
};
// Per-link settings. The frontend interprets global preferences, system message IDs and masks. Long-frame
// attempts apply to data and address maintenance only. Zero selects backend defaults.
struct LinkPolicy {
    // Without a length threshold, let the backend decide when to use long retries.
    static constexpr uint16_t unspecified=UINT16_MAX;
    uint64_t owner=0;
    uint16_t rts=unspecified;
    uint8_t longAttempts=0;
    bool dynamicPower=false,realtime=false;
    AggregationPolicy aggregation{};
    uint16_t rtsOr(uint16_t fallback) const { return rts==unspecified ? fallback : rts; }
};
struct LinkControls {
    uint8_t maxAttempts=0;
    bool rts=false,dynamicPower=false;
    uint8_t limitedWindow=0; // Reduced BA window in MPDUs. Zero disables this control.
    uint16_t probeBytes=0; // Maximum extra probe request IE bytes.
    bool privateProbes=false;
    bool operator==(LinkControls b) const {
        return maxAttempts==b.maxAttempts && rts==b.rts && dynamicPower==b.dynamicPower &&
               limitedWindow==b.limitedWindow && probeBytes==b.probeBytes && privateProbes==b.privateProbes;
    }
};
// Each direction has one negotiator. Device may deliver ordered frames or use one negotiated reorder
// window.
struct BlockAckPolicy {
    enum Owner : uint8_t { Disabled, Host, Device };
    Owner tx=Disabled,rx=Disabled;
};

// Target strings remain immutable throughout service. Band flags are independent of firmware encodings.
struct RadioDescription {
    enum Band : uint8_t { Ghz2=1, Ghz5=2, Ghz6=4 };
    struct Identity {
        const char *vendor, *model, *hardwareVersion;
    } identity;
    // Physical capabilities read at startup. Leave unreported firmware bandwidth limits unknown.
    struct Hardware {
        uint8_t bands, streams;
        bool he;
    } hardware;
    // Intersection of implementation, board and regulatory capabilities. Width and streams specify maxima.
    struct Enabled {
        uint8_t bands, widthMHz, streams;
        bool ccmp128, wpa2Personal, he;
    } enabled;
    LinkControls controls{};
    LocalPhy phy{};
    BlockAckPolicy blockAck{};
    // Direct peer BA ownership, independent of STA and disabled by default.
    BlockAckPolicy directBlockAck{};

    // Only primary channel numbers in 2.4 and 5 GHz are handled here.
    static uint8_t bandOf(uint8_t primary) {
        return !primary || primary>196 ? 0 : primary<=14 ? Ghz2 : Ghz5;
    }
    bool permits(const Region &map,ChannelSpec ch) const {
        return ch.widthMHz<=enabled.widthMHz &&
               ((ch.band==2 && (enabled.bands&Ghz2)) || (ch.band==5 && (enabled.bands&Ghz5))) &&
               map.permits(ch);
    }
    bool valid() const {
        const auto &i=identity;
        return blockAck.tx<=BlockAckPolicy::Device && blockAck.rx<=BlockAckPolicy::Device &&
               directBlockAck.tx<=BlockAckPolicy::Device && directBlockAck.rx<=BlockAckPolicy::Device &&
               i.vendor && *i.vendor && i.model && *i.model && i.hardwareVersion && *i.hardwareVersion &&
               enabled.bands && !(enabled.bands & ~hardware.bands) &&
               (enabled.widthMHz==20 || enabled.widthMHz==40 || enabled.widthMHz==80 || enabled.widthMHz==160) &&
               enabled.streams && enabled.streams<=hardware.streams && controls.limitedWindow<64 &&
               phy.htEnabled<=1 && !phy.reserved &&
               (!enabled.he || (hardware.he && phy.he() && phy.htEnabled &&
                                (!(enabled.bands&Ghz5) || phy.vht()))) &&
               (!enabled.wpa2Personal || enabled.ccmp128);
    }
    bool same(const RadioDescription &next) const {
        return blockAck.tx==next.blockAck.tx && blockAck.rx==next.blockAck.rx &&
               directBlockAck.tx==next.directBlockAck.tx && directBlockAck.rx==next.directBlockAck.rx &&
               controls==next.controls && hardware.bands==next.hardware.bands && hardware.streams==next.hardware.streams &&
               hardware.he==next.hardware.he && enabled.bands==next.enabled.bands &&
               enabled.widthMHz==next.enabled.widthMHz && enabled.streams==next.enabled.streams &&
               enabled.ccmp128==next.enabled.ccmp128 && enabled.wpa2Personal==next.enabled.wpa2Personal &&
               enabled.he==next.enabled.he && phy==next.phy &&
               !__builtin_strcmp(identity.vendor,next.identity.vendor) &&
               !__builtin_strcmp(identity.model,next.identity.model) &&
               !__builtin_strcmp(identity.hardwareVersion,next.identity.hardwareVersion);
    }
};
}
