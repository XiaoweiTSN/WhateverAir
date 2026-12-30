#pragma once

#include "channel.hpp"
#include <stddef.h>

extern "C" uint8_t wa_control(uint8_t *, size_t, uint32_t, uint64_t, uint64_t, uint32_t);

extern "C" uint64_t wa_visit(uint8_t *,size_t,uint64_t,uint64_t,uint32_t,uint64_t,uint64_t,uint64_t,uint8_t);

namespace wa {
// Owned by the sole device task across sleep. Operation IDs increase monotonically. Keep short hardware
// sequences outside the core.
enum class Step : uint32_t {
    Init, Scan, Complete, Cancel, FailScan, Return, Join, Tuned, Open, Secure, AbortJoin,
    Beacon, Handshake, Pair, Group, Installed, Rejected, Leave, Data, Eapol, Address, Report,
    Stop, Quiet, Resume, TimedOut, Receive, AcceptResult, Vacant, Advance,
    AwayState, Revoke, Returning, VisitTx, Restore, Announce, Direct, Indication, DirectGroup,
    ScanStarted, OwnsScan, KeepScanHome, KeepVisitHome, Rejoin
};
struct VisitScope {
    uint64_t session=0;
    uint8_t uses=0;
    static constexpr uint8_t announce=1,indication=2,group=4,data=8,all=15;
    bool valid() const { return session && uses && !(uses&~all); }
    bool allows(uint8_t bit) const { return valid() && (uses&bit)==bit; }
};
enum class AwayPhase : uint8_t {
    Invalid, Free, Away=6, Home=9
};
enum class Tick : uint8_t { Invalid, Current, Expired };
class Control {
    alignas(8) uint8_t state[768]{};
    bool alive = false;
public:
    Control() = default;
    Control(const Control &) = delete;
    Tick advance(uint64_t now,uint64_t operation) {
        if (!alive) return Tick::Invalid;
        return static_cast<Tick>(wa_control(state,sizeof state,uint32_t(Step::Advance),operation,now,0));
    }
    uint64_t reserve(uint64_t id,uint64_t peer,ChannelSpec ch,uint64_t start,uint64_t end,uint64_t returnBy,
                     VisitScope scope={}) {
        if (!alive || (peer ? scope.session || scope.uses : !scope.valid())) return 0;
        return wa_visit(state,sizeof state,id,peer ? peer : scope.session,ch.packed(),start,end,returnBy,
                        peer ? 1 : uint8_t(0x80|scope.uses));
    }
    uint64_t grant(uint64_t id,ChannelSpec ch,uint64_t start,uint64_t end) {
        return alive ? wa_visit(state,sizeof state,id,0,ch.packed(),start,end,0,0) : 0;
    }
    bool scanReturned(uint64_t id,ChannelSpec actual,uint64_t now,uint32_t restUs) {
        // Device samples may follow this tick. Zero rest has no deadline.
        if (!restUs) return apply(Step::Return,id,0,actual);
        const auto until=UINT64_MAX-now<restUs ? UINT64_MAX : now+restUs;
        return apply(Step::Return,id,until,actual);
    }
    AwayPhase away() {
        if (!alive) return AwayPhase::Invalid;
        return static_cast<AwayPhase>(wa_control(state,sizeof state,uint32_t(Step::AwayState),0,0,0));
    }
    bool apply(Step step, uint64_t id = 0, uint64_t stamp = 0, ChannelSpec channel = {}) {
        if (step==Step::Advance || step==Step::AwayState || (step==Step::Init)==alive) return false;
        if (!wa_control(state, sizeof state, static_cast<uint32_t>(step), id, stamp, channel.packed()))
            return false;
        alive = true;
        return true;
    }
};
}
