#pragma once
#include "runtime.hpp"

namespace wa {
// The target selects association mode and per-direction BA capabilities. Size reorder storage for all
// sessions.
template<bool Enabled> struct ReceiveStorage {
    HostReorder *get() { return nullptr; }
};
template<> struct ReceiveStorage<true> {
    HostReorder windows{};
    HostReorder *get() { return &windows; }
};
#ifdef WA_AWDL
template<bool Enabled> struct DirectReceiveStorage {
    DirectReorder *get() { return nullptr; }
};
template<> struct DirectReceiveStorage<true> {
    DirectReorder windows{};
    DirectReorder *get() { return &windows; }
};
#endif
template<StationMode Mode,BlockAckPolicy::Owner Tx=BlockAckPolicy::Disabled,
         BlockAckPolicy::Owner Rx=BlockAckPolicy::Disabled,
         BlockAckPolicy::Owner DirectTx=BlockAckPolicy::Disabled,
         BlockAckPolicy::Owner DirectRx=BlockAckPolicy::Disabled>
class StationSetup {
    ReceiveStorage<Rx==BlockAckPolicy::Host> storage{};
#ifdef WA_AWDL
    DirectReceiveStorage<DirectRx==BlockAckPolicy::Host> directStorage{};
#endif
public:
    static constexpr BlockAckPolicy owners{Tx,Rx};
    static constexpr BlockAckPolicy directOwners{DirectTx,DirectRx};
    Runtime *apply(Runtime *runtime,const ScanSchedule &scans) {
        if (!runtime) return nullptr;
        runtime->background=scans;
        runtime->mode=Mode;
        runtime->reorder=storage.get();
#ifdef WA_AWDL
        runtime->directReorder=directStorage.get();
#endif
        return runtime;
    }
};
}
