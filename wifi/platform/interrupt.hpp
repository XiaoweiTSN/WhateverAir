#pragma once
#include "bridge/signal.hpp"
#include <stdint.h>

namespace wa {
// Storage lives with the PCI service. Bit 0 permits entry, the next 31 count active calls and high bits
// identify boots. Only the device task opens and closes. Callbacks avoid its lock, queues and removable
// BARs.
class InterruptGate {
    alignas(8) uint64_t state=0;
    Signal sink{};
    static constexpr uint64_t refs=0xfffffffeULL;
public:
    bool open(Signal next) {
        const auto current=__atomic_load_n(&state,__ATOMIC_ACQUIRE);
        if (uint32_t(current) || !next.context || !next.invoke || (current>>32)==UINT32_MAX)
            return false;
        sink=next;
        __atomic_store_n(&state,current+(1ULL<<32)+1,__ATOMIC_RELEASE);
        return true;
    }
    void close() {
        __atomic_fetch_and(&state,~uint64_t(1),__ATOMIC_ACQ_REL);
    }
    bool quiet() const {
        return uint32_t(__atomic_load_n(&state,__ATOMIC_ACQUIRE))==0;
    }
    bool raise() {
        uint64_t old=__atomic_load_n(&state,__ATOMIC_ACQUIRE);
        const auto generation=old>>32;
        do {
            if (!(old&1) || (old&refs)==refs || (old>>32)!=generation) return false;
        } while (!__atomic_compare_exchange_n(&state,&old,old+2,true,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED));
        sink.invoke(sink.context);
        __atomic_fetch_sub(&state,2ULL,__ATOMIC_RELEASE);
        return true;
    }
};
}
