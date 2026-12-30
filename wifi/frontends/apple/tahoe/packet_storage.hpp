#pragma once
#include <stdint.h>

namespace wa::tahoe {
// Direct pools use one fixed-size buffer. The manager adds offsets to the base. Apply offsets only when
// accessing frames.
struct PacketStorage {
    static constexpr unsigned capacity=2048;
    template<class Wireless,class Pool,class Descriptor,class Packet>
    static bool bind(Pool *pool,Descriptor *d,Packet **out) {
        if (!out) return false;
        *out=nullptr;
        if (!pool || !d) return false;
        auto *p=new Wireless;
        if (!p) return false;
        if (!p->initWithPool(pool,d,0)) {
            p->release();
            return false;
        }
        *out=p;
        return true;
    }
    template<class Packet> static uint8_t *base(Packet &p) {
        return p.getPacketBufferCount()==1 ? reinterpret_cast<uint8_t *>(p.getDataVirtualAddress()) : nullptr;
    }
    template<class Packet> static uint8_t *frame(Packet &p,unsigned length) {
        if (length>capacity || length!=p.getDataLength()) return nullptr;
        auto *first=base(p);
        if (!first) return nullptr;
        const auto offset=p.getDataOffset();
        return offset<=capacity-length ? first+offset : nullptr;
    }
};
}
