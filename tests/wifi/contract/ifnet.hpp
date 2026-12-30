#pragma once
#include "bridge/runtime.hpp"
#include <cassert>
#include <cstring>

constexpr uint16_t IFF_UP=1, IFF_RUNNING=64;
struct Net {
    uint16_t flags=0;
    int refs=0;
    uint8_t address[6]{};
    // An interface address change does not rewrite IPConfiguration's cache directly.
    wa::MacAddress cached{};
    bool active=false, deliverLink=true;
    unsigned refreshes=0;
    void attach();
    void link(bool up);
    bool failSet=false,failFlags=false,failRead=false;
    unsigned updates=0;
};
using ifnet_t=Net *;
inline int ifnet_reference(Net *n) { ++n->refs; return 0; }
inline void ifnet_release(Net *n) { assert(n->refs>0); --n->refs; }
inline int ifnet_lladdr_copy_bytes(Net *n,void *address,unsigned size) {
    assert(size==6);
    if (n->failRead) { n->failRead=false; return 12; }
    memcpy(address,n->address,6);
    return 0;
}
inline int ifnet_set_lladdr(Net *n,const void *address,unsigned size) {
    assert(n->refs && size==6 && !(n->flags&IFF_RUNNING));
    if (n->failSet) { n->failSet=false; return 1; }
    memcpy(n->address,address,6);
    ++n->updates;
    return 0;
}
inline int ifnet_set_flags(Net *n,uint16_t val,uint16_t mask) {
    assert(n->refs);
    if (n->failFlags) { n->failFlags=false; return 12; }
    n->flags=(n->flags & ~mask) | val;
    return 0;
}

inline void Net::attach() {
    assert(!ifnet_lladdr_copy_bytes(this,cached.bytes,6) && cached.valid());
}

// Model only link edges received by the OS. On 25G332 a failed XMEDIA query once prevented Link.
// Ordinary MEDIA error 102 has separate fallback and cannot alone establish that address refresh failed.
inline void Net::link(bool up) {
    if (!deliverLink || up==active) return;
    active=up;
    if (up && !ifnet_lladdr_copy_bytes(this,cached.bytes,6)) ++refreshes;
}
