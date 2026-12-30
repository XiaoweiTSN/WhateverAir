#pragma once
#ifdef WA_EVENT_PROBE
#include <stdint.h>

namespace wa {
// Raw device ticks measure interframe spacing independently of host time. Zero is valid.
struct EchoReception {
    uint64_t us=0;
    uint32_t tick=0;
    uint8_t source=0,lane=255;
    bool present=false;
    // Populate on synchronous RX only. Never attribute asynchronously drained frames.
    enum Reject : uint8_t { None, Retiring, Invalid, Permission, Backlog, Window, Delivery } reject=None;
    uint16_t head=0xffff;
    // Even on rejected admission or delivery, correlate probes with locally transmitted packets.
    uint64_t rejectedTag=0;
};

// Inspect only marked local IPv4 echo traffic using borrowed decapsulated Ethernet frames. Omit addresses,
// system ICMP IDs, other traffic and payload.
struct EchoTrace {
    static constexpr unsigned capacity=256;
    enum Stage : uint8_t { Offer=1, Complete, Reorder, Deliver, Input };
    enum : uint8_t { Held=4, Retry=8, Expired=16 };
    uint32_t version=2,generation=0,total=0,reserved=0;
    struct Event {
        uint64_t owner,tag,firstUs,atUs;
        uint16_t sn,head,next;
        uint8_t stage,flags;
        uint32_t tick;
        uint8_t present,lane;
        uint16_t reserved;
    } events[capacity]{};
    uint64_t stampUs=0;

    // Require a 32-bit measurement ID, 16-bit echo sequence, fixed header, no fragmentation and matching
    // length.
    static uint64_t key(const uint8_t *p,unsigned n,bool reply) {
        if (!p || n<58 || (p[0]&1) || p[12]!=8 || p[13] || p[14]!=0x45 || p[23]!=1 ||
            (p[20]&0xbf) || p[21] || unsigned(p[16])*256u+p[17]!=n-14 ||
            p[34]!=(reply ? 0 : 8) || p[35] || __builtin_memcmp(p+42,"WAEcho01",8)) return 0;
        const auto run=uint32_t(p[50])<<24 | uint32_t(p[51])<<16 | uint32_t(p[52])<<8 | p[53];
        const auto seq=unsigned(p[40])*256+p[41];
        if (!run || !seq || p[40]!=p[54] || p[41]!=p[55] ||
            (p[56]^p[54])!=255 || (p[57]^p[55])!=255) return 0;
        return (uint64_t(run)<<16)|seq;
    }
    uint64_t offered(uint64_t owner,uint64_t tag) const {
        if (!owner || !tag) return 0;
        const unsigned span=total<capacity ? total : capacity;
        for (unsigned i=0;i<span;++i) {
            const auto &e=events[(total-1-i)%capacity];
            if (e.tag==tag && e.owner==owner && e.stage==Offer) return tag;
        }
        return 0;
    }
    void note(Stage stage,uint64_t owner,uint64_t tag,uint64_t first,uint64_t at,
              uint8_t flags=0,uint16_t sn=0,uint16_t head=0,uint16_t next=0,
              const EchoReception *rx=nullptr) {
        if (!owner || !tag || !at) return;
        // Require a local TX record beyond a matching prefix. Skip overwritten records.
        if (stage!=Offer && !offered(owner,tag)) return;
        if (rx) flags|=rx->source;
        events[total++%capacity]={owner,tag,rx ? rx->us : first,at,sn,head,next,stage,flags,
            rx && rx->present ? rx->tick : 0u,uint8_t(rx && rx->present),rx ? rx->lane : uint8_t(255),0};
    }
};
static_assert(sizeof(EchoTrace::Event)==48 && sizeof(EchoTrace)==12312);
}
#endif
