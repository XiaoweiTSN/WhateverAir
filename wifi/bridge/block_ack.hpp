#pragma once
#include "flow.hpp"
#include <stddef.h>

namespace wa {
#ifdef WA_BA_PROBE
// Keep candidate, first beacon and association response observations separate. Local completion cannot
// establish a peer response.
struct BaProbe {
    uint32_t version=1, offered=0, beacon=0, association=0;
    uint32_t txMask=0, txOk=0, txFail=0, singles=0;
    uint32_t actions=0, security=0, denied=0, rejected=0, full=0;
    uint32_t requests=0, responses=0, deletes=0, unmatched=0;
    uint32_t lastCode=0, lastWidth=0, lastTid=0, lastWaitUs=0;
    uint32_t lastRejectSize=0, lastMismatch=0, lastFlags=0, lastSecurity=0, generation=0;
};
#endif
struct Profile;
struct BaMessage {
    uint16_t code,timeout,head,width;
    enum Op : uint8_t { Request, Response, Delete } op;
    uint8_t tid,dialog,flags;
    bool immediate() const { return flags&2; }
    bool fromInitiator() const { return (flags&1)!=0; }
    // On receive, a peer initiator affects local RX BA. On transmit, a local initiator owns TX BA.
    bool byInitiator() const { return op==Request || (op==Delete && fromInitiator()); }
    static constexpr BaMessage request(uint8_t t,uint8_t d,uint16_t ssn,uint8_t w) {
        return {0,0,ssn,w,Request,t,d,2};
    }
    static constexpr BaMessage response(uint8_t t,uint8_t d,uint16_t status,uint16_t to,uint16_t w) {
        return {status,to,0,uint16_t(status ? 0 : w),Response,t,d,2};
    }
    static constexpr BaMessage delba(uint8_t t,uint8_t reason,bool asInitiator) {
        return {reason,0,0,0,Delete,t,0,uint8_t(asInitiator ? 1u : 0u)};
    }
};
static_assert(sizeof(BaMessage)==12 && offsetof(BaMessage,op)==8);
extern "C" {
bool wa_wifi_read_ba(const Profile *,const uint8_t *,const uint8_t *,size_t,BaMessage *);
size_t wa_wifi_write_ba(const Profile *,const uint8_t *,const BaMessage *,uint16_t,uint8_t *,size_t);
bool wa_wifi_read_ba_peer(const uint8_t *,const uint8_t *,const uint8_t *,const uint8_t *,size_t,BaMessage *);
size_t wa_wifi_write_ba_peer(const uint8_t *,const uint8_t *,const uint8_t *,const BaMessage *,uint16_t,uint8_t *,size_t);
}

// epoch identifies a negotiation within a connection. head is the 12-bit starting sequence and width counts
// MPDUs. Each TID negotiates local RX and TX independently.
struct Agreement {
    Flow flow;
    uint64_t epoch;
    uint16_t head;
    uint8_t width;
    bool transmit;
    bool valid() const {
        return flow.valid() && epoch && head<4096 && width && width<=64;
    }
    bool operator==(const Agreement &other) const {
        return flow.owner==other.flow.owner && flow.path==other.flow.path && epoch==other.epoch &&
               head==other.head && width==other.width && transmit==other.transmit;
    }
};

// STA and direct links defer automatic renegotiation only on local installation rejection or explicit peer
// refusal.
inline constexpr uint64_t baRefusalUs=3000000;

inline bool baExpired(uint64_t now,uint64_t since,uint64_t timeoutUs) {
    return timeoutUs && now>=since && now-since>=timeoutUs;
}

struct CompressedBar {
    uint8_t tid;
    uint16_t ssn;
};
// Validate a 20-byte single-TID 802.11 Compressed BAR addressed to us. The caller verifies transmitter A2.
inline bool readCompressedBar(const uint8_t *local,const uint8_t *p,unsigned n,CompressedBar &out) {
    if (!p || n!=20 || *p!=0x84 || (p[1]&~8u) || p[16]!=4 || (p[17]&15) || (p[18]&15) ||
        __builtin_memcmp(p+4,local,6)) return false;
    const unsigned tid=p[17]>>4;
    if (tid>=8) return false;
    out={uint8_t(tid),uint16_t((p[18]>>4)|(uint16_t(p[19])<<4))};
    return true;
}

// Validate immediate Block Ack requests. Return 38 on error or 0 with the window limited to capWidth.
inline uint16_t baCheckRequest(const BaMessage &m,uint16_t maxRequest,uint8_t capWidth,uint8_t &width) {
    const uint16_t requested=m.width ? m.width : maxRequest;
    if (!m.immediate() || requested>maxRequest) return 38;
    width=uint8_t(requested<capWidth ? requested : capWidth);
    return 0;
}

// Validate immediate Block Ack responses. On success, limit the TX window to the peer's maximum.
inline bool baAcceptResponse(const BaMessage &m,uint16_t maxResponse,uint8_t &width) {
    if (m.code || !m.immediate() || !m.width || m.width>maxResponse) return false;
    if (m.width<width) width=uint8_t(m.width);
    return true;
}

// Match all active parameters when the peer repeats an ADDBA request with the same dialog token.
inline bool baMatchesActive(const Agreement &active,uint16_t activeTimeout,
                            const BaMessage &m,uint8_t grantedWidth) {
    return activeTimeout==m.timeout && active.head==m.head && active.width==grantedWidth;
}
}
