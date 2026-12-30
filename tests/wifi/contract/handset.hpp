#pragma once
#include "wlan.hpp"
#include "bridge/port.hpp"
#include <cstdio>
#include <utility>

namespace discovery_tests::phone {
using namespace wlan;
constexpr unsigned tu=1024, slotUs=64*tu;

// The phone maintains its own EAW start and 16-bit AW count regardless of lost MI or rejected 41.
struct Clock {
    uint64_t epoch;
    uint16_t first;
    uint16_t counter(uint64_t us) const {
        assert(us>=epoch);
        return uint16_t(first+(us-epoch)/(16*tu));
    }
    unsigned index(uint64_t us) const { return counter(us)/4%16; }
    uint64_t slotStart(uint64_t us) const {
        assert(us>=epoch);
        return us-(us-epoch)%slotUs;
    }
    uint8_t down(uint64_t us) const {
        const auto elapsed=(us-epoch)%slotUs;
        const auto left=(slotUs-elapsed)/tu;
        return uint8_t(left ? left : 1);
    }
    void stamp(Bytes &frame,uint64_t us) const {
        const auto aw=counter(us);
        frame[72]=uint8_t(aw);
        frame[73]=uint8_t(aw>>8);
        frame[44]=down(us);
        frame[45]=0;
    }
};

// The sender encodes both tables. Capabilities are independent of Apple 143.
inline Bytes mi(MacAddress from,MacAddress root,const uint8_t *bssid,uint8_t channel,
                const uint8_t (&wire)[16],const uint8_t (&classes)[16],
                bool withHt=true,bool withVht=true,bool ht40=true) {
    Bytes v(160,0);
    v[0]=0xd0;
    memset(v.data()+4,255,6);
    memcpy(v.data()+10,from.bytes,6);
    memcpy(v.data()+16,bssid,6);
    const uint8_t sig[]={127,0,23,242,8,16,3};
    memcpy(v.data()+24,sig,sizeof sig);
    v[40]=4; v[41]=73; v[43]=channel; v[46]=channel; v[48]=16;
    v[50]=110; v[53]=24; v[54]=16; v[56]=16;
    memset(v.data()+60,3,4);
    memcpy(v.data()+64,root.bytes,6);
    v[70]=4;
    v[116]=18; v[117]=41;
    for (const auto at:{76u,119u}) {
        const uint8_t prefix[]={15,3,0,3,255,255};
        memcpy(v.data()+at,prefix,6);
        for (unsigned i=0;i<16;++i) {
            v[at+6+2*i]=wire[i];
            v[at+7+2*i]=classes[i];
        }
    }
    if (withHt)
        v.insert(v.end(),{7,8,0,0,0,uint8_t(ht40 ? 0xef : 0x2d),0x01,0x17,0xff,0xff,0});
    if (withVht)
        v.insert(v.end(),{17,14,0,191,12,0xb2,0x01,0x80,0x33,0xfa,0xff,0,0,0xfa,0xff,0,0});
    return v;
}

#include "../protocols/awdl/replay/field/iphone.inc"

// Model only captured channel blocks. ACKs depend on receiver clock and actual listening geometry.
inline ChannelSpec spec(uint8_t channel,uint8_t cls) {
    if (channel==36 && cls==116) return {5,36,38,40};
    if ((channel==149 || channel==161) && cls==128) return {5,channel,155,80};
    return ChannelSpec(channel);
}

struct Handset {
    Clock clock{};
    MacAddress address,root;
    uint8_t bssid[6],wire[16],op[16];
    unsigned emitted=0,missed=0;
    struct Delivery { uint64_t at; ChannelSpec channel; Bytes packet; };
    std::vector<Delivery> received,announcements;
    Handset(MacAddress peer,const uint8_t *network) : address(peer),root(peer) {
        memcpy(bssid,network,6);
        memcpy(wire,full,16);
        memcpy(op,classes,16);
    }
    ChannelSpec channel(uint64_t at) const {
        const auto i=clock.index(at);
        return spec(wire[i],op[i]);
    }
    Bytes emit(uint64_t at,const Sample *record=nullptr) {
        auto frame=mi(address,root,bssid,channel(at).primary,wire,op);
        ++emitted;
        frame[22]=uint8_t(emitted<<4);
        frame[23]=uint8_t(emitted>>4);
        if (record) {
            frame[72]=uint8_t(record->counter);
            frame[73]=uint8_t(record->counter>>8);
            frame[44]=record->down;
        } else clock.stamp(frame,at);
        return frame;
    }
    // Broadcast has no ACK. The phone checks its own listening slots, bandwidth and on-air headers.
    void listen(uint64_t at,ChannelSpec rf,const uint8_t *p,unsigned n) {
        const uint8_t all[]={255,255,255,255,255,255};
        const uint8_t sig[]={127,0,23,242,8,16};
        if (!rf.primary || channel(at)!=rf || n<40 || *p!=0xd0 || memcmp(p+4,all,6) ||
            memcmp(p+16,bssid,6) || memcmp(p+24,sig,sizeof sig)) return;
        announcements.push_back({at,rf,Bytes(p,p+n)});
    }
    bool receive(uint64_t at,ChannelSpec rf,const uint8_t *p,unsigned n) {
        if (!rf.primary || channel(at)!=rf || n<24 || memcmp(address.bytes,p+4,6)) {
            ++missed;
            return false;
        }
        if (*p!=0xd0) {
            const unsigned hdr=*p==0x88 ? 26 : 24;
            const uint8_t llc[]={170,170,3,0,23,242,8,0,3,4};
            assert((*p==8 || *p==0x88) && !(p[1]&3) && n>hdr+16 &&
                   !memcmp(bssid,p+16,6) && !memcmp(p+hdr,llc,sizeof llc));
            Bytes packet(p+4,p+16);
            packet.insert(packet.end(),p+hdr+14,p+n);
            received.push_back({at,rf,std::move(packet)});
        }
        return true;
    }
};

// Collect mismatches across the batch and fail at the end. Protocol invariants still assert immediately.
inline unsigned failures=0;
inline int result() {
    std::fflush(stdout);
    std::fprintf(stderr,"END All scenarios complete, unmet availability assertions %u\n",failures);
    return failures ? 1 : 0;
}
inline bool check(bool ok,const char *name,const char *what) {
    if (!ok) {
        ++failures;
        std::fprintf(stderr,"FAIL %s  %s\n",name,what);
    }
    return ok;
}
}
