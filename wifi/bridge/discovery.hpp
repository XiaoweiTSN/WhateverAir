#pragma once
#include <stdint.h>
#include <stddef.h>
#include "clock.hpp"

// Matches protocols/awdl/discovery.rs repr(C) field by field. Copy templates only at plan handoff.
namespace wa {
struct DirectPeerCaps;
struct DiscoveryTiming {
    uint64_t epoch=0;
    uint16_t number=0, period=16;
    uint8_t presence=4, step=0, count=0, reserved=0;
};
struct DiscoveryPhase {
    uint64_t start,end;
    uint16_t number,counter,down;
    uint8_t index,reserved;
};
struct SyncReference {
    uint8_t master[6];
    uint16_t counter,period,down;
    uint8_t presence,kind;
};
struct PeerSequence {
    uint8_t valid=0,count=0,step=0,reserved=0;
    uint8_t channels[16]{};
    uint8_t classes[16]{};
};
struct Announcement {
    DiscoveryTiming timing{};
    uint8_t local[6]{},master[6]{},bssid[6]{};
    uint8_t primary=0,kind=0;
    uint16_t interval=110,extension=16,sequence=0;
    struct Slot { uint8_t channel,opClass; } slots[16]{};
    uint16_t common=16;
    uint8_t extensions[4]{};
};
static_assert(sizeof(DiscoveryTiming)==16 && sizeof(DiscoveryPhase)==24 && sizeof(SyncReference)==14 &&
              sizeof(PeerSequence)==36 && offsetof(PeerSequence,channels)==4 && offsetof(PeerSequence,classes)==20 &&
              sizeof(Announcement)==80 && offsetof(Announcement,slots)==42 && offsetof(Announcement,common)==74);
template<unsigned N> struct AnnouncementTemplate {
    unsigned size=0;
    uint8_t bytes[N]{};
    bool replace(const uint8_t *p,unsigned n);
};
struct DiscoveryPlan {
#ifdef WA_EVENT_PROBE
    // Transfer with paired election results only. Never synchronize directly from a candidate clock.
    struct Selection {
        uint64_t received=0;
        uint16_t number=0,down=0,delay=0,interval=0,period=0;
    } selection{};
    uint32_t periodicRevision=0,psfRevision=0;
#endif
    // generation covers all configuration writes across reentry. scheduleGeneration tracks schedule
    // changes. Revalidate chosen windows individually. session isolates identity and activation.
    uint64_t generation=0, scheduleGeneration=0, session=0, message=0;
    Announcement air{};
    AnnouncementTemplate<2304> psf{};
    AnnouncementTemplate<2304> once{},periodic{};
    uint32_t bitmap=0,offset=0;
    uint8_t root[6]{};
    bool enabled=false;
};
}

extern "C" bool wa_awdl_phase(const wa::DiscoveryTiming *,uint64_t,wa::DiscoveryPhase *);
extern "C" bool wa_awdl_follow(wa::DiscoveryTiming *,const wa::SyncReference *,uint64_t);
extern "C" bool wa_awdl_template(const uint8_t *,size_t);
// Return submitted length including the 802.11 header but excluding padding, or zero on failure.
extern "C" size_t wa_awdl_read(const uint8_t *,size_t,wa::SyncReference *);
extern "C" void wa_awdl_peer_sequence(const uint8_t *,size_t,wa::PeerSequence *);
extern "C" bool wa_awdl_peer_caps(const uint8_t *,size_t,wa::DirectPeerCaps *);
#ifdef WA_EVENT_PROBE
extern "C" uint8_t wa_awdl_rate_elements(const uint8_t *,size_t);
#endif
extern "C" size_t wa_awdl_write(const wa::Announcement *,uint64_t,const uint8_t *,size_t,uint8_t *,size_t);
extern "C" size_t wa_awdl_encap(const uint8_t *,const uint8_t *,const uint8_t (&)[14],
                                uint16_t,uint16_t,uint8_t *,size_t);
extern "C" size_t wa_awdl_encap_qos(const uint8_t *,const uint8_t *,const uint8_t (&)[14],
                                    uint16_t,uint16_t,uint8_t *,size_t);
extern "C" size_t wa_awdl_decap(const uint8_t *,const uint8_t *,const uint8_t *,size_t,uint8_t *,size_t);

template<unsigned N>
inline bool wa::AnnouncementTemplate<N>::replace(const uint8_t *p,unsigned n) {
    if (n>N || (n && !wa_awdl_template(p,n))) return false;
    if (n) __builtin_memcpy(bytes,p,n);
    if (n<size) __builtin_memset(bytes+n,0,size-n);
    size=n;
    return true;
}
