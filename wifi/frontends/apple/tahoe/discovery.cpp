#include "discovery.hpp"

namespace wa::tahoe {
namespace {
uint32_t read(const uint8_t *p) {
    uint32_t v;
    __builtin_memcpy(&v,p,4);
    return v;
}
bool valid(const uint8_t *p) {
    MacAddress mac{};
    __builtin_memcpy(mac.bytes,p,6);
    return mac.valid();
}
// Encode 20/40/80 MHz using IEEE 802.11 Annex E global operating classes as in Apple AWDL.
uint8_t operatingClass(unsigned ch,uint8_t width=20,bool above=true) {
    if (ch>=1 && ch<=13) return 81;
    if (ch>=36 && ch<=48 && !(ch%4)) {
        if (width>=80) return 128;
        if (width>=40) return ((ch==36 || ch==44) && above) ? 116 : ((ch==40 || ch==48) && !above) ? 117 : 115;
        return 115;
    }
    if (ch>=149 && ch<=165 && (ch-149)%4==0) {
        if (ch==165) return 125;
        if (width>=80) return 128;
        if (width>=40) return ((ch==149 || ch==157) && above) ? 126 : ((ch==153 || ch==161) && !above) ? 127 : 124;
        return 124;
    }
    return 0;
}
// On 25G332 setChannelSequenceUnconditional writes the low nibble at +4. The high nibble holds coexistence
// flags. buildAWDLChanSequence checks width only with entry bit 16 set. 0x10 selects 5 GHz alone. Use
// effective local width when unspecified. Keep lower-band and legacy channel-only entries at 20 MHz.
unsigned scheduleWidth(const uint8_t *data,uint32_t flags) {
    if (!data[6]) return 20;
    if (flags&0x10000u) return (flags&0xc00u) ? 80u : (flags&4u) ? 40u : 20u;
    const auto limit=data[4]&15u;
    return limit==1 ? 20u : limit==2 ? 40u : 80u;
}
}

// Match 25G332 callers. Legacy sizeof values truncate 116, 126 and 135.
#define WA_PARAMETERS(X) X(116,timing) X(117,enabled) X(118,extensions) X(122,election) \
    X(125,bssid) X(126,metric) X(129,channels) X(132,primary) X(134,sync) X(135,thresholds) \
    X(136,presence) X(155,electionParams) X(205,secondary) X(208,afTx) X(213,rate)
unsigned DiscoverySettings::size(unsigned id) {
#define WA_LENGTH(id,field) case id: return sizeof(Parameters::field);
    switch (id) {
        WA_PARAMETERS(WA_LENGTH)
        case 1: return 40;
        case 13: case 130: return 8;
        case 143: return 464;
        case 229: return 44;
        default: return 0;
    }
#undef WA_LENGTH
}
uint32_t *DiscoverySettings::entry(unsigned id) {
#define WA_ENTRY(id,field) case id: return values.field;
    switch (id) {
        WA_PARAMETERS(WA_ENTRY)
        default: return nullptr;
    }
#undef WA_ENTRY
}
#undef WA_PARAMETERS

bool DiscoverySettings::get(unsigned id,void *out,unsigned n) {
    if (!out || !n || n!=size(id)) return false;
    // On 25G332 name and RUN belong to the published AWDL role independently of STA and sync switch 117.
    if (id==1) {
        uint32_t name[10]={1,4};
        __builtin_memcpy(name+2,"awdl",4);
        __builtin_memcpy(out,name,n);
        return true;
    }
    if (id==13) {
        const uint32_t state[]={1,4};
        __builtin_memcpy(out,state,n);
        return true;
    }
    if (id==130) {
        const uint32_t peers[]={1,Counters::peers};
        __builtin_memcpy(out,peers,n);
        return true;
    }
    const auto *v=entry(id);
    if (!v || !v[0]) return false;
    __builtin_memcpy(out,v,n);
    return true;
}

#ifdef WA_EVENT_PROBE
bool DiscoverySettings::unmatched() const {
    const auto *requested=reinterpret_cast<const uint8_t *>(values.sync)+8;
    return values.sync[1]==1 && !selected && valid(requested) &&
           __builtin_memcmp(requested,plan.air.local,6);
}
#endif

void DiscoverySettings::masters() {
    auto &air=plan.air;
    const auto *requested=reinterpret_cast<const uint8_t *>(values.sync)+8;
    const auto *top=reinterpret_cast<const uint8_t *>(values.electionParams)+22;
    const bool external=(values.sync[1]!=1 || selected) && valid(requested);
    const auto *parent=external ? requested : air.local;
    const auto *root=valid(top) ? top : parent;
    if (__builtin_memcmp(air.master,parent,6) || __builtin_memcmp(plan.root,root,6))
        ++plan.scheduleGeneration;
    __builtin_memcpy(air.master,parent,6);
    __builtin_memcpy(plan.root,root,6);
}

void DiscoverySettings::resetTemplates(bool keepPsf) {
    advertised={};
#ifdef WA_EVENT_PROBE
    proposed=plan.selection={};
#endif
    selected=false;
    __builtin_memset(values.electionParams,0,sizeof values.electionParams);
    masters();
    if (!keepPsf) plan.psf.replace(nullptr,0);
    refresh=keepPsf ? Refresh::Paused : Refresh::None;
    plan.once.replace(nullptr,0);
    plan.periodic.replace(nullptr,0);
    plan.bitmap=plan.offset=0;
    ++plan.session;
}

void DiscoverySettings::finishRefresh() {
    if (refresh==Refresh::Paused || refresh==Refresh::Mode) plan.psf.replace(nullptr,0);
    refresh=Refresh::None;
}

// 25G332 setAwdlSyncState sends 151, 117(0), 134, election parameters 155 and 117(1). Only this refreshed
// PSF survives the pause. Expire old one-shot and automatic MI at 117(0).
void DiscoverySettings::advanceRefresh(unsigned id) {
    if (id==151) refresh=plan.psf.size ? Refresh::Written : Refresh::None;
    else if (id==117 && !plan.enabled) resetTemplates(refresh==Refresh::Written);
    else if (id==134 && refresh==Refresh::Paused) refresh=Refresh::Mode;
    else if (id==155 && refresh==Refresh::Mode) return;
    else if (id==117 && plan.enabled && refresh==Refresh::Mode) refresh=Refresh::None;
    else finishRefresh();
}

bool DiscoverySettings::address(const MacAddress &value) {
    if (!value.valid()) return false;
    if (__builtin_memcmp(plan.air.local,value.bytes,6)) {
        resetTemplates();
        __builtin_memcpy(plan.air.local,value.bytes,6);
        masters();
        ++plan.generation;
    }
    return true;
}

void DiscoverySettings::sleep() {
    resetTemplates();
    values.enabled[2]=0;
    __builtin_memset(values.sync,0,sizeof values.sync);
    values.sync[0]=values.sync[1]=1;
    plan.enabled=false;
    masters();
    ++plan.generation;
}

bool DiscoverySettings::schedule(const uint8_t *data,const Region &map) {
    const auto count=data[5];
    // The control plane holds 32 entries but scheduling and announcements execute only 16. Preserve the old
    // plan on rejection.
    if (!count || count>16 || data[7]==255) return false;
    Announcement::Slot slots[16]{};
    for (unsigned i=0;i<count;++i) {
        const auto *p=data+12+12*i;
        const uint32_t ch=read(p+4),flags=read(p+8);
        if (!ch || ch==0xff || ch==UINT32_MAX) continue;
        const uint8_t band=ch<=14 ? 8 : 16;
        if (!operatingClass(ch) || !map.permits(ch) || ((flags&0x2018) && (flags&0x2018)!=band))
            return false;
        uint8_t opClass=operatingClass(ch);
        if (ch>14 && ch!=165) {
            const auto want=scheduleWidth(data,flags);
            const bool above=ch==36 || ch==44 || ch==149 || ch==157;
            if (want>=80 && map.supportsWidth(ch,80)) opClass=operatingClass(ch,80);
            else if (want>=40 && map.supportsWidth(ch,40)) opClass=operatingClass(ch,40,above);
        }
        slots[i]={uint8_t(ch),opClass};
    }
    auto &air=plan.air;
    if (air.timing.count!=count || air.timing.step!=data[7]+1 ||
        __builtin_memcmp(air.slots,slots,sizeof slots)) ++plan.scheduleGeneration;
    __builtin_memcpy(air.slots,slots,sizeof slots);
    air.timing.count=count;
    air.timing.step=data[7]+1;
    return true;
}

bool DiscoverySettings::set(unsigned id,const void *raw,unsigned n,const Region &map,uint64_t now) {
    const auto *p=static_cast<const uint8_t *>(raw);
    if (id==229) {
        // programChipWithNewMaster supplies 44 bytes starting with window data. Read only the direct parent
        // at +0x26. Keep no pointers, never substitute cache time for reception and leave current TX
        // intact.
        advertised={};
        if (!p || n!=size(id) || !valid(p+38) || !__builtin_memcmp(p+38,plan.air.local,6))
            return false;
        __builtin_memcpy(advertised.bytes,p+38,6);
#ifdef WA_EVENT_PROBE
        // Request 229 on 25G332 lacks a version. Preserve raw delay words without guessing units.
        const auto word=[&](unsigned i) {
            uint16_t value;
            __builtin_memcpy(&value,p+i,2);
            return value;
        };
        proposed={now,word(0),word(2),word(4),word(6),word(10)};
#endif
        return true;
    }
    const auto candidate=advertised;
    if (id==134 || id==155) advertised={};
    auto *dest=entry(id);
    if (!dest || !raw || n!=size(id)) return false;
    const uint32_t v=read(p+4);
    auto &a=plan.air;
    auto &t=a.timing;
    switch (id) {
    case 116: {
        const auto unit=read(p+8),extension=read(p+12),interval=read(p+16);
        if (v<1 || v>unit || unit<8 || unit>64 || extension>65535 || !interval || interval>65535)
            return false;
        if (unit!=t.period) { t.epoch=now; t.number=0; ++plan.session; }
        t.period=uint16_t(unit);
        a.common=uint16_t(v);
        a.extension=uint16_t(extension);
        a.interval=uint16_t(interval);
        break;
    }
    case 117: {
        const auto enable=read(p+8);
        if (enable>1) return false;
        if (enable && !plan.enabled) { ++plan.session; t.epoch=now; t.number=0; }
        plan.enabled=enable!=0;
        break;
    }
    case 118:
        for (unsigned i=4;i<20;i+=4) if (read(p+i)>255) return false;
        for (unsigned i=0;i<4;++i) a.extensions[i]=p[4+i*4];
        break;
    case 125:
        if (!valid(p+4)) return false;
        if (values.bssid[0] && __builtin_memcmp(a.bssid,p+4,6)) resetTemplates();
        __builtin_memcpy(a.bssid,p+4,6);
        break;
    case 129: if (!schedule(p,map)) return false; break;
    case 132: case 205:
        if (v && (!operatingClass(v) || !map.permits(v))) return false;
        if (id==132) a.primary=uint8_t(v);
        break;
    // The manager may skip configure in mode 0. Only 117 controls enablement.
    case 134:
        if (v>3) return false;
        // Automatic election also uses mode 1. Match the parent from this 229.
        selected=v==1 && candidate.valid() && !__builtin_memcmp(candidate.bytes,p+8,6);
#ifdef WA_EVENT_PROBE
        plan.selection=selected ? proposed : DiscoveryPlan::Selection{};
#endif
        if (__builtin_memcmp(a.master,p+8,6) || (v==1 && !selected))
            __builtin_memset(values.electionParams,0,sizeof values.electionParams);
        break;
    case 136:
        if (v>63) return false;
        if (t.presence!=v) ++plan.scheduleGeneration;
        t.presence=uint8_t(v);
        break;
    default: break;
    }
    __builtin_memcpy(dest,p,n);
    dest[0]=1;
    if (id==134 || id==155) masters();
    advanceRefresh(id);
    ++plan.generation;
    return true;
}

bool DiscoverySettings::payload(unsigned id,const uint8_t *p,unsigned n,const uint8_t *request) {
    if (id==151) {
        if (!plan.psf.replace(p,n)) return false;
    } else {
        if ((id!=225 && id!=149) || !request || (!n && id==149)) return false;
        // Replace only the broadcast template. Unicast keeps destinations and completion ownership
        // separately.
        if (n) {
            for (unsigned i=4;i<10;++i) if (request[i]!=0xff) return false;
            if (!values.bssid[0] || __builtin_memcmp(request+22,plan.air.bssid,6)) return false;
        }
        if (id==225) {
            if (!plan.periodic.replace(p,n)) return false;
            plan.bitmap=n ? read(request+16) : 0;
            plan.offset=n ? read(request+12) : 0;
        } else {
            if (!plan.once.replace(p,n)) return false;
            ++plan.message;
        }
    }
#ifdef WA_EVENT_PROBE
    if (id==151) ++plan.psfRevision;
    if (id==225) ++plan.periodicRevision;
#endif
    advanceRefresh(id);
    ++plan.generation;
    return true;
}
}
