#pragma once
#include "bridge/direct_channel.hpp"
#include "infra_accounting.hpp"
#include "action_time.hpp"

namespace wa::tahoe {
// 25G332 fillInCacheParams reads the original peer sequence and filters it through isValidChannel before
// 143. Differences can reflect filtering rather than stale cache. Never replace an authorized plan with
// these observations.
struct PeerReading {
    enum { Missing, Uncached, Malformed, Valid };
    uint32_t status=Missing,count=0,filtered=0;
    uint64_t sync=0;
    uint8_t slots[32]{};
    void copy(const void *values,unsigned n) {
        status=Malformed;
        if (!values || !n || n>sizeof slots) return;
        const auto *p=static_cast<const uint8_t *>(values);
        for (unsigned i=0;i<n;++i) {
            uint32_t item[3];
            __builtin_memcpy(item,p+12*i,sizeof item);
            const auto ch=item[1],band=item[2]&0x2018;
            if (!ch || ch==255 || ch==UINT32_MAX) continue;
            if (item[0]!=1 || ch>255) return;
            if (band && band!=(ch<=14 ? 8u : 16u)) filtered|=1u<<i;
            slots[i]=uint8_t(ch);
        }
        count=n;
        status=Valid;
    }
};

// Track SET 129 separately from shared plan generations. Keep table width limits and raw entry flags. Use
// the configuration lock for recording and copying. Distinguish repeats, sequence changes and rejections.
struct ScheduleReading {
    uint64_t atUs=0,accepted=0,refused=0,changes=0;
    uint32_t count=0,step=0;
    uint8_t channels[32]{};
    uint32_t options=0,encoding=0,flags[32]{};
    void note(const uint8_t *raw,uint64_t now,bool ok) {
        if (!ok) { ++refused; return; }
        const unsigned n=raw[5],stride=1u+raw[7];
        bool changed=count!=n || step!=stride || options!=raw[4] || encoding!=raw[6];
        options=raw[4];
        encoding=raw[6];
        for (unsigned i=0;i<sizeof channels;++i) {
            const auto ch=i<n ? raw[16+i*12] : 0;
            const auto value=ch==255 ? 0u : unsigned(ch);
            uint32_t bits=0;
            if (value) __builtin_memcpy(&bits,raw+20+i*12,4);
            changed|=channels[i]!=value || flags[i]!=bits;
            flags[i]=bits;
            channels[i]=uint8_t(value);
        }
        atUs=now;
        ++accepted;
        changes+=changed;
        count=n;
        step=stride;
    }
};
struct MonitorTrace {
    static constexpr uint32_t format=6;
    uint32_t version=format,generation=0,stampLo=0,stampHi=0,available=0,samples=0,compared=0,different=0;
    uint64_t packets[5]{};
    struct Comparison {
        uint32_t at,session,key,status,diff,systemCount,cachedCount,filtered,syncLo,syncHi,atHi;
        uint8_t system[32],cached[32];
    } peer[Counters::peers]{},lastDiff{};
    uint32_t unavailable=0;
    // Raw 64-bit IfRate, IfTrRate and IfRatMax in order. Sample alongside packet counters.
    uint64_t rates[3]{};
    struct Rate {
        uint64_t at,values[3];
        uint32_t valid,session;
    } rate[16]{};
    // Preserve the v2 prefix. Each group holds BE/BK/VI/VO TX and total RX.
    uint64_t bytes[5]{};
    InfraBatch::Trace infra{};
    ScheduleReading schedule{};
    StampTrace stamps{};
    void remember(uint64_t now,uint64_t session) {
        rate[(samples-1)%16]={now,{rates[0],rates[1],rates[2]},available,uint32_t(session)};
    }
    void clear() {
        available=stampLo=stampHi=0;
        __builtin_memset(packets,0,sizeof packets);
        __builtin_memset(bytes,0,sizeof bytes);
        infra={};
        schedule={};
        __builtin_memset(rates,0,sizeof rates);
        __builtin_memset(peer,0,sizeof peer);
    }
    void compare(unsigned i,uint64_t session,const DirectPeer &q,const PeerReading &v) {
        auto &c=peer[i];
        c.at=stampLo;
        c.atHi=stampHi;
        c.session=uint32_t(session);
        c.key=uint32_t(q.key);
        c.status=v.status;
        c.cachedCount=q.count;
        __builtin_memcpy(c.cached,q.slots,sizeof c.cached);
        if (v.status!=PeerReading::Valid) return;
        c.systemCount=v.count;
        c.filtered=v.filtered;
        c.syncLo=uint32_t(v.sync); c.syncHi=uint32_t(v.sync>>32);
        __builtin_memcpy(c.system,v.slots,sizeof c.system);
        ++compared;
        for (unsigned j=0;j<32;++j)
            if (c.cached[j]!=c.system[j] || ((j<q.count)!=(j<v.count))) c.diff|=1u<<j;
        if (c.diff) { ++different; lastDiff=c; }
    }
};
static_assert(sizeof(InfraBatch::Trace)==176 && sizeof(ScheduleReading)==208);
static_assert(offsetof(MonitorTrace,bytes)==1712 && offsetof(MonitorTrace,schedule)==1928);
static_assert(offsetof(MonitorTrace,stamps)==2136 && sizeof(MonitorTrace)==2136+sizeof(StampTrace));
}
