#pragma once
#include "discovery.hpp"
#include "direct_channel.hpp"

namespace wa {
// One device and handoff timeline with temporary IDs and times only. Each at includes its own high bits.
// Other times store low bits of that monotonic clock. Preserve raw hardware ticks.
struct ClockTrace {
    static constexpr uint32_t format=4;
    uint32_t version=format,generation=0,stampLo=0,stampHi=0,session=0,changes=0,slots=0,samples=0;
    static constexpr unsigned Locked=1, Restart=2, Selected=4, HasRequest=8, HasTime=16;
    struct Change {
        uint32_t at,session,plan,previous,parent,root,flags;
        uint32_t requestAt,requestNumber,requestDown,requestDelay,requestInterval,requestPeriod;
        uint32_t ageUs,airNumber,airDown,channel,tick;
        uint32_t local,localDown,projected,projectedDown,chosen,chosenDown,atHi;
    } change[16]{};
    struct Sample {
        uint32_t at,session,peer,root,counter,down,period,presence,kind,channel,tick,hasTick,aligned,parent,atHi;
    } sample[32]{};
    enum Progress : uint32_t {
        Synced=1, Linked=2, Scan=4, Suspended=8, NeedHome=16, Empty=32, Admission=64, Waiting=128,
        Requested=256, Submitted=512, Granted=1024, Open=2048, Posted=4096, Ended=8192,
        Restored=16384, Busy=32768, HomeGuard=65536, NoDemand=131072, Short=262144, Deferred=524288
    };
    // Track actual submission, readiness and return across phases. Projection alone never counts as
    // attendance.
    struct Slot {
        uint32_t at,session,plan,number,index,channel,parent,flags,first,operation;
        uint32_t submitted,granted,opened,posted,ended,restored;
        uint32_t ageUs,demand,dataAck,dataMiss,dataRx,dataRetry,rxRadio,announcements,atHi;
        // Distinguish invocation from acceptance. Preserve posted and ended semantics, including ended as
        // the reported value.
        uint32_t calls,call41,done41,call43,done43,gate41,gate43;
        uint32_t homeAt,homeHi,homeDone,homeChannel;
        uint32_t center,widthMHz;
    } slot[64]{};
    Slot &latest() { return slot[(slots-1)%64]; }
    Slot *find(uint32_t index) {
        return index && slots-index<64 ? &slot[(index-1)%64] : nullptr;
    }
    void stamp(uint64_t now,uint32_t gen) {
        generation=gen;
        stampLo=uint32_t(now);
        stampHi=uint32_t(now>>32);
    }
};
static_assert(sizeof(ClockTrace)==4*(8+16*25+32*15+64*38));

// Observe each source's latest announcement independently. Project hypothetical windows on local copies
// without electing, changing phase or granting TX. Clear source mappings at session end.
struct ClockObserver {
    struct Source {
        uint8_t address[6]{};
        uint32_t id=0;
        uint64_t at=0;
        SyncReference ref{};
        RxInstant instant{};
        uint8_t channel=0;
    } source[16]{};
    uint32_t serial=0,parent=0,root=0,operationRow=0;
    uint64_t lastAligned=0,selectedAt=0,slotEnd=0;
    // Home preparation can precede visit ID assignment. The next request refers only to the most recent
    // call.
    struct HomePreparation {
        uint64_t at=0,done=0;
        uint8_t channel=0;
    } home{};
    void clear() {
        for (auto &v:source) v={};
        parent=root=operationRow=0;
        lastAligned=selectedAt=slotEnd=0;
        home={};
    }
    static uint32_t age(uint64_t now,uint64_t t) {
        return t && now>=t && now-t<UINT32_MAX ? uint32_t(now-t) : UINT32_MAX;
    }
    Source &identify(const uint8_t *address) {
        for (auto &v:source) if (v.id && !__builtin_memcmp(v.address,address,6)) return v;
        auto &v=source[serial%16];
        v={};
        v.id=++serial;
        __builtin_memcpy(v.address,address,6);
        return v;
    }
    void heard(ClockTrace &log,uint64_t now,const uint8_t *from,const SyncReference &ref,
               uint8_t channel,RxInstant instant,bool aligned) {
        const auto master=identify(ref.master).id;
        auto &v=identify(from);
        v.at=now;
        v.ref=ref;
        v.instant=instant;
        v.channel=channel;
        log.sample[log.samples++%32]={uint32_t(now),log.session,v.id,master,ref.counter,ref.down,
            ref.period,ref.presence,ref.kind,channel,instant.tick,unsigned(instant.present),unsigned(aligned),parent,
            uint32_t(now>>32)};
    }
    void selected(ClockTrace &log,const DiscoveryPlan &plan,const DiscoveryTiming &actual,
                  uint64_t now,bool restart,bool changed,bool locked) {
        using T=ClockTrace;
        if (restart) clear();
        log.session=uint32_t(plan.session);
        if (!plan.enabled) return;
        const auto &r=plan.selection;
        const auto top=identify(plan.root).id;
        if (!changed && !restart && parent && top==root && r.received==selectedAt) return;
        const auto &v=identify(plan.air.master);
        auto &c=log.change[log.changes++%16];
        c={};
        c.at=uint32_t(now); c.session=log.session; c.plan=uint32_t(plan.generation);
        c.atHi=uint32_t(now>>32);
        c.previous=parent;
        c.parent=parent=v.id;
        c.root=root=top;
        c.flags=(locked ? T::Locked : 0u) | (restart ? T::Restart : 0u) | (changed ? T::Selected : 0u) |
                (r.received ? T::HasRequest : 0u) | (v.instant.present ? T::HasTime : 0u);
        selectedAt=r.received;
        c.requestAt=uint32_t(r.received); c.requestNumber=r.number; c.requestDown=r.down;
        c.requestDelay=r.delay; c.requestInterval=r.interval; c.requestPeriod=r.period;
        c.ageUs=age(now,v.at); c.airNumber=v.ref.counter; c.airDown=v.ref.down;
        c.channel=v.channel; c.tick=v.instant.tick;
        const auto phase=[&](const DiscoveryTiming &t,uint32_t &n,uint32_t &down) {
            DiscoveryPhase p{};
            n=UINT32_MAX;
            if (wa_awdl_phase(&t,now,&p)) { n=p.number; down=p.down; }
        };
        auto reference=plan.air.timing;
        phase(reference,c.local,c.localDown);
        phase(actual,c.chosen,c.chosenDown);
        c.projected=UINT32_MAX;
        if (v.at && now>=v.at && wa_awdl_follow(&reference,&v.ref,v.at))
            phase(reference,c.projected,c.projectedDown);
    }
    void phase(ClockTrace &log,const DiscoveryPlan &p,const DiscoveryPhase &ph,uint64_t now,
               uint32_t flags,const DirectChannel &data,uint32_t announcements) {
        const auto ch=p.air.slots[ph.index].channel;
        if (log.slots && now<slotEnd) {
            auto &v=log.latest();
            if (v.number==ph.number && v.channel==ch && v.parent==parent && v.session==log.session) {
                v.flags|=flags;
                slotEnd=ph.end;
                return;
            }
        }
        slotEnd=ph.end;
        auto &v=log.slot[log.slots++%64];
        v={};
        v.at=uint32_t(ph.start); v.first=uint32_t(now); v.session=log.session; v.parent=parent;
        v.atHi=uint32_t(ph.start>>32);
        v.plan=uint32_t(p.generation); v.number=ph.number; v.index=ph.index; v.channel=ch; v.flags=flags;
        if (!ch) v.flags|=ClockTrace::Empty;
        v.ageUs=age(now,lastAligned);
        const auto &n=data.counters;
        v.dataAck=n[DirectChannel::DataAck]; v.dataMiss=n[DirectChannel::DataMiss];
        v.dataRx=n[DirectChannel::DataRx]; v.dataRetry=n[DirectChannel::DataRetry];
        v.rxRadio=n[DirectChannel::RxRadio]; v.announcements=announcements;
    }
};
}
