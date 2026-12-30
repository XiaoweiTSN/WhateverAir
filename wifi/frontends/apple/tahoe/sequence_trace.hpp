#pragma once
#include "discovery.hpp"
#include "direct.hpp"
#include "proximity_trace.hpp"

namespace wa::tahoe {
// Observe inside the existing gate. Preserve sequence length and gaps. Keep system readings outside TX
// decisions.
struct ObservedSequence {
    uint8_t state,count,encoding,repeat,step,pad,fill[2],channel[32],classes[32];
};
static_assert(sizeof(ObservedSequence)==72);
extern "C" void wa_awdl_observe_sequence(const uint8_t *,size_t,ObservedSequence *);

// 143 may reenter during 51. Record the original request under lock and update only its result afterward.
struct CacheEdges {
    static constexpr unsigned capacity=64;
    enum Kind : uint8_t { Add=1, Update, Delete, Posted, PostFailed, Abandoned, Cleared };
    struct Entry {
        uint64_t at,key,lifetime,previousLife;
        uint32_t boot,session,plan;
        uint8_t kind,index,count,flags,slots[32];
        uint32_t priorSample,priorPeer;
    };
    uint32_t count=0,refused=0;
    Entry row[capacity]{};
};
static_assert(sizeof(CacheEdges::Entry)==88 && sizeof(CacheEdges)==5640);

struct CacheWatch {
    CacheEdges log{};
    // Addresses remain private under lock. Eviction cannot prove a new device.
    struct Last {
        MacAddress mac{};
        uint64_t life=0;
        uint32_t session=0,boot=0,sample=0,peer=0;
    } last[16]{};
    uint32_t next=0;
    Last &source(MacAddress mac,uint32_t session,uint32_t boot) {
        for (auto &item:last)
            if (item.boot==boot && item.session==session && item.mac==mac) return item;
        auto &item=last[next++%16];
        item={mac,0,session,boot,0,0};
        return item;
    }
    void heard(const DiscoveryChannel &w,const DiscoveryChannel::Received &frame) {
        MacAddress mac{};
        __builtin_memcpy(mac.bytes,frame.frame+10,6);
        auto &item=source(mac,uint32_t(frame.session),w.data.step.log.boot);
        item.sample=frame.sample;
        item.peer=w.trace.sample[(frame.sample-1)%32].peer;
    }
    void request(uint64_t at,uint32_t boot,const DiscoverySettings &s,const PeerDirectory &peers,
                 const uint8_t *raw) {
        MacAddress mac{};
        __builtin_memcpy(mac.bytes,raw+8,6);
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto &p=peers.at(i);
            if (!p.key || !(mac==p.destination)) continue;
            auto &v=log.row[log.count++%CacheEdges::capacity];
            v={};
            v.at=at;
            v.boot=boot;
            v.session=uint32_t(s.session());
            v.plan=uint32_t(s.generation());
            v.key=p.key;
            v.lifetime=p.lifetime;
            v.index=uint8_t(i);
            v.kind=raw[4]==2 ? CacheEdges::Delete : raw[4]==6 ? CacheEdges::Update : CacheEdges::Add;
            v.count=p.count;
            __builtin_memcpy(v.slots,p.slots,sizeof v.slots);
            auto &old=source(mac,v.session,boot);
            v.previousLife=old.life;
            v.priorSample=old.sample;
            v.priorPeer=old.peer;
            old.life=p.lifetime;
            if (p.removing) old.sample=old.peer=0;
            return;
        }
    }
    static CacheEdges::Entry capture(uint32_t boot,const DiscoverySettings &s,const PeerDirectory &peers,
                                     unsigned i) {
        const auto &p=peers.at(i);
        return {0,p.key,p.lifetime,0,boot,uint32_t(s.session()),uint32_t(s.generation()),
                0,uint8_t(i),0,uint8_t(p.removing),{},0,0};
    }
    void note(uint64_t stamp,CacheEdges::Entry v,CacheEdges::Kind kind,bool stale=false) {
        v.at=stamp;
        v.kind=kind;
        if (stale) v.flags|=2;
        if (kind==CacheEdges::Cleared || kind==CacheEdges::Abandoned ||
            (!stale && kind==CacheEdges::Posted && (v.flags&1)))
            for (auto &item:last) if (item.life==v.lifetime) item.sample=item.peer=0;
        log.row[log.count++%CacheEdges::capacity]=v;
    }
};

struct SequenceTrace {
    static constexpr unsigned capacity=96;
    uint32_t version=2,generation=0,count=0,reads=0,edges=0,late=0,reordered=0,stale=0;
    enum Flag : uint32_t {
        Wanted=1, Admitted=2, Edge=4, Inspect=8, Accepted=16, Fresh=32, SameMaster=64,
        Ordered=128, Found=256, Paired=512, Deferred=1024, Duplicate=2048, Previous=4096,
        BeforeCache=8192, NewReference=16384, LateBefore=32768, LateSample=65536
    };
    struct Record {
        uint64_t received,submit,checked,sync,lifetime,previousSync;
        uint32_t boot,session,sample,peer,root,parent,plan,channel,lane,source,period,presence,
                 key,flags,raw,previousRaw,localCount,localStep,cachedCount,beforeStatus,
                 beforeCount,afterStatus,afterCount,filtered,localRoot,localPeriod,localPresence,
                 counter,down,readCounter,readDown,slot;
        ObservedSequence wire;
        uint8_t local[16],cached[32],before[32],after[32];
        uint32_t previousSample,lookupBeforeUs,lookupAfterUs,lookupLateUs;
    } row[capacity]{};
    CacheEdges cache{};
};
static_assert(sizeof(SequenceTrace::Record)==376 && sizeof(SequenceTrace)==41768);

struct SequenceWatch {
    using T=SequenceTrace;
    using Lookup=void (*)(void *,MacAddress,PeerReading &);
    T log{};
    static uint32_t elapsed(uint64_t start,uint64_t end) {
        return end>=start && end-start<UINT32_MAX ? uint32_t(end-start) : UINT32_MAX;
    }
    // Reuse anonymous peer IDs. Reset baselines on session, lifetime or lookup index changes. Sample
    // transitions immediately and stable peers at most once per 100 ms.
    struct Last { uint32_t serial=0; uint64_t checked=0; } last[16]{};
    T::Record *previous(uint32_t id) {
        const auto serial=last[(id-1)%16].serial;
        if (!serial || log.count-serial>=T::capacity) return nullptr;
        auto &r=log.row[(serial-1)%T::capacity];
        return r.peer==id ? &r : nullptr;
    }
    void pull(StepTrace::Packet &p,uint64_t life,uint64_t key,uint64_t session,unsigned index,unsigned channel) {
        for (const auto &s:last) {
            if (!s.serial || log.count-s.serial>=T::capacity) continue;
            const auto &r=log.row[(s.serial-1)%T::capacity];
            if (!life || life!=r.lifetime || r.key!=key || r.session!=session || !r.submit || r.submit>p.pull ||
                r.wire.state!=1 || index>=r.wire.count || !(r.flags&T::Ordered)) continue;
            p.pullSample=r.sample;
            p.pullFlags|=StepTrace::Known;
            // Separate raw projection from confidence. Different roots, plan changes and timing mismatches
            // cannot authorize TX.
            if (!(r.flags&T::SameMaster)) p.pullFlags|=64;
            if (r.plan!=p.pullPlan || !(r.flags&T::Fresh)) p.pullFlags|=128;
            if (r.period!=r.localPeriod || r.presence!=r.localPresence || r.wire.step!=r.localStep)
                p.pullFlags|=256;
            if (r.wire.channel[index]==channel) p.pullFlags|=StepTrace::Wire;
            break;
        }
    }
    // A pre-submission clock read may first reveal the previous frame. Correlate immediately before the
    // next periodic sample.
    static bool ready(const T::Record &v,const PeerClock &clock,uint64_t now) {
        return (v.flags&T::Inspect) && (v.flags&T::Fresh) && !(v.flags&T::Paired) &&
               (clock.flags&PeerClock::Found) && clock.raw &&
               __builtin_bswap32(clock.raw)==uint32_t(v.received) &&
               v.previousSync<clock.sync && v.submit<=clock.sync && clock.sync<=now &&
               clock.counter==v.counter && clock.down==v.down;
    }
    T::Record &begin(DiscoveryChannel &w,const DiscoveryChannel::Received &v,MacAddress mac,
                     Lookup get,void *context,uint64_t (*stamp)(),const PeerClock &prior) {
        const auto now=stamp();
        auto &step=w.data.step;
        const auto &a=w.trace.sample[(v.sample-1)%32];
        auto &out=log.row[log.count%T::capacity];
        auto *prev=previous(a.peer);
        if (prev==&out || (prev && (prev->session!=v.session || prev->boot!=step.log.boot))) prev=nullptr;
        out={};
        out.boot=step.log.boot;
        out.session=uint32_t(v.session);
        out.sample=v.sample;
        out.peer=a.peer;
        if (prev) out.previousSample=prev->sample;
        out.root=a.root;
        out.parent=a.parent;
        out.channel=v.channel;
        out.lane=v.lane;
        out.source=v.moment.source;
        out.received=v.moment.us;
        out.period=a.period;
        out.presence=a.presence;
        out.counter=a.counter;
        out.down=a.down;
        out.slot=w.trace.slots;
        if (w.trace.changes) {
            const auto &c=w.trace.change[(w.trace.changes-1)%16];
            if (c.session==out.session && c.parent==out.parent) out.localRoot=c.root;
        }
        out.plan=uint32_t(w.plan.generation);
        out.previousSync=prior.sync;
        out.previousRaw=prior.raw;
        const auto &air=w.plan.air;
        out.localCount=air.timing.count;
        out.localStep=air.timing.step;
        out.localPresence=air.timing.presence;
        out.localPeriod=air.timing.period;
        for (unsigned i=0;i<sizeof out.local && i<out.localCount;++i) out.local[i]=air.slots[i].channel;
        wa_awdl_observe_sequence(v.frame,v.size,&out.wire);
        if (a.root && a.root==out.localRoot) out.flags|=T::SameMaster;
        if (prev && (prev->parent!=out.parent || prev->localRoot!=out.localRoot ||
                     prev->root!=out.root)) out.flags|=T::NewReference;
        auto &state=last[(a.peer-1)%16];
        if (!prev) state.checked=0;
        state.serial=++log.count;
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto &p=w.data.wanted[i];
            if (!p.key || !p.lifetime || p.removing || !(p.destination==mac)) continue;
            out.flags|=T::Wanted;
            if (prev && !prev->lifetime) out.flags|=T::BeforeCache;
            if (p.admitted) out.flags|=T::Admitted;
            out.key=uint32_t(p.key);
            out.lifetime=p.lifetime;
            out.cachedCount=p.count;
            __builtin_memcpy(out.cached,p.slots,sizeof out.cached);
            auto &wire=step.wire[i];
            if (wire.lifetime!=p.lifetime || wire.session!=out.session || wire.peer!=a.peer ||
                wire.key!=p.key || (out.flags&T::NewReference)) wire={};
            if (wire.sample && wire.received>=out.received) {
                ++log.reordered;
                wire.ordered=false;
                if (wire.received==out.received) out.flags|=T::Duplicate;
            } else {
                out.flags|=T::Ordered;
                wire.received=out.received;
                wire.lifetime=p.lifetime;
                wire.key=p.key;
                wire.scheduleGeneration=w.plan.scheduleGeneration;
                wire.session=out.session;
                wire.peer=a.peer;
                wire.root=a.root;
                wire.sample=v.sample;
                wire.count=out.wire.state==1 ? out.wire.count : 0;
                wire.ordered=true;
                wire.accepted=false;
                wire.synced=(out.flags&T::SameMaster) && out.period==out.localPeriod &&
                            out.presence==out.localPresence && out.wire.step==out.localStep;
                __builtin_memcpy(wire.channel,out.wire.channel,sizeof wire.channel);
            }
            break;
        }
        if (!prev || prev->lifetime!=out.lifetime || prev->key!=out.key || prev->root!=out.root ||
            prev->parent!=out.parent || prev->localRoot!=out.localRoot ||
            prev->presence!=out.presence || prev->period!=out.period ||
            (prev->flags&T::Admitted)!=(out.flags&T::Admitted) ||
            __builtin_memcmp(&prev->wire,&out.wire,sizeof out.wire)) {
            ++log.edges;
            out.flags|=T::Edge;
        }
        const bool inspect=(out.flags&T::Edge) || !state.checked ||
                           (now>=state.checked && now-state.checked>=100000);
        const bool deferred=prev && !(out.flags&T::NewReference) &&
                            prev->lifetime==out.lifetime && prev->key==out.key &&
                            prev->plan==out.plan && ready(*prev,prior,now);
        if ((out.flags&T::Wanted) && get && w.fresh() && (inspect || deferred)) {
            PeerReading r{};
            const auto start=stamp();
            get(context,mac,r);
            const auto end=stamp();
            ++log.reads;
            if (deferred && w.fresh()) {
                observe(*prev,prior,r,end,true);
                prev->flags|=T::LateBefore;
                prev->lookupLateUs=elapsed(start,end);
                ++log.late;
            }
            if (inspect) {
                out.lookupBeforeUs=elapsed(start,end);
                state.checked=now;
                out.flags|=T::Inspect;
                out.beforeStatus=r.status;
                out.beforeCount=r.count;
                __builtin_memcpy(out.before,r.slots,sizeof out.before);
            }
        }
        return out;
    }
    static void observe(T::Record &out,const PeerClock &clock,const PeerReading &r,uint64_t at,bool delayed) {
        // For asynchronous updates classify only the final reading. Keep earlier values in previous*.
        out.flags&=~uint32_t(T::Found|T::Previous|T::Paired|T::Deferred);
        out.checked=at;
        out.sync=clock.sync;
        out.raw=clock.raw;
        out.readCounter=clock.counter;
        out.readDown=clock.down;
        out.afterStatus=r.status;
        out.afterCount=r.count;
        out.filtered=r.filtered;
        __builtin_memcpy(out.after,r.slots,sizeof out.after);
        if (clock.flags&PeerClock::Found) out.flags|=T::Found;
        if (delayed) out.flags|=T::Deferred;
        if (clock.sync==out.previousSync && clock.raw==out.previousRaw) out.flags|=T::Previous;
        else if ((clock.flags&PeerClock::Found) && clock.sync>=out.submit && clock.sync<=at &&
                 out.previousSync<clock.sync && clock.counter==out.counter && clock.down==out.down &&
                 clock.raw && __builtin_bswap32(clock.raw)==uint32_t(out.received)) out.flags|=T::Paired;
    }
    void finish(T::Record &out,DiscoveryChannel &w,MacAddress mac,Lookup get,void *context,
                uint64_t (*stamp)(),const PeerClock &after,bool current) {
        out.flags|=T::Accepted;
        if (!current || !w.fresh() || w.plan.session!=out.session) { ++log.stale; return; }
        out.flags|=T::Fresh;
        for (auto &source:w.data.step.wire)
            if (source.sample && source.sample==out.sample && source.session==out.session &&
                source.lifetime==out.lifetime && source.peer==out.peer)
                source.accepted=true;
        if (!(out.flags&T::Inspect) || !get) return;
        PeerReading r{};
        const auto start=stamp();
        get(context,mac,r);
        const auto end=stamp();
        out.lookupAfterUs=elapsed(start,end);
        ++log.reads;
        if (!w.fresh()) { out.flags&=~uint32_t(T::Fresh); ++log.stale; return; }
        observe(out,after,r,end,false);
    }
    // Add a delayed reading only after observing the latest announcement with unchanged table, session and
    // plan.
    void sample(const ClockWatch &clocks,const DiscoveryChannel &w,const DirectPeer &q,
                const PeerReading &r,uint64_t start,uint64_t now) {
        for (const auto &s:clocks.sources) {
            if (!s.id || !(s.mac==q.destination) || clocks.session!=w.plan.session) continue;
            auto *v=previous(s.id);
            if (!v || v->session!=clocks.session || v->boot!=w.data.step.log.boot ||
                v->plan!=w.plan.generation || v->key!=q.key || v->lifetime!=q.lifetime ||
                !ready(*v,s.last,now)) return;
            observe(*v,s.last,r,now,true);
            v->flags|=T::LateSample;
            v->lookupLateUs=elapsed(start,now);
            ++log.late;
            return;
        }
    }
};
}
