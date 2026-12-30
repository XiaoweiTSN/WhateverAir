#pragma once
#include "direct_evidence.hpp"

// Event-probe direct builds only. Publish value snapshots without private tables, tokens or raw frames.
namespace wa {
struct StepTrace {
    static constexpr unsigned packetCount=512,decisionCount=256;
    uint32_t version=6,generation=0,packets=0,decisions=0,rxOpens=0,lostPost=0,
             suppressed=0,boot=0;
    enum Bits : uint32_t {
        Ack=1, Cached=2, Known=4, Wire=8, Bootstrap=16, After41=32, Current=64,
        Reportable=128, Logged=256, Reported=512, Ordered=1024, Synced=2048,
        Expired=4096, Obsolete=8192, ReclaimedOnly=16384, NoAckInfo=32768,
        // Actual submission evidence. Bits 18..21 hold the peer slot. Known/Wire still sample local slot
        // indices.
        Projected=65536, Independent=131072, BackgroundClock=1u<<22, Reply=1u<<23
    };
    // pullSlot and sendSlot index monotonic WAAwdlClock rows. Join hardware timestamps by ID.
    struct Packet {
        uint64_t id,pull,submit,complete,deliver,post,operation,lifetime;
        uint32_t boot,session,key,pullSlot,sendSlot,sample,flags,retries;
        uint32_t pullSample,pullKey,pullFlags,pullPlan;
    } packet[packetCount]{};
    enum Event : uint32_t {
        Window=1, Demand, Request, Denied, Opened, OffSlot, Stop, Busy,
        ScanQueued=10, ScanSubmitted, ScanEnd, ScanConflict, Closing, Arbitration, AwaitWindow, Admission
    };
    enum Context : uint32_t {
        ScanActive=1, Gap=2, NeedsHome=4, Pending=8, Protected=16,
        SingleSlot=64, TxBlocked=128, OldOnly=256, WireOnly=512, HostGuardUnknown=1024
    };
    struct Decision {
        uint64_t at,operation,scan,deadline,slotEnd,requested,scanOp;
        uint32_t boot,session,plan,slot,index,channel,event,flags,away,phase,
                 caller,restMs,cursor,scanFlags,queued,inflight,known,cached,wire,repeats,limit,awayMs,
                 blockers,queuedPeers,reserved32,homeLeftUs; // Preserve the legacy first-protection layout.
    } decision[decisionCount]{};
    // Snapshot outstanding packets without consuming completion slots or marking them complete.
    uint32_t outstanding=0,reserved=0;
    struct Flight { Packet packet; uint32_t state,reserved; } flight[40]{};
    // Each new RX BA records bit i if (SSN+i) mod 4096 had already been delivered at setup.
    static constexpr unsigned rxOpenCount=32;
    struct RxOpen {
        uint64_t request,installed,operation,adopted;
        uint32_t boot,session;
        uint16_t ssn;
        uint8_t tid,width,peer,channel,dialog,calibrated;
    } rxOpen[rxOpenCount]{};
};
static_assert(sizeof(StepTrace::Packet)==112 && sizeof(StepTrace::Decision)==160 &&
              sizeof(StepTrace::Flight)==120 &&
              sizeof(StepTrace::RxOpen)==48 && sizeof(StepTrace)==104680);

// Keep only the original table and current slot comparison. Known indicates projection, never TX
// permission.
struct StepRecorder {
    StepTrace log{};
    DirectEvidence evidence{};
    struct Wire {
        uint64_t received=0,lifetime=0,key=0,scheduleGeneration=0;
        uint32_t session=0,sample=0,peer=0,root=0;
        uint8_t count=0,channel[32]{};
        bool ordered=false,synced=false,accepted=false;
        bool covers(uint64_t life,uint64_t request,uint64_t current,unsigned index) const {
            return lifetime && life==lifetime && request==key && current==session && index<count;
        }
    } wire[Counters::peers]{};
    struct Pending { uint64_t token; uint32_t row; } pending[64]{};
    uint64_t completion=0;
    struct { uint64_t since=0; uint32_t minUs=0; } home{};
    void invalidate() { for (auto &w:wire) w={}; }
    uint32_t recent[StepTrace::Admission+1+Counters::peers]{};
    uint32_t observedBoot() const { return __atomic_load_n(&log.boot,__ATOMIC_RELAXED); }
    void start(uint32_t boot) {
        __atomic_store_n(&log.boot,boot,__ATOMIC_RELAXED);
        invalidate();
        home={};
        for (auto &p:pending) { if (p.token) ++log.lostPost; p={}; }
    }
    void delivered(StepTrace::Packet &v,uint64_t token,uint64_t stamp,bool current,bool reportable) {
        v.deliver=stamp;
        if (!v.boot) v.boot=log.boot;
        if (current) v.flags|=StepTrace::Current;
        if (reportable) v.flags|=StepTrace::Reportable;
        log.packet[log.packets++%StepTrace::packetCount]=v;
        for (auto &p:pending) if (!p.token) { p={token,log.packets}; return; }
        ++log.lostPost;
    }
    void posted(uint64_t token,uint64_t stamp,bool success,bool reported,bool logged) {
        if (!token) return;
        for (auto &p:pending) if (p.token==token) {
            if (log.packets-p.row>=StepTrace::packetCount) ++log.lostPost;
            else {
                auto &row=log.packet[(p.row-1)%StepTrace::packetCount];
                if (reported) row.flags|=StepTrace::Reported;
                if (logged) row.flags|=StepTrace::Logged;
                if (!success) { ++row.retries; return; }
                row.post=stamp;
            }
            p={};
            return;
        }
    }
    void record(StepTrace::Decision &v) {
        v.boot=log.boot;
        unsigned index=v.event;
        if (v.event==StepTrace::OffSlot) {
            for (unsigned i=0;i<Counters::peers;++i)
                if (v.flags==(1u<<i)) { index=StepTrace::Admission+1+i; break; }
        }
        auto &last=recent[index];
        if (last && log.decisions-last<StepTrace::decisionCount) {
            auto &old=log.decision[(last-1)%StepTrace::decisionCount];
            // For identical refusals per window, retain initial depth and repeat count. Start rows on plan,
            // visit, protection or conflict changes.
            if (old.operation==v.operation && old.scan==v.scan && old.scanOp==v.scanOp &&
                old.deadline==v.deadline && old.slotEnd==v.slotEnd && old.limit==v.limit &&
                old.boot==v.boot && old.session==v.session && old.plan==v.plan && old.slot==v.slot &&
                old.flags==v.flags && old.away==v.away && old.phase==v.phase && old.cursor==v.cursor &&
                old.scanFlags==v.scanFlags && old.known==v.known && old.cached==v.cached && old.wire==v.wire &&
                old.blockers==v.blockers && old.queuedPeers==v.queuedPeers) {
                ++old.repeats;
                ++log.suppressed;
                return;
            }
        }
        log.decision[log.decisions++%StepTrace::decisionCount]=v;
        last=log.decisions;
    }
};
}
