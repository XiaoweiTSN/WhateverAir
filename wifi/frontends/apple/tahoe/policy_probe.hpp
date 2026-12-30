#pragma once
#ifdef WA_EVENT_PROBE
#include "abi/scan_plan.hpp"
#include "bridge/description.hpp"

namespace wa::tahoe {
// 25G332 STA. Keep categories, counts and timing only. Align indices with tools/analysis/diagnostics.py WCL. Other
// queues may query during publication.
struct PolicyProbe {
    enum Field : unsigned {
        Version,Ht,Vht,He,RateQueries,RateReplies,TxMbps,TxSamples,TrafficQueries,
        LegacyPower,Pm,Qos,Realtime,Rejected,LinkRefused,
        Limit00,Limit10,Limit01,Limit11,Window,TxDisabled,
        ScanDefaults,ScanModes,ScanPrivate,AwayMs,RestMs,ActiveMs,PassiveMs,
        Arp,Garp,ArpStop,GarpStop,Wnm,ArpRead,ArpSkipped,ArpQueued,GarpQueued,
        BtVersions,BtClasses,BtIndices,BtInvalid,ChainOff,ChainOn,
        HotReads,HotCount,BssLists,LockCalls,UnlockCalls,RoamAny,RoamDirected,RoamBlocked,
        Ies,IeRejected,PrivateOn,PrivateOff,ScanAliases,RealtimeActive,PowerRequested,RtsRequested,LongAttempts,
        RoamLegacy,RoamProfiles,UlOfdma,LatencyStats,OsFlags,BgMotion,BgNetworks,BgScan,BgParams,BgCache,
        RoamLocked,SettingValid,PowerApplied,RtsApplied,SettingChanges,
        TxVideo,TxVoice,RxVideo,RxVoice,RealtimeOn,RealtimeOff,QosTight,QosRestored,
        RtsTight,RtsRestored,PowerOn,PowerOff,
        RtsRefused,PowerRefused,RtsReplies,PowerReplies,RtsStatus,PowerStatus,
        RtsReplyTarget,PowerReplyTarget,LongRequested,Generation,Count
    };
    struct Values { uint32_t words[Count]; };
    static_assert(Count==97);
    uint32_t fields[Count]{};
    void count(Field f) { __atomic_fetch_add(fields+f,1u,__ATOMIC_RELAXED); }
    void note(Field f,uint32_t v) { __atomic_store_n(fields+f,v,__ATOMIC_RELAXED); }
    void seen(Field f,uint8_t id) {
        if (id<32) __atomic_fetch_or(fields+f,1u<<id,__ATOMIC_RELAXED);
    }
    // Read verified virtual slots only. Skip unknown fields, raw system switches and background
    // configuration contents.
    void refused(unsigned index) {
        switch (index) {
        case 124: count(RoamLegacy); break;
        case 125: count(RoamProfiles); break;
        case 140: count(UlOfdma); break;
        case 63: count(LatencyStats); break;
        case 143: count(OsFlags); break;
        case 147: count(BgMotion); break;
        case 148: count(BgNetworks); break;
        case 149: count(BgScan); break;
        case 150: count(BgParams); break;
        case 64: count(BgCache); break;
        }
    }
    void requested(const LinkPolicy &p,bool locked) {
        note(RealtimeActive,p.realtime);
        note(PowerRequested,p.dynamicPower);
        note(RtsRequested,p.owner ? p.rts : 0);
        note(LongAttempts,p.longAttempts);
        note(RoamLocked,locked);
    }
    void bluetooth(unsigned id,const void *data) {
        if (!data) { count(BtInvalid); return; }
        const auto *p=static_cast<const uint8_t *>(data);
        if (id==260) { count((p[4]|p[5]) ? ChainOn : ChainOff); return; }
        if (id!=255) return;
        const auto v=uint16_t(p[0]|p[1]<<8);
        if (v<1 || v>3 || p[3]>4 || p[4]>9) { count(BtInvalid); return; }
        seen(BtVersions,uint8_t(v));
        seen(BtClasses,p[3]);
        seen(BtIndices,p[4]);
    }
    void policy(unsigned id,bool accepted,const LinkPolicy &request,const void *data) {
        if (!accepted) { count(Rejected); return; }
        const auto limits=request.aggregation;
        if (id==436) count(request.realtime ? RealtimeOn : RealtimeOff);
        // Require an actual combination in one request. Separate partial writes cannot establish IP
        // protection.
        if (id==443 && static_cast<const uint8_t *>(data)[23]==0x13) {
            if (request.longAttempts==12 && request.rts==32 && !request.dynamicPower) count(QosTight);
            if (request.longAttempts==6 && request.rts==2347) count(QosRestored);
        }
        if (id==493)
            count(limits.disableTx ? (limits.window ? Limit11 : Limit01) : (limits.window ? Limit10 : Limit00));
        else count(id==5 ? LegacyPower : id==392 ? Pm : id==443 ? Qos : Realtime);
    }
    void schedule(const ScanPlan &p,const ScanAttributes &native) {
        seen(ScanModes,native.mode);
        if (native.privateScan) count(ScanPrivate);
        if (p.probeAddress[0]&2) count(ScanAliases);
        note(AwayMs,p.awayMs); note(RestMs,p.restMs);
        note(ActiveMs,p.activeMs); note(PassiveMs,p.passiveMs);
    }
    void address(const void *payload,bool wnm) {
        const auto *p=static_cast<const uint8_t *>(payload);
        count(p[8] ? (p[16] ? Garp : GarpStop) : (p[16] ? Arp : ArpStop));
        if (wnm) count(Wnm);
    }
    void publish(Values &out,uint32_t generation) const {
        for (unsigned i=1;i<Generation;++i) out.words[i]=__atomic_load_n(fields+i,__ATOMIC_RELAXED);
        out.words[Version]=4;
        out.words[Generation]=generation;
    }
};
}
#endif
