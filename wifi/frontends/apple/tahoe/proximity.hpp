#pragma once
#include "discovery.hpp"
#include "virtual_role.hpp"
#include "action_time.hpp"
#include "direct.hpp"
#include "bridge/discovery_channel.hpp"
#ifdef WA_EVENT_PROBE
#include "proximity_trace.hpp"
#include "sequence_trace.hpp"
#endif

namespace wa::tahoe {
// Device tasks, native callbacks and power notifications may overlap. Record scalars without addresses,
// announcements or service content.
struct DiscoveryProbe {
    enum Field : unsigned {
        Creates, Stage, CreateStatus, Role, Bound, Linked, Manager, Activity, Addresses,
        SeenLo, SeenHi, AcceptedLo, AcceptedHi, Refused, LastRefused, LastCode, BadOwner,
        Revision, Enabled, Mode, Presence, Slots, Step, Primary, PsfSize, OnceSize, AutoSize, Bitmap, Offset,
        Starts, Ends, StartLateUs, EndLateUs, PostFailed, Stale, RxPosted, RxRefused,
        Plan, Channel, LastWindow, LastChannel, Idle, Visits, Ready, Missed, Busy, OffHome, Revoked, Returns,
        Psf, Mi, Sent, Failed, Rx, RxRejected, Aligned, AdjustUs, Drops, IdentityOnReplies, IdentityOnStatus,
        IdentityOffReplies, IdentityOffStatus, IdentityFailed, RxPadded, ZeroModes, PsfResumed,
        NameAtCreate, Advertisers, ParentAccepted, Unpaired, AlignRejected, SampleAgeUs,
        PairUs, LongGaps, StartGapUs, SyncedStarts, DataUp, ContextStatus,
        CacheAdds, CacheUpdates, CacheDeletes, CacheReject, CachePosted, CachePostFailed,
        TxPulled, TxBad, TxStalled, TxReturned, TxRetry, TxReported, Demand, Unknown,
        InputHeld, InputPosted, InputFreed, InputRejected, InputNoBuffer, InputNoRoom,
        UmiQueued, UmiPosted, UmiPostFailed,
        PeerReady, PeerRefused, ContextReplies, DataSent, DataAck, DataMiss, GroupSent, GroupDone,
        UmiSent, UmiAck, UmiMiss, DataExpired, DataBad, DataRx, DataRxRejected, DataRetry, DataOffSlot,
        RxCandidate, RxLocal, RxGroup, RxOther, RxMetadata, RxInactive, RxRadio, RxFull, RxDecap, RxHomePassive,
        TxHome, TxLow, TxHigh, RxLastChannel, TxLastChannel, CacheAbandoned, CacheLastUs, CacheMaxUs,
        TxHtFrames, TxVhtFrames, TxNoPhy, RxHtFrames, RxVhtFrames, RxNoPhy,
        RxRetained, RxWrongChannel, RxTransition, RxUnproven, AwayRequests, AwayStarted,
        RxAway, AwayHome, AwayMissed, AwayPmFailed, AwayMaxUs, AwayLastChannel,
        AwayTx, AwayPeer, AwayAnnounce, SoloReady, SoloReused, ContinuedWindows,
        InterleavedScans, ScanWindows, TxRequests, Count
    };
#ifdef WA_EVENT_PROBE
    struct Record { uint32_t format=8, generation=0, values[Count]{}; } published;
    uint64_t advertisedAt=0, lastStart=0, lastSession=0;
    uint32_t fields[Count]{};
    void add(Field i) { __atomic_fetch_add(fields+i,1u,__ATOMIC_RELAXED); }
    void set(Field i,uint32_t value) { __atomic_store_n(fields+i,value,__ATOMIC_RELAXED); }
    void mark(Field i,unsigned slot) {
        if (slot<63) __atomic_fetch_or(fields+i+slot/32,1u<<(slot%32),__ATOMIC_RELAXED);
    }
    void maximum(Field i,uint32_t value) {
        auto old=__atomic_load_n(fields+i,__ATOMIC_RELAXED);
        while (old<value && !__atomic_compare_exchange_n(fields+i,&old,value,true,
                                                          __ATOMIC_RELAXED,__ATOMIC_RELAXED)) {}
    }
    void snapshot(uint32_t generation) {
        published.generation=generation;
        for (unsigned i=0;i<Count;++i)
            published.values[i]=__atomic_load_n(fields+i,__ATOMIC_RELAXED);
    }
#else
    void add(Field) {}
    void set(Field,uint32_t) {}
    void mark(Field,unsigned) {}
    void maximum(Field,uint32_t) {}
#endif
};

struct Proximity {
    VirtualRole role;
    DiscoverySettings settings;
    DiscoveryProbe probe;
#ifdef WA_EVENT_PROBE
    MonitorTrace monitor{};
    // Endpoint lock protected. Correlate 229 with anonymized afMaster and 134/155 with change.
    DirectEvidence::Control history[64]{},lastElection[7]{};
    MacAddress previousNode[3]{}; // Compare only under lock. Omit from exported history.
    unsigned controls=0;
    void changedElection(unsigned id,const uint8_t *raw,uint64_t at) {
        const unsigned i=id==122 ? 0 : id==126 ? 1 : id==229 ? 2 : id==134 ? 3 : id==155 ? 4 : id==129 ? 5 : 6;
        DirectEvidence::Control v{at,uint32_t(settings.session()),id,0,0,0,0};
        bool changed=false;
        if (id==229 || id==134 || id==155) {
            const auto *address=raw+(id==229 ? 38 : id==134 ? 8 : 22);
            auto &last=previousNode[i-2];
            changed=__builtin_memcmp(last.bytes,address,6)!=0;
            __builtin_memcpy(last.bytes,address,6);
            v.d=last.valid() ? (last==settings.local() ? 1 : 2) : 0;
            // Match only candidate IDs actually submitted in this session.
            for (const auto &item:cache.last)
                if (item.session==v.session && item.mac==last) v.d|=item.peer<<2;
        }
        if (id==129) {
            v.a=uint32_t(settings.generation());
            v.b=raw[5];
            v.c=1+raw[7];
        } else if (id==229) {
            memcpy(&v.a,raw,4);
            memcpy(&v.b,raw+4,4);
            memcpy(&v.c,raw+20,4);
        } else if (id==155) {
            v.a=settings.elected();
        } else {
            memcpy(&v.a,raw+4,4);
            if (id==126) memcpy(&v.b,raw+8,4);
            if (id==134) v.b=settings.elected();
        }
        auto &prev=lastElection[i];
        if (!changed && prev.session==v.session && prev.id==id && prev.a==v.a && prev.b==v.b &&
            prev.c==v.c && prev.d==v.d) return;
        history[controls++%64]=prev=v;
    }
    void templateChange(unsigned id,const uint8_t *raw,uint64_t at,unsigned bytes) {
        DirectEvidence::Control v{at,uint32_t(settings.session()),id,0,0,bytes,uint32_t(settings.generation())};
        if (id!=151) {
            __builtin_memcpy(&v.a,raw+12,4);
            __builtin_memcpy(&v.b,raw+16,4);
            if (id==149 && !(raw[4]&1)) v.id=1; // UMI
        }
        history[controls++%64]=v;
    }
    CacheWatch cache{};
    ScheduleReading schedule129{};
    ClockWatch clocks;
    MasterTimes requests;
    uint32_t postedRow=0;
    uint32_t callingRow=0,postedIndex=0,postedChannel=0,postedPlan=0;
#endif
    // Registered roles persist with the controller. Clear the receiver under Endpoint lock before
    // unregistering to prevent new callbacks.
    struct Sink {
        void *context=nullptr;
        bool (*event)(void *,unsigned,void *,size_t)=nullptr;
        bool (*action)(void *,const uint8_t *,size_t,const ActionMetadata &)=nullptr;
        bool (*input)(void *,const uint8_t *,unsigned)=nullptr;
        void (*complete)(void *,uint64_t,bool,bool)=nullptr;
        void (*running)(void *,bool)=nullptr;
        bool (*service)(void *)=nullptr;
        bool (*expects)(void *,MacAddress)=nullptr;
#ifdef WA_EVENT_PROBE
        bool (*monitor)(void *,uint64_t (&)[5],uint64_t (&)[5],uint64_t (&)[3])=nullptr;
        void (*lookup)(void *,MacAddress,PeerReading &)=nullptr;
        ClockWatch::Getter clock=nullptr;
#endif
    } sink{};
    PeerDirectory peers;
    alignas(8) uint8_t response[PeerDirectory::length]{};
    struct Notice { MacAddress address{}; uint64_t token=0; } awaiting[Counters::peers]{};
    uint64_t issued=0;
    bool running=false,halted=false;
    bool serviceRequested=false;
    void forget() {
        peers.clear();
        for (auto &v:awaiting) v={};
    }
    uint32_t channel=0;
    ChannelSpec channelSpec{};
    bool started=false;
    void changed(DiscoveryChannel &state) {
        __atomic_store_n(&state.revision,settings.generation(),__ATOMIC_RELEASE);
        probe.set(DiscoveryProbe::Revision,uint32_t(settings.generation()));
        probe.set(DiscoveryProbe::Enabled,settings.enabled());
    }
};
}
