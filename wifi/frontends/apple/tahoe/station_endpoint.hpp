#pragma once
#include "console.hpp"
#include "bridge/regdb.hpp"
#include "endpoint_base.hpp"
#include "station_io.hpp"
#include "link_policy.hpp"
#include "arp_keepalive.hpp"
#include "scan_privacy.hpp"
#include "policy_probe.hpp"
#include "wake_probe.hpp"
#ifdef WA_AWDL
#include "proximity.hpp"
#endif
#include <kern/clock.h>
#include <mach/mach_time.h>

namespace wa::tahoe {
void setFastlaneCapable(IO80211InfraProtocol *,bool);

struct RequestTrace { uint32_t calls, status; };

// Address changes may enter outside the gate. Publish count and result together to avoid mixing callbacks.
struct RequestCounter {
    uint64_t value=0;
    IOReturn record(IOReturn result) {
        uint64_t old=__atomic_load_n(&value,__ATOMIC_RELAXED);
        const uint64_t status=uint64_t(uint32_t(result))<<32;
        while (!__atomic_compare_exchange_n(&value,&old,status|uint32_t(old+1),true,
                                             __ATOMIC_RELAXED,__ATOMIC_RELAXED)) {}
        return result;
    }
    RequestTrace read() const {
        const uint64_t pair=__atomic_load_n(&value,__ATOMIC_RELAXED);
        return {uint32_t(pair),uint32_t(pair>>32)};
    }
};
struct FrontTrace {
    StationTrace menu{};
    uint32_t state=0, code=0, epoch=0, wrong=0, requests=0, unsupported=0;
    uint32_t seen[7]{};
    uint32_t recoveries=0, faults=0, joining=0, ready=0;
    LinkTraffic traffic{};
    RequestTrace latency{}, address{}, association{};
    RequestTrace fastLane{}, linkDone{}, enumeration{};
    uint32_t linkUps=0, linkDowns=0, linkErrors=0, linkPending=0;
    uint32_t generation=0;
};
static_assert(sizeof(FrontTrace)==95*4);

struct Endpoint final : EndpointBase<Endpoint, Console>, Mail {
    StationIO *port=nullptr;
#ifdef WA_AWDL
#include "proximity_endpoint.inc"
#else
    void exchangeDiscovery(bool) {}
    void observeDirect() {}
    void haltDirect(bool) {}
    bool directEvents() const { return false; }
    bool serviceDirect() { return true; }
#endif
    using Carrier = bool (*)(IO80211Controller *,bool);
    Carrier carrier=nullptr;
    uint32_t changes=0, handled=0, notedEpoch=0, observed[5]{};
    bool started=false;
#ifdef WA_RUNTIME_MSI
    bool eventMode=true;
#else
    bool eventMode=false;
#endif
    bool subscribed=false;
    uint32_t dataPending=0;
#ifdef WA_EVENT_PROBE
    WakeProbe wake;
    PolicyProbe policies;
    RequestCounter regionReads{}, regionWrites{};
    uint32_t regionCommits=0;
    void observeRadioRequest(unsigned id,const void *data) { policies.bluetooth(id,data); }
#endif
    uint64_t sampleTime=0, retryAt=0, publicationRetryAt=0;
    unsigned retryDelay=0;
    uint32_t powerEpoch=0, retryEpoch=0, retryPowerEpoch=0;
    FrontTrace snapshot{};
    RequestCounter latency{}, address{}, association{};
    RequestCounter fastLane{}, linkDone{}, enumeration{};
    LinkRequests policy{};
    // The device task writes the back buffer. Exchange swaps it on the control queue. System queries never
    // access hardware.
    Neighbors nearby[2]{};
    unsigned visibleNeighbors=0;
    Exclusions excluded{};
    RoamProfile profiles{};
    Reassoc reassociation{};
    uint32_t profileChanges=0;
    bool reassocQueued=false,roamPending=false;
    IOReturn roamProfile(const void *data,size_t n) {
        if (!data || n!=sizeof profiles) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !enabled()) return kIOReturnNotReady;
        __builtin_memcpy(&profiles,data,n);
        ++profileChanges;
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::RoamProfiles);
#endif
        update();
        return kIOReturnSuccess;
    }
    IOReturn currentBss(void *out) {
        if (!out) return kIOReturnBadArgument;
        if (!menu.current() || !menu.latest.observations) return kIOReturnNotReady;
        __builtin_memcpy(out,menu.latest.observation,sizeof menu.latest.observation);
        return kIOReturnSuccess;
    }
    IOReturn extendedBss(void *out) {
        if (!out) return kIOReturnBadArgument;
        if (!menu.current()) return kIOReturnNotReady;
        describeExtendedBss(*static_cast<uint8_t (*)[0x214]>(out),menu.ap,menu.phy);
        return kIOReturnSuccess;
    }
    ArpSchedule arp{};
    uint64_t nextArp=0;
    LinkRefusals linkRefusals{};
    enum Reminder : uint8_t { Capabilities=1, Enumerated=2 };
    uint8_t reminders=0, delivered=0;
    bool announced=false, retryNotice=false, firmwarePosted=false;
    bool retryCarrier=false;
    uint32_t addressRevision=0, receivedRevision=0;
    MacAddress requested{};
    uint64_t visibleAddress=0;
    void publishAddress(const MacAddress &value) {
        uint64_t bits=0;
        __builtin_memcpy(&bits,value.bytes,6);
        __atomic_store_n(&visibleAddress,bits,__ATOMIC_RELEASE);
    }
    bool currentAddress(void *out) const {
        const uint64_t bits=__atomic_load_n(&visibleAddress,__ATOMIC_ACQUIRE);
        if (!bits) return false;
        __builtin_memcpy(out,&bits,6);
        return true;
    }
    IOReturn addressUnderGate(const MacAddress &next) {
        if (!open() || !current()) return kIOReturnNotReady;
        if (next==requested) return kIOReturnSuccess;
        sleepChanges();
        const auto result=menu.changeAddress();
        if (result==Admission::Yes) {
            requested=next;
            __atomic_fetch_add(&addressRevision,1u,__ATOMIC_RELEASE);
        }
        return accept(result);
    }
    IOReturn localPhy(unsigned id,void *out,size_t n) {
        if (!out || !((id==154 && n==32) || (id==214 && n==20) || (id==570 && n==40)))
            return kIOReturnBadArgument;
        if (!port || stopped() || closed()) return kIOReturnNotReady;
        query();
#ifdef WA_EVENT_PROBE
        policies.count(id==154 ? PolicyProbe::Ht : id==214 ? PolicyProbe::Vht : PolicyProbe::He);
#endif
        IOLockLock(lock);
        const bool described=describeLocalPhy(id,port->radio.description(),map(),static_cast<uint8_t *>(out));
        IOLockUnlock(lock);
        return described ? kIOReturnSuccess : kIOReturnUnsupported;
    }
    IOReturn txQuery(unsigned id,void *out,size_t n) {
        if (!out || !((id==8 && n==24) || ((id==55 || id==57 || id==353) && n==8) ||
                       (id==195 && n==20)))
            return kIOReturnBadArgument;
        if (!gated() || !open() || !enabled()) return kIOReturnNotReady;
        query();
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::RateQueries);
#endif
        if (!menu.connected()) return IOReturn(0xe0822403);
        // joined and clearView reset samples across associations. Idle time leaves the last TX modulation
        // unchanged.
        const auto &rate=menu.lastTx.rate;
        if (!rate.mbps()) return kIOReturnNotReady;
        uint32_t buf[6]={1};
        if (id==8) {
            buf[1]=1;
            buf[2]=rate.mbps();
        } else if (id==353) {
            buf[1]=rate.streams;
        } else {
            if (rate.mode==PhyMode::Legacy || (id==195 && rate.mode!=PhyMode::Vht))
                return kIOReturnUnsupported;
            buf[1]=id==55 ? rate.giNs : rate.mcs;
            buf[2]=rate.streams;
            buf[3]=rate.widthMHz;
            buf[4]=rate.giNs;
        }
        __builtin_memcpy(out,buf,n);
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::RateReplies);
#endif
        return kIOReturnSuccess;
    }
    ScanPrivacy scanPrivacy{};
    // WCL supplies merged state. Autonomous roaming locks still permit explicit joins and regular scans.
    bool roamLocked=false;
    IOReturn roamLock(const void *data,size_t n) {
        if (!data || n!=1 || *static_cast<const uint8_t *>(data)>1) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !enabled() || !menu.operational()) return kIOReturnNotReady;
        roamLocked=*static_cast<const uint8_t *>(data)!=0;
        update();
#ifdef WA_EVENT_PROBE
        policies.count(roamLocked ? PolicyProbe::LockCalls : PolicyProbe::UnlockCalls);
#endif
        return kIOReturnSuccess;
    }
    IOReturn reassociate(const void *data,size_t n) {
        Reassoc request{};
        if (!request.read(data,n)) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !enabled() || !menu.connected()) return kIOReturnNotReady;
        const bool broadcast=request.any();
#ifdef WA_EVENT_PROBE
        policies.count(broadcast ? PolicyProbe::RoamAny : PolicyProbe::RoamDirected);
        if (roamLocked && broadcast) policies.count(PolicyProbe::RoamBlocked);
#endif
        if (roamLocked && broadcast) return kIOReturnNotPermitted;
        if (countryPending || reassocQueued || roamPending || menu.waiting454) return kIOReturnBusy;
        reassociation=request;
        reassocQueued=true;
        update();
        return kIOReturnSuccess;
    }
    IOReturn setScanPrivacy(const void *data,size_t n) {
        if (!port || !gated() || !open() || !enabled() || !menu.operational()) return kIOReturnNotReady;
        if (!port->radio.description().controls.privateProbes) return kIOReturnUnsupported;
        const auto result=scanPrivacy.set(data,n);
#ifdef WA_EVENT_PROBE
        if (!result) policies.count(scanPrivacy.enabled ? PolicyProbe::PrivateOn : PolicyProbe::PrivateOff);
#endif
        return result;
    }
    IOReturn changeElement(const void *data,size_t n) {
        if (!port || !gated() || !open() || !enabled() || !menu.operational()) return kIOReturnNotReady;
        const auto limit=port->radio.description().controls.probeBytes;
        const auto result=menu.changeElement(static_cast<const uint8_t *>(data),n,limit);
#ifdef WA_EVENT_PROBE
        policies.count(result==1 ? PolicyProbe::Ies : PolicyProbe::IeRejected);
#endif
        switch (result) {
        case 1: return kIOReturnSuccess;
        case 2: return kIOReturnUnsupported;
        case 3: return kIOReturnNoResources;
        default: return kIOReturnBadArgument;
        }
    }
    IOReturn hotChannels(void *out,size_t n) {
        if (!out || n!=20) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !enabled() || !menu.connected()) return kIOReturnNotReady;
        const auto &view=nearby[visibleNeighbors];
        if (!view.owner || view.owner!=policy.current.owner) return kIOReturnNotReady;
        // Exclude the specified AP. Rank seven distinct channels by signal then recency.
        const auto at=now();
        constexpr unsigned limit=7;
        const Neighbors::Row *best[limit]{};
        uint32_t count=0;
        for (unsigned i=0;i<view.count;++i) {
            const auto &r=view.rows[i];
            if (r.seen>at || at-r.seen>Neighbors::lifetime || excluded.contains(r.bssid)) continue;
            unsigned j=0;
            while (j<count && best[j]->channel!=r.channel) ++j;
            const auto better=[&](const Neighbors::Row *v) {
                return r.signal>v->signal || (r.signal==v->signal && r.seen>v->seen);
            };
            if (j<count && !better(best[j])) continue;
            if (j==count && count<limit) ++count;
            while (j && better(best[j-1])) {
                if (j<limit) best[j]=best[j-1];
                --j;
            }
            if (j<limit) best[j]=&r;
        }
        uint8_t raw[20]{};
        for (unsigned i=0;i<count;++i) {
            const uint16_t spec=channelSpec(best[i]->channel);
            __builtin_memcpy(raw+2*i,&spec,2);
        }
        __builtin_memcpy(raw+16,&count,4);
        __builtin_memcpy(out,raw,20);
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::HotReads);
        policies.note(PolicyProbe::HotCount,count);
#endif
        return kIOReturnSuccess;
    }
    IOReturn excludeBss(const void *data,size_t n) {
        if (!data || n!=43) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !enabled() || !policy.current.owner) return kIOReturnNotReady;
        Exclusions next{};
        const auto *p=static_cast<const uint8_t *>(data);
        next.count=p[0];
        if (next.count>7) return kIOReturnBadArgument;
        for (unsigned i=0;i<next.count;++i) {
            __builtin_memcpy(next.list[i].bytes,p+1+6*i,6);
            if (!next.list[i].valid()) return kIOReturnBadArgument;
        }
        excluded=next;
        update();
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::BssLists);
#endif
        return kIOReturnSuccess;
    }
    IOReturn powerPreference(void *out,size_t n) {
        if (!out || n!=8) return kIOReturnBadArgument;
        if (!port || !gated() || stopped()) return kIOReturnNotReady;
        if (!port->radio.description().controls.dynamicPower) return kIOReturnUnsupported;
        const uint32_t value=policy.preference;
        __builtin_memcpy(static_cast<uint8_t *>(out)+4,&value,4);
        return kIOReturnSuccess;
    }
    IOReturn configureArp(const void *data,size_t n) {
        if (!port || !gated() || stopped()) return kIOReturnNotReady;
        bool didChange=false;
        const auto result=arp.configure(data,n,open() && enabled() && policy.current.owner,now(),didChange);
#ifdef WA_EVENT_PROBE
        if (didChange) policies.address(data,result==kIOReturnUnsupported);
#endif
        if (didChange) update();
        return result;
    }
    IOReturn configureLink(unsigned id,const void *data,size_t n) {
        if (!port || !gated() || stopped()) return kIOReturnNotReady;
        const IOReturn result=policy.set(id,data,n,port->radio.description().controls,linkRefusals);
#ifdef WA_EVENT_PROBE
        policies.policy(id,!result,policy.current,data);
#endif
        if (!result && id!=5 && policy.current.owner) update();
        return result;
    }
    IOReturn trafficCounters(void *out,size_t n) {
        if (!out || n!=56) return kIOReturnBadArgument;
        if (!gated() || !port) return kIOReturnNotReady;
        uint64_t counters[7]{};
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::TrafficQueries);
#endif
        port->engine.outgoingAc.read(counters[0],counters[2]);
        port->engine.incomingAc.read(counters[1],counters[3]);
        // 25G332 measures elapsed nanoseconds including sleep. Device return and command deadlines use a
        // clock paused during sleep.
        absolutetime_to_nanoseconds(mach_continuous_time(),counters+6);
        __builtin_memcpy(out,counters,sizeof counters);
        return kIOReturnSuccess;
    }
    IOReturn lowLatency(void *out) {
        // Tahoe reads four session bytes before joining. No low-latency or P2P sessions are active here.
        if (!out) return latency.record(kIOReturnBadArgument);
        if (!open() || !enabled()) return latency.record(kIOReturnNotReady);
        __builtin_memset(out,0,4);
        return latency.record(kIOReturnSuccess);
    }
    IOReturn updateFastLane(const void *request) {
        if (!request) return fastLane.record(kIOReturnBadArgument);
        // On 25G332 byte one controls the Skywalk flag. Byte two controls Broadcom ACM override.
        setFastlaneCapable(infra,*static_cast<const uint8_t *>(request)!=0);
        // 25G332 setCurrentBSS writes 502 after 454. IP configuration 444 may never repeat across APs
        // retaining an address.
        if (menu.waiting454) {
            menu.confirmed454=true;
            update();
        }
        return fastLane.record(kIOReturnSuccess);
    }
    IOReturn linkUpDone() {
        const bool ready=gated() && open() && enabled() && menu.connected();
        return linkDone.record(ready ? kIOReturnSuccess : kIOReturnNotReady);
    }
    IOReturn changeAddress(const void *bytes,size_t size) {
        const auto result=requestAddress(bytes,size);
        return address.record(result);
    }
    IOReturn requestAddress(const void *bytes,size_t size) {
        MacAddress next{};
        if (!bytes || size!=6) return kIOReturnBadArgument;
        __builtin_memcpy(next.bytes,bytes,6);
        if (!next.valid()) return kIOReturnBadArgument;
        if (!open()) return kIOReturnNotReady;
        return queue->inGate() ? addressUnderGate(next) : sync(Action::Address,&next);
    }

    const Region &map() const { return port->published; }
    // GET can run outside the gate. Share the published table read lock with virtual interface queries.
    IOReturn countryCode(apple80211_country_code_data *out) {
        if (!out) return kIOReturnBadArgument;
        if (!port) return kIOReturnNotReady;
        query();
        *out={};
        out->version=APPLE80211_VERSION;
        IOLockLock(lock);
        __builtin_memcpy(out->cc,countryOnWire(map()),3);
        IOLockUnlock(lock);
        return kIOReturnSuccess;
    }
    bool countryPending=false;
    bool country(const char *input,Region &out) const {
        char code[]={input[0],input[1]};
        for (auto &c:code) if (c>='a' && c<='z') c-=32;
        // Resolve Apple aliases here. Only canonical keys reach the database.
        if (code[0]=='X') {
            const char *alias=nullptr;
            switch (code[1]) {
            case 'Z': alias="00"; break;
            case '0': case 'A': alias="US"; break;
            case '2': alias="GB"; break;
            case '3': alias="JP"; break;
            case 'B': alias="CA"; break;
            }
            if (alias) __builtin_memcpy(code,alias,2);
        }
        if (!lookupRegion(code,out)) return false;
        port->radio.constrain(out);
        return out.count!=0;
    }
    static void fillChannel(apple80211_channel &ch,const Rule &r,const Region &table) {
        ch.version=APPLE80211_VERSION;
        ch.channel=r.primary;
        ch.flags=APPLE80211_C_FLAG_20MHZ |
                 (r.primary>14 ? APPLE80211_C_FLAG_5GHZ : APPLE80211_C_FLAG_2GHZ);
        if (table.permits(r.primary)) ch.flags|=APPLE80211_C_FLAG_ACTIVE;
        if (r.dfs) ch.flags|=APPLE80211_C_FLAG_DFS;
    }
    IOReturn countryChannels(apple80211_country_channel_data *out) {
        if (!out) return kIOReturnBadArgument;
        if (!port || !gated() || !open()) return kIOReturnNotReady;
        auto &table=port->queryRegion;
        if (!country(out->cc,table)) return kIOReturnBadArgument;
        out->version=APPLE80211_VERSION;
        out->num_channels=table.count;
        __builtin_memset(out->supported_channels,0,sizeof out->supported_channels);
        for (unsigned i=0;i<table.count;++i) fillChannel(out->supported_channels[i],table.rules[i],table);
        return kIOReturnSuccess;
    }
    IOReturn setCountry(unsigned version,const char (&code)[2]) {
        if (version!=APPLE80211_VERSION) return kIOReturnBadArgument;
        if (!port || !gated() || !open() || !menu.operational() || !enabled()) return kIOReturnNotReady;
        auto &next=port->queryRegion;
        if (!country(code,next)) return kIOReturnBadArgument;
        if (countryPending)
            return !__builtin_memcmp(next.code,port->nextRegion.code,2) ? kIOReturnSuccess : kIOReturnBusy;
        if (!__builtin_memcmp(next.code,map().code,2)) return kIOReturnSuccess;
        if (menu.scanning() || menu.pending() || roamPending || reassocQueued ||
            (menu.connected() && !next.permits(menu.phy.operating()))) return kIOReturnBusy;
        port->nextRegion=next;
        countryPending=true;
        update();
        return kIOReturnSuccess;
    }
    // On 25G332 firmware change events refresh channels before interface notifications. GET reads the
    // previous snapshot during handoff.
    void exchangeCountry(bool ready) {
        auto &io=*port;
        if (!ready) countryPending=false;
        io.changingRegion=countryPending;
        if (!__builtin_memcmp(io.published.code,io.radio.region.code,2)) return;
        IOLockLock(lock);
        io.published=io.radio.region;
#ifdef WA_AWDL
        const auto sink=direct.sink;
#endif
        IOLockUnlock(lock);
        countryPending=io.changingRegion=false;
        if (!ready) return;
#ifdef WA_EVENT_PROBE
        ++regionCommits;
#endif
        post(APPLE80211_M_COUNTRY_CODE_CHANGED,nullptr,0,true);
#ifdef WA_AWDL
        if (sink.event) sink.event(sink.context,APPLE80211_M_COUNTRY_CODE_CHANGED,nullptr,0);
#endif
    }
    // Traffic events preserve system request IDs and require no per-packet gate entry or registry write.
    void kick(uint32_t source) {
        if (!awake() || !enabled()) return;
        if (!__atomic_fetch_or(&dataPending,source,__ATOMIC_ACQ_REL) &&
            __atomic_load_n(&started,__ATOMIC_ACQUIRE)) thread_call_enter(device);
    }
    static void fromDevice(void *context) {
        auto &e=*static_cast<Endpoint *>(context);
#ifdef WA_EVENT_PROBE
        e.wake.edge();
#endif
        e.kick(1);
    }
    void schedule() {
        __atomic_fetch_add(&changes,1u,__ATOMIC_RELEASE);
        if (__atomic_load_n(&started,__ATOMIC_ACQUIRE)) thread_call_enter(device);
    }
    // The kernel can query capabilities before airportd subscribes. Record each source once and coalesce
    // delivery. Defer other requests arriving during submission. Repeated queries cannot loop
    // notifications.
    void remind(Reminder source) {
        if (!open() || !enabled() || __atomic_load_n(&link,__ATOMIC_ACQUIRE)!=6) return;
        if (!(__atomic_fetch_or(&reminders,source,__ATOMIC_ACQ_REL)&source)) schedule();
    }
    void capabilitiesRead() { remind(Capabilities); }
    IOReturn enumerated(const void *request) {
        if (!request) return enumeration.record(kIOReturnBadArgument);
        enumeration.record(kIOReturnSuccess);
        remind(Enumerated);
        return kIOReturnSuccess;
    }
    void notifyAvailability(bool ready) {
        if (!ready) {
            __atomic_store_n(&reminders,0,__ATOMIC_RELEASE);
        } else if (!firmwarePosted) {
            // Event 49 prompts scan address setup. Address callbacks, enumeration, capability queries and
            // 55 retries cannot imply a firmware restart. Require actual device shutdown before repeating.
            if (!menu.firmwareLoaded(*this)) {
                retryNotice=true;
                return;
            }
            firmwarePosted=true;
        }
        const uint8_t pending=ready ? __atomic_load_n(&reminders,__ATOMIC_ACQUIRE) : 0;
        if (announced==ready && pending==delivered && !retryNotice) return;
        retryNotice=!menu.notifyDriver(*this,ready);
        if (retryNotice) return;
        announced=ready;
        delivered=pending;
    }
    void begin() {
        __atomic_store_n(&started,true,__ATOMIC_RELEASE);
        schedule();
    }
    void interrupt() { if (port) port->invalidate(); }
    IOReturn outputStart(IONetworkInterface *net) {
        if (!open() || !enabled()) return kIOReturnNotReady;
        // Sleep can intervene between dequeue and acceptance. Successful dequeue need not leave a usable
        // packet.
        bool queued=false;
        const auto result=port->pull(net,queued);
        if (eventMode && queued) kick(2);
        return result;
    }
    void observeSlot(unsigned index) {
#ifdef WA_EVENT_PROBE
        policies.refused(index);
#endif
        // Record only whether coexistence was requested. Return unsupported without evidence of successful
        // link or antenna policy setup.
        constexpr unsigned slots[]={103,104,106,193,30};
        for (unsigned i=0;i<5;++i) if (index==slots[i]) __atomic_fetch_add(observed+i,1u,__ATOMIC_RELAXED);
    }
    bool post(unsigned id, void *payload, unsigned size, bool wcl) override {
        return gated() && current() && !closed() && menu.trace.paired &&
               office->sendMail(infra,id,payload,size,wcl)==kIOReturnSuccess;
    }
    void linkChanged(uint64_t id) override {
        if (policy.current.owner!=id) {
            arp={};
            excluded={};
            // Follow 25G332 handleLinkEvent. New values apply to future requests. Accepted scans retain
            // their snapshot.
            scanPrivacy.current={};
        }
        policy.changed(id);
        port->change(id);
    }
    void quality(int q) override {
        infra->setLQM(static_cast<unsigned long long>(static_cast<long long>(q)));
    }
    void sleepChanges() {
        const uint32_t until=epoch();
        while (notedEpoch!=until) {
            ++notedEpoch;
            menu.sleep(notedEpoch&1);
        }
    }
    IOReturn process(Call &c) {
        if (c.op==Action::Arp && c.value) {
            auto &jobs=port->engine;
            if (!current() || !menu.connected() || !open() || !enabled() ||
                !jobs.running || jobs.running!=policy.current.owner || !(requested==jobs.applied))
                return kIOReturnNotReady;
            const auto status=arp.take(now(),infra,requested,*static_cast<ArpImage *>(c.value));
#ifdef WA_EVENT_PROBE
            policies.count(PolicyProbe::ArpRead);
            if (status) policies.count(PolicyProbe::ArpSkipped);
#endif
            nextArp=arp.next();
            return status;
        }
        if (c.op==Action::Address && c.value)
            return addressUnderGate(*static_cast<const MacAddress *>(c.value));
        if (c.op!=Action::Exchange || !current()) return kIOReturnNotReady;
        visibleNeighbors^=1;
        port->engine.requested=requested;
        receivedRevision=__atomic_load_n(&addressRevision,__ATOMIC_ACQUIRE);
        port->engine.addressRevision=receivedRevision;
        sleepChanges();
        exchangeCountry(c.ran && enabled() && awake() && !port->cancelled());
        exchangeDiscovery(c.ran && !port->cancelled());
        if (closed()) menu.close();
        else if (menu.trace.paired) {
            const bool ready=c.ran && !port->cancelled();
            auto &roam=port->engine.roam;
            roam.locked=roamLocked;
            roam.excluded=excluded;
            if (profileChanges) {
                roam.config=profiles;
                roam.nextScan=roam.lastFull=roam.partial=roam.period=0;
#ifdef WA_EVENT_PROBE
                roam.trace.profiles+=profileChanges;
                roam.trace.profile=profiles.profile;
                roam.trace.bands=unsigned(profiles.bands[0].enabled!=0) |
                                 (unsigned(profiles.bands[1].enabled!=0)<<1);
                roam.trace.brackets=0;
                for (unsigned band=0;band<2;++band) {
                    if (!profiles.bands[band].enabled) continue;
                    for (unsigned index=0;index<3;++index) {
                        const auto &entry=profiles.bands[band].brackets[index];
                        if (!entry.trigger) break;
                        if (entry.bands&3) roam.trace.brackets|=1u<<(3*band+index);
                    }
                }
#endif
                profileChanges=0;
            }
            menu.exchange(port->engine,*this,ready,now());
            roam.awaiting=menu.waiting454;
            if (reassocQueued && (!ready || !menu.connected() || (!roam.pending() && !roam.awaiting))) {
                if (menu.connected() && ready) {
                    roam.request=reassociation;
                    roam.forced=true;
                }
                reassocQueued=false;
                erase(&reassociation,sizeof reassociation);
            }
            roamPending=roam.pending();
            notifyAvailability(ready && open() && enabled() && !port->cancelled() &&
                               __atomic_load_n(&link,__ATOMIC_ACQUIRE)==6);
        }
        if (!c.ran || !enabled() || !awake()) {
            policy={}; arp={}; excluded={}; scanPrivacy={}; linkRefusals={}; roamLocked=false;
        }
        else linkRefusals=port->engine.linkRefusals;
        nextArp=arp.next();
        port->engine.linkPolicy=policy.snapshot();
#ifdef WA_EVENT_PROBE
        policies.note(PolicyProbe::Window,policy.current.aggregation.window);
        policies.note(PolicyProbe::TxDisabled,policy.current.aggregation.disableTx);
        policies.requested(port->engine.linkPolicy,roamLocked);
        policies.note(PolicyProbe::LongRequested,policy.current.longAttempts);
        policies.note(PolicyProbe::TxSamples,port->engine.txSamples);
        policies.note(PolicyProbe::TxMbps,menu.connected() ? menu.lastTx.rate.mbps() : 0);
#endif
        auto &copy=snapshot;
        copy.menu=menu.trace;
        copy.menu.btProfiles=__atomic_load_n(observed,__ATOMIC_RELAXED);
        copy.menu.btActive=__atomic_load_n(observed+1,__ATOMIC_RELAXED);
        copy.menu.btChain=__atomic_load_n(observed+2,__ATOMIC_RELAXED);
        copy.menu.btExtended=__atomic_load_n(observed+3,__ATOMIC_RELAXED);
        copy.menu.btNss=__atomic_load_n(observed+4,__ATOMIC_RELAXED);
        copy.state=__atomic_load_n(&link,__ATOMIC_ACQUIRE);
        copy.code=__atomic_load_n(&code,__ATOMIC_ACQUIRE);
        copy.epoch=notedEpoch;
        copy.wrong=__atomic_load_n(&wrongGate,__ATOMIC_RELAXED);
        copy.requests=__atomic_load_n(&queries,__ATOMIC_RELAXED);
        copy.unsupported=__atomic_load_n(&unhandled,__ATOMIC_RELAXED);
        for (unsigned i=0;i<7;++i) copy.seen[i]=__atomic_load_n(seen+i,__ATOMIC_RELAXED);
        copy.traffic=menu.connected() ? port->engine.traffic : LinkTraffic{};
        copy.latency=latency.read();
        copy.address=address.read();
        copy.association=association.read();
        copy.fastLane=fastLane.read();
        copy.linkDone=linkDone.read();
        copy.enumeration=enumeration.read();
        copy.ready=c.ran;
        copy.joining=menu.pending();
        return kIOReturnSuccess;
    }
    IOReturn accept(Admission a) {
        update();
        switch (a) {
        case Admission::Yes: return kIOReturnSuccess;
        case Admission::Busy: return kIOReturnBusy;
        case Admission::Bad: return kIOReturnBadArgument;
        case Admission::Refused: return kIOReturnUnsupported;
        default: return kIOReturnNotReady;
        }
    }
    IOReturn configureScan(const void *request,size_t n) {
        if (!request || n!=8) return kIOReturnBadArgument;
        if (!gated() || stopped()) return kIOReturnNotReady;
        uint32_t ms=0;
        // As in Broadcom 446, read the first value only. Current 441 +0x50 supplies the inter-slice
        // interval.
        __builtin_memcpy(&ms,request,4);
        menu.scanAway(ms);
#ifdef WA_EVENT_PROBE
        policies.count(PolicyProbe::ScanDefaults);
#endif
        return kIOReturnSuccess;
    }
    IOReturn scan(apple80211ScanRequest *request) {
        if (!port || !gated() || !open()) return kIOReturnNotReady;
        sleepChanges();
        if (countryPending) return kIOReturnBusy;
        ScanAttributes native{};
        const auto result=menu.scan(reinterpret_cast<const uint8_t *>(request),0x1550,map(),now(),native);
        if (result==Admission::Yes && port->radio.description().controls.privateProbes) {
            auto &plan=menu.acceptedScan();
            for (auto mode:plan.channels) if (mode==2) {
                auto from=scanPrivacy.source(native.privateScan,requested,port->radio.address);
                __builtin_memcpy(plan.probeAddress,from.bytes,6);
                break;
            }
        }
#ifdef WA_EVENT_PROBE
        if (result==Admission::Yes) policies.schedule(menu.acceptedScan(),native);
#endif
        return accept(result);
    }
    IOReturn cancel() {
        if (stopped() || !gated()) return kIOReturnNotReady;
        const bool yes=menu.cancel();
        update();
        return yes ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn associate(const void *request) {
        if (!port || !gated() || !open()) return association.record(kIOReturnNotReady);
        sleepChanges();
        if (countryPending) return association.record(kIOReturnBusy);
        const auto admitted=menu.associate(static_cast<const uint8_t *>(request),0x2cc);
        if (admitted==Admission::Yes && port->radio.description().controls.privateProbes)
            menu.directedSource(scanPrivacy.source(false,requested,port->radio.address));
        const auto result=accept(admitted);
        return association.record(result);
    }
    IOReturn leave(bool abort) {
        if (!gated() || !open()) return kIOReturnNotReady;
        menu.leave(abort);
        update();
        return kIOReturnSuccess;
    }
    void switchPower(bool on) {
        const bool flipped=__atomic_load_n(&powered,__ATOMIC_ACQUIRE)!=on;
        if (enabled()!=on && !on) interrupt();
        menu.power(on);
        __atomic_store_n(&powered,on,__ATOMIC_RELEASE);
        if (flipped) __atomic_fetch_add(&powerEpoch,1u,__ATOMIC_RELEASE);
        update();
    }

    static uint64_t now() {
        uint64_t ns=0;
        absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
        return ns/1000;
    }
    void observe() {
        snapshot.generation=++port->radio.publication;
        port->snapshot();
        port->counters.generation=snapshot.generation;
        // System observers may run synchronously inside setProperty. Keep borrowed device memory and
        // control queues private.
        port->radio.observe();
#ifdef WA_BA_PROBE
        auto &ba=port->engine.diagnostics.ba;
        ba.generation=snapshot.generation;
        owner->setProperty("WABaProbe",&ba,sizeof ba);
#endif
#ifdef WA_EVENT_PROBE
        observeDirect();
        auto &queues=port->engine.diagnostics.timing.stats;
        queues.generation=snapshot.generation;
        owner->setProperty("WAQueueProbe",&queues,sizeof queues);
        auto &echo=port->engine.diagnostics.timing.echo;
        echo.generation=snapshot.generation;
        echo.stampUs=port->engine.diagnostics.timing.stamp();
        owner->setProperty("WAHomeEcho",&echo,sizeof echo);
        auto &scan=port->engine.diagnostics.timing.scan;
        scan.generation=snapshot.generation;
        owner->setProperty("WAScanProbe",&scan,sizeof scan);
        wake.stats.generation=snapshot.generation;
        owner->setProperty("WAWakeProbe",&wake.stats,sizeof wake.stats);
        PolicyProbe::Values stats;
        policies.publish(stats,snapshot.generation);
        const auto &tx=port->engine.outgoingAc;
        const auto &rx=port->engine.incomingAc;
        // Probes use 32 bits. GET 434 retains full 64-bit totals.
        stats.words[PolicyProbe::TxVideo]=uint32_t(tx.counter(Ac::Video));
        stats.words[PolicyProbe::TxVoice]=uint32_t(tx.counter(Ac::Voice));
        stats.words[PolicyProbe::RxVideo]=uint32_t(rx.counter(Ac::Video));
        stats.words[PolicyProbe::RxVoice]=uint32_t(rx.counter(Ac::Voice));
        if (const auto *r=port->runtime) {
            const auto &ack=r->linkObservation;
            stats.words[PolicyProbe::LinkRefused]=r->linkRefusals.rts || r->linkRefusals.power;
            stats.words[PolicyProbe::RtsRefused]=r->linkRefusals.rts;
            stats.words[PolicyProbe::PowerRefused]=r->linkRefusals.power;
            stats.words[PolicyProbe::RtsReplies]=ack.rtsReply.count;
            stats.words[PolicyProbe::PowerReplies]=ack.powerReply.count;
            stats.words[PolicyProbe::RtsStatus]=ack.rtsReply.status;
            stats.words[PolicyProbe::PowerStatus]=ack.powerReply.status;
            stats.words[PolicyProbe::RtsReplyTarget]=ack.rtsReply.target;
            stats.words[PolicyProbe::PowerReplyTarget]=ack.powerReply.target;
            stats.words[PolicyProbe::SettingChanges]=ack.changes;
            stats.words[PolicyProbe::RtsTight]=ack.tight;
            stats.words[PolicyProbe::RtsRestored]=ack.normal;
            stats.words[PolicyProbe::PowerOn]=ack.enabled;
            stats.words[PolicyProbe::PowerOff]=ack.disabled;
            if (ack.owner && ack.owner==port->engine.linkPolicy.owner && ack.owner==port->engine.running) {
                stats.words[PolicyProbe::SettingValid]=1;
                stats.words[PolicyProbe::PowerApplied]=ack.power;
                stats.words[PolicyProbe::RtsApplied]=ack.rts;
            }
        }
        owner->setProperty("WAWclProbe",&stats,sizeof stats);
        // Distinguish no request, gate rejection and applied region. Count entries and publications without
        // request contents.
        const auto writes=regionWrites.read();
        uint32_t regionStats[]={1,regionReads.read().calls,writes.calls,writes.status,regionCommits};
        owner->setProperty("WARegionProbe",regionStats,sizeof regionStats);
        auto &moves=port->engine.roam.trace;
        moves.submitted=port->engine.diagnostics.reassociations;
        const auto *tier=menu.connected() ? port->engine.roam.bracket(menu.ap) : nullptr;
        moves.currentTrigger=tier ? tier->trigger : 0;
        moves.currentDelta=tier ? tier->score[menu.ap.channel>14].delta : 0;
        owner->setProperty("WARoam",&moves,sizeof moves);
#endif
        owner->setProperty("WATraffic",&port->counters,sizeof port->counters);
        owner->setProperty("WAStation",&snapshot,sizeof snapshot);
        sampleTime=now();
    }
    bool mayRaiseLink() const {
        const auto &jobs=port->engine;
        return !port->cancelled() && !closed() && jobs.leaveReason==Cause::None &&
               !jobs.lost && jobs.running==port->active && jobs.applied.valid() && jobs.applied==jobs.requested &&
               receivedRevision==__atomic_load_n(&addressRevision,__ATOMIC_ACQUIRE);
    }
    void publishLink() {
        auto &io=*port;
        const bool up=io.active!=0;
        const bool change=io.active!=io.announced || retryCarrier;
        if ((!change && !io.stats.flags && !snapshot.linkPending) || closed()) return;
        snapshot.linkPending=1;
        if (up && !mayRaiseLink()) return;
        // Revoke only the old session inside the gate. Wait for output and flush system queues outside.
        // Report link down even on stop failure and block address changes and joins until cleanup succeeds.
        const bool stopped=up || io.syncOutput();
        bool mismatch=false;
        const bool flags=io.flags(up,mismatch);
        // On address change during association, leave first and synchronize all three copies at idle. On
        // readback failure alone, retain the session and retry without guessing previous values.
        if (mismatch && mayRaiseLink()) {
            ++io.stats.addressErrors;
            io.engine.leaveReason=Cause::AddressChange;
            io.engine.applied={};
            publishAddress({});
            return;
        }
        if (up && (!flags || !mayRaiseLink() || !io.syncOutput() || !mayRaiseLink())) return;
        // setLinkStatus may notify even when returning false. Retry the desired state without toggling.
        // Report down if withdrawing a failed link-up.
        if (change) {
            retryCarrier=!carrier(controller,up);
            if (retryCarrier) {
                ++snapshot.linkErrors;
                return;
            }
            io.announced=io.active;
            ++(up ? snapshot.linkUps : snapshot.linkDowns);
        }
        snapshot.linkPending=!flags || !stopped;
    }
    bool exchange(bool ready) {
        // receiveReady may deliver mid-batch. Present one consistent counter snapshot for this pass's
        // window events.
        port->reportInfra();
        handled=__atomic_load_n(&changes,__ATOMIC_ACQUIRE);
        auto &view=nearby[visibleNeighbors^1];
        if (ready && port->runtime) port->runtime->neighbors(view);
        else { view.owner=0; view.count=0; }
        if (sync(Action::Exchange,nullptr,ready)!=kIOReturnSuccess) {
            shutdown();
            owner->setProperty("WAGateFault",1,32);
            return false;
        }
        // Only the device task updates ifnet and controller links after sync returns.
        publishLink();
        return true;
    }
    bool wanted() const { return enabled() && awake() && !port->radio.blocked; }
    void takeDown(Cause why) {
        port->reportInfra();
        haltDirect(true);
        port->change(0);
        port->radio.stop(why);
        subscribed=false;
#ifdef WA_EVENT_PROBE
        wake.stopped();
#endif
        port->runtime=nullptr;
        firmwarePosted=false;
        port->engine.discard(why);
        leaveHardware();
    }
    bool resume() {
        IOLockLock(lock);
        const bool allowed=!inHardware && wanted();
        if (allowed) {
            port->arm();
            inHardware=true;
        }
        IOLockUnlock(lock);
        if (!allowed) return false;
        if (!port->startRadio()) {
            leaveHardware();
            return false;
        }
        haltDirect(false);
        return true;
    }
    void failure(uint32_t observedPower) {
        ++snapshot.faults;
        retryDelay=retryDelay ? (retryDelay<4000 ? retryDelay*2 : 8000) : 250;
        retryEpoch=epoch();
        retryPowerEpoch=observedPower;
        retryAt=now()+uint64_t(retryDelay)*1000;
    }
    unsigned pump();
    static void work(void *context,void *) {
        auto &e=*static_cast<Endpoint *>(context);
        const auto sources=__atomic_exchange_n(&e.dataPending,0u,__ATOMIC_ACQ_REL);
#ifdef WA_EVENT_PROBE
        e.port->engine.diagnostics.timing.edgeUs=e.wake.begin(
            sources,e.handled!=__atomic_load_n(&e.changes,__ATOMIC_ACQUIRE),e.port->engine.rxPackets);
#else
        (void)sources;
#endif
        unsigned next=e.pump();
#ifdef WA_EVENT_PROBE
        e.wake.end(e.port->engine.rxPackets);
#endif
        if (!next || e.closed()) return;
        uint64_t when=0;
        clock_interval_to_deadline(next,1000000,&when);
        thread_call_enter_delayed(e.device,when);
        // Delayed scheduling can overwrite a concurrent wakeup for this task.
        if (e.handled!=__atomic_load_n(&e.changes,__ATOMIC_ACQUIRE) ||
            __atomic_load_n(&e.dataPending,__ATOMIC_ACQUIRE)) thread_call_enter(e.device);
    }

    bool setup(IOService &root, IO80211Controller &parent, IO80211InfraProtocol &net,
               GateRun entry, StationIO &io, Carrier report) {
        if (!bind(root,parent,net,entry) || !io.runtime) return false;
        carrier=report;
        io.published=io.radio.region;
        port=&io;
        io.engine.clock.readUs=now;
#ifdef WA_EVENT_PROBE
        io.engine.diagnostics.timing.clockUs=io.engine.clock.readUs;
        io.normal.probe=io.priority.probe=io.engine.incoming.probe=&io.engine.diagnostics.timing;
#endif
        __builtin_memcpy(requested.bytes,io.radio.address,6);
        if (!requested.valid()) return false;
        io.engine.applied=io.engine.requested=requested;
        publishAddress(requested);
        inHardware=true;
        device=thread_call_allocate_with_options(work,this,THREAD_CALL_PRIORITY_USER,THREAD_CALL_OPTIONS_ONCE);
        if (!device) return false;
        sleepObserver=registerPrioritySleepWakeInterest(powerNotice,this,nullptr);
        return sleepObserver!=nullptr;
    }
};
} // namespace wa::tahoe

namespace wa::tahoe {
// Resume from actual device state. Enter the gate only for new requests, pending events and per-second
// statistics.
inline unsigned Endpoint::pump() {
    auto &io=*port;
    auto &jobs=io.engine;
    const auto changed=[&] { return handled!=__atomic_load_n(&changes,__ATOMIC_ACQUIRE); };
    const auto exit=[&](bool fault) {
        const uint32_t beforePower=__atomic_load_n(&powerEpoch,__ATOMIC_ACQUIRE);
        const bool expected=io.cancelled() || !wanted();
        const Cause reason=(epoch()&1) ? Cause::Sleep :
                           (fault && !expected ? Cause::Hardware : Cause::Offline);
        if (io.runtime) takeDown(reason);
        const bool toggledDuringStop=beforePower!=__atomic_load_n(&powerEpoch,__ATOMIC_ACQUIRE);
        if (reason==Cause::Hardware && !toggledDuringStop) failure(beforePower);
        else { retryAt=0; retryDelay=0; }
        if (!closed() && exchange(false)) {
            serviceDirect();
            observe();
        }
        else io.radio.observe();
        if (!wanted()) return awake() && snapshot.linkPending ? 100u : 0u;
        return (reason==Cause::Hardware && !toggledDuringStop) ? retryDelay : 1u;
    };
    if (closed()) return exit(false);
    if (io.runtime && (io.cancelled() || !wanted())) return exit(false);
    bool announce=false;
    if (!io.runtime) {
        if (!wanted()) return exit(false);
        const auto t=now();
        // The monotonic clock pauses during sleep. Reset backoff on wake or Wi-Fi toggles even within one
        // pump interval.
        const uint32_t currentPower=__atomic_load_n(&powerEpoch,__ATOMIC_ACQUIRE);
        if (retryAt && (retryEpoch!=epoch() || retryPowerEpoch!=currentPower)) {
            retryAt=0;
            retryDelay=0;
        }
        if (t<retryAt) {
            if (changed() && exchange(false)) observe();
            return unsigned((retryAt-t)/1000+1);
        }
        if (!resume()) return exit(true);
        ++snapshot.recoveries;
        retryAt=0;
        announce=true;
    }
    if (io.cancelled() || !wanted()) return exit(false);
    auto &r=*io.runtime;
    if (eventMode && !subscribed) {
        if (!r.notifications({this,fromDevice})) return exit(true);
        subscribed=true;
    }
    const auto t=now();
    bool publish=announce || !sampleTime || t-sampleTime>=1000000 || changed();
    // Retry immediately next pass. Slow persistent retries to avoid millisecond gate and property traffic.
    // Continue servicing requests, device events, cancellations and completions.
    const auto pending=[&] { return snapshot.linkPending || retryNotice; };
    const bool retry=pending() && t>=publicationRetryAt;
    if ((publish || retry) && !exchange(true)) return exit(false);
    if (retry && pending()) publicationRetryAt=t+100000;
    if (io.cancelled() || !wanted()) return exit(false);
    const auto before=jobs.applied;
    jobs.published=snapshot.linkPending ? 0 : io.announced;
    // Control queue blocking makes publication time unsuitable as a batch start for device traffic and
    // timeouts.
    if (io.changingRegion && r.available()) {
        if (!io.radio.updateRegion(io.nextRegion)) return exit(true);
        if (!exchange(true)) return exit(false);
        if (io.cancelled() || !wanted()) return exit(false);
    }
    if (!jobs.cycle(r,now(),io.changingRegion || (!io.active && snapshot.linkPending))) return exit(true);
    if (!(jobs.applied==before)) {
        publishAddress(jobs.applied);
        publish=true;
    }
    if (io.cancelled() || !wanted()) return exit(false);
    const bool declined=jobs.linkRefusals!=r.linkRefusals;
    jobs.linkRefusals=r.linkRefusals;
    if (declined || jobs.pending() || changed() || directEvents()) {
        publish|=declined || jobs.lost || jobs.linked || jobs.scanReady || jobs.associationReady;
        if (!exchange(true)) return exit(false);
    }
    if (!serviceDirect()) return exit(true);
    if (!pending()) {
        publish|=retry || publicationRetryAt!=0;
        publicationRetryAt=0;
    }
    jobs.txMore=false;
    // Pull address maintenance packets only when STA can accept them. Keep radio access off the control
    // queue.
    if (nextArp && now()>=nextArp && !snapshot.linkPending && r.online() && !jobs.roam.moving && !changed() &&
        jobs.running && jobs.running==io.announced && !jobs.lost && jobs.leaveReason==Cause::None &&
        r.pull(Flow{jobs.running},jobs.search && !jobs.activeSearch)!=Pull::Stop) {
        ArpImage image{};
        if (!sync(Action::Arp,&image) && !changed() && wanted() && !io.cancelled()) {
            const auto result=r.send(Flow{jobs.running},now(),image.bytes,image.n);
#ifdef WA_EVENT_PROBE
            if (result==Offer::Queued)
                policies.count(image.bytes[0]&1 ? PolicyProbe::GarpQueued : PolicyProbe::ArpQueued);
            else policies.count(PolicyProbe::ArpSkipped);
#endif
            if (result==Offer::Fault) return exit(true);
        }
    }
    if (!snapshot.linkPending && !jobs.packets(r,now())) return exit(true);
    io.endBurst();
    if (io.cancelled() || !wanted()) return exit(false);
    if (publish) observe();
    retryDelay=0;
    const auto wait=r.waitMs();
    if (!wait || (subscribed && jobs.txMore)) kick(4);
    if (!subscribed) {
        const unsigned period=r.online() ? 1 : (r.idle() ? 16 : 2);
        return wait && wait<period ? wait : period;
    }
    // Timers drive deadlines, queued submissions and missed interrupt recovery. Requeue on budget
    // exhaustion to yield the CPU.
    if (jobs.pendingOutput() || jobs.leaveReason!=Cause::None || (jobs.search && !jobs.activeSearch))
        return 1;
    return wait ? wait : 32;
}
} // namespace wa::tahoe
