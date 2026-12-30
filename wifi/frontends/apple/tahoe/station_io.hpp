#pragma once
#include "engine.hpp"
#include "bridge/radio.hpp"
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
#include "sequence_trace.hpp"
#endif
#include <IOKit/IOLocks.h>
#include <sys/kpi_mbuf.h>
#include <net/if.h>

namespace wa::tahoe {
struct TrafficTrace {
    uint32_t version=2, accepted=0, busy=0, refused=0, malformed=0, address=0, purged=0;
    uint32_t input=0, inputErrors=0, dropped=0, obsolete=0, flags=0;
    uint32_t addressChanges=0, addressErrors=0, generation=0;
    uint32_t pulls=0, dequeued=0, pauses=0, signals=0, resumes=0, paused=0, awaiting=0, depth=0, peak=0;
    uint32_t starts=0, stops=0, outputErrors=0, pushes=0, noFrames=0;
};

// Receive multicast in hardware and filter with a fixed hash table. Collisions can pass extra traffic to
// the system but cannot drop subscriptions or limit list size.
struct Multicast {
    uint64_t words[32]{};
    static unsigned index(const uint8_t *mac) {
        uint32_t hash=2166136261u;
        for (unsigned i=0;i<6;++i) hash=(hash^mac[i])*16777619u;
        return (hash^(hash>>16)) & 2047;
    }
    void include(const uint8_t *mac) {
        const auto h=index(mac);
        words[h>>6]|=1ULL<<(h&63);
    }
    bool accepts(unsigned h) const { return words[h>>6]&(1ULL<<(h&63)); }
};

// One BSD output producer. The device task owns pulls, RX and output start/stop. Four queues share 128
// one-based slots with zero for empty. Under txLock compare up to four heads and preserve system order
// across AC downgrades.
class OutputQueues {
public:
    static constexpr unsigned capacity=128;
#ifdef WA_EVENT_PROBE
    const QueueProbe *probe=nullptr;
#endif
private:
    struct Lane { unsigned head, tail; };
    Lane lanes[4]{};
    Packet slots[capacity]{};
    unsigned next[capacity]{};
    unsigned spare=0, used=0;
    uint64_t order=0;
public:
    unsigned size() const { return used; }
    unsigned available() const { return capacity-used; }
    void invalidate() {
        for (auto &lane:lanes) lane={};
        used=spare=0;
        order=0;
    }
    bool put(uint64_t id,const uint8_t *data,unsigned n,Ac ac) {
        if (!id || !available() || n<14 || n>sizeof(Packet::bytes) || unsigned(ac)>=4) return false;
        const auto index=spare ? spare : used+1;
        if (spare) spare=next[index-1];
        ++used;
        auto &p=slots[index-1];
        p.id=id;
        p.size=uint16_t(n);
        p.ac=ac;
        p.order=++order;
        __builtin_memcpy(p.bytes,data,n);
#ifdef WA_EVENT_PROBE
        p.queuedUs=probe ? probe->stamp() : 0;
#endif
        auto &lane=lanes[unsigned(ac)];
        if (lane.tail) next[lane.tail-1]=index;
        else lane.head=index;
        lane.tail=index;
        next[index-1]=0;
        return true;
    }
    bool take(Packet &out,unsigned allowed,uint64_t before) {
        unsigned index=0;
        for (unsigned ac=0;ac<4;++ac) {
            const auto head=lanes[ac].head;
            if (!(allowed&(1u<<ac)) || !head) continue;
            if (!index || slots[head-1].order<slots[index-1].order) index=head;
        }
        if (!index || (before && slots[index-1].order>=before)) return false;
        auto &p=slots[index-1];
        auto &lane=lanes[unsigned(p.ac)];
        out=p;
        __builtin_memset(&p,0,sizeof p);
        lane.head=next[index-1];
        if (!lane.head) lane.tail=0;
        next[index-1]=spare;
        spare=index;
        --used;
        return true;
    }
};

struct StationIO final : Stream {
    Radio &radio;
    // The control queue owns published and scratch tables. The device task borrows nextRegion read-only
    // during transition.
    Region published{},nextRegion{},queryRegion{};
    bool changingRegion=false;
    Engine engine;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // Allocate diagnostic rings on the device task heap. Sample under the gate and publish on the device
    // thread to keep the controller small.
    SequenceWatch sequences{};
#endif
    Runtime *runtime=nullptr;
    IOSimpleLock *txLock=nullptr;
    IOLock *rxLock=nullptr;
    IOEthernetInterface *bsd=nullptr;
    IO80211InfraProtocol *infra=nullptr;
    ifnet_t net=nullptr;
    bool usingLink=false;
    IONetworkInterface *sender=nullptr;
    uint64_t serving=0;
    enum class Pressure { Ready, Full, AwaitingPacket };
    Pressure pressure=Pressure::Ready;
    // Wake thresholds only coalesce signals in one device task. Each returned hardware slot can accept one
    // packet.
    enum class Wake : unsigned { First=1, Batch=8 };
#ifdef WA_WAKE_FIRST
    Wake wakeMode=Wake::First;
#else
    Wake wakeMode=Wake::Batch;
#endif
    Multicast subscribed[2]{};
    bool multicast=false;
    OutputQueues normal{};
    bool classify=false;
    Ring<16> priority{};
    Packet copy{};
    uint32_t epoch=0, generation=0;
    uint64_t active=0, announced=0;
    TrafficTrace stats{}, counters{};
    explicit StationIO(Radio &r) : radio(r),engine(*this) {}
    bool startRadio() {
        runtime=radio.boot(engine);
        return runtime!=nullptr;
    }
    bool prepare() {
        txLock=IOSimpleLockAlloc();
        rxLock=IOLockAlloc();
        return txLock && rxLock;
    }
    bool cancelled() const override {
        return __atomic_load_n(&epoch,__ATOMIC_ACQUIRE)!=generation;
    }
    void invalidate() { __atomic_fetch_add(&epoch,1u,__ATOMIC_RELEASE); }
    void arm() { generation=__atomic_load_n(&epoch,__ATOMIC_ACQUIRE); }
    static bool configureOutput(IONetworkInterface &link) {
        // Asynchronous if_start. Let the system choose queue length and scheduling without repeated pulls
        // inside the gate.
        return link.configureOutputPullModel(decltype(normal)::capacity,0,0,0,0)==kIOReturnSuccess;
    }
    void attach(IOEthernetInterface *link, ifnet_t ifp, IO80211InfraProtocol *primary) {
        link->flushOutputQueue();
        IOLockLock(rxLock);
        bsd=link;
        net=ifp;
        infra=primary;
        IOLockUnlock(rxLock);
    }
    // Borrow one interface per device task call. Unlock for system calls and await the last call before
    // detachment.
    IOEthernetInterface *borrowLink(IO80211InfraProtocol **primary=nullptr) {
        IOLockLock(rxLock);
        auto *link=bsd;
        usingLink=link!=nullptr;
        if (primary) *primary=link ? infra : nullptr;
        IOLockUnlock(rxLock);
        return link;
    }
    void returnLink() {
        IOLockLock(rxLock);
        usingLink=false;
        if (!bsd) IOLockWakeup(rxLock,&usingLink,false);
        IOLockUnlock(rxLock);
    }
    void detach() {
        IOLockLock(rxLock);
        auto *link=bsd;
        bsd=nullptr;
        net=nullptr;
        infra=nullptr;
        while (usingLink) IOLockSleep(rxLock,&usingLink,THREAD_UNINT);
        IOLockUnlock(rxLock);
        if (link) stopOutput(*link);
    }
    bool stopOutput(IOEthernetInterface &link) {
        IOSimpleLockLock(txLock);
        const bool stop=serving!=0;
        sender=nullptr;
        pressure=Pressure::Ready;
        IOSimpleLockUnlock(txLock);
        if (!stop) return true;
        // stop may wait for outputStart. On failure retain the generation and prevent restart.
        const auto result=link.stopOutputThread();
        if (!result) link.flushOutputQueue();
        IOSimpleLockLock(txLock);
        if (!result) { serving=0; ++stats.stops; }
        else ++stats.outputErrors;
        IOSimpleLockUnlock(txLock);
        return !result;
    }
    bool syncOutput() {
        auto *link=borrowLink();
        if (!link) return !active;
        bool ok=true;
        if (serving!=active) {
            ok=stopOutput(*link);
            if (ok && active) {
                // start can trigger the first pull before returning.
                IOSimpleLockLock(txLock);
                sender=link;
                serving=active;
                IOSimpleLockUnlock(txLock);
                ok=link->startOutputThread()==kIOReturnSuccess;
                IOSimpleLockLock(txLock);
                if (ok) ++stats.starts;
                else { sender=nullptr; serving=0; ++stats.outputErrors; }
                IOSimpleLockUnlock(txLock);
            }
        }
        returnLink();
        return ok;
    }
    void change(uint64_t id) {
        IOSimpleLockLock(txLock);
        if (active!=id) {
            stats.purged+=normal.size()+priority.size();
            normal.invalidate();
            priority.invalidate();
            pressure=Pressure::Ready;
            active=id;
            classify=id && engine.ap.wmm;
        }
        IOSimpleLockUnlock(txLock);
    }
    void snapshot() {
        IOSimpleLockLock(txLock);
        counters=stats;
        counters.paused=pressure==Pressure::Full;
        counters.awaiting=pressure==Pressure::AwaitingPacket;
        counters.depth=normal.size()+priority.size();
        IOSimpleLockUnlock(txLock);
        counters.dropped=engine.txDrops;
        counters.obsolete=engine.stale;
    }
    void unexpectedPush() {
        IOSimpleLockLock(txLock);
        ++stats.pushes;
        IOSimpleLockUnlock(txLock);
    }
    static Ac category(mbuf_t m) {
        switch (mbuf_get_traffic_class(m)) {
        case MBUF_TC_BK: return Ac::Background;
        case MBUF_TC_VI: return Ac::Video;
        case MBUF_TC_VO: return Ac::Voice;
        default: return Ac::BestEffort;
        }
    }
    bool acceptPacket(IONetworkInterface *link,uint64_t id,mbuf_t m,bool wmm) {
        bool queued=false;
        const auto n=mbuf_pkthdr_len(m);
        const bool valid=n>=14 && n<=sizeof copy.bytes && !mbuf_copydata(m,0,n,copy.bytes);
        const bool early=valid && wa::priority(wa_wifi_traffic(copy.bytes,n));
        const auto ac=wmm && valid && !early ? category(m) : Ac::BestEffort;
        IOSimpleLockLock(txLock);
        ++stats.dequeued;
        if (sender!=link || id!=active || id!=serving) ++stats.refused;
        else if (!valid) ++stats.malformed;
        else if ((early && priority.put(id,copy.bytes,unsigned(n))) ||
                 normal.put(id,copy.bytes,unsigned(n),ac)) {
            queued=true;
            ++stats.accepted;
            stats.address+=early;
            if (pressure==Pressure::AwaitingPacket) {
                pressure=Pressure::Ready;
                ++stats.resumes;
            }
            const auto depth=normal.size()+priority.size();
            if (depth>stats.peak) stats.peak=depth;
        } else ++stats.busy;
        IOSimpleLockUnlock(txLock);
        if (valid) __builtin_memset(copy.bytes,0,n);
        return queued;
    }
    IOReturn pull(IONetworkInterface *link,bool &pending) {
        pending=false;
        // On 25G332 each interface serializes outputStart. Only the device task concurrently frees slots.
        // Budget every unclassified packet as ordinary traffic without borrowing priority slots.
        IOSimpleLockLock(txLock);
        ++stats.pulls;
        const auto id=active;
        const bool ready=link && sender==link && id && id==serving;
        const unsigned room=normal.available();
        const bool wmm=classify;
        if (ready && !room && pressure!=Pressure::Full) {
            pressure=Pressure::Full;
            ++stats.pauses;
        }
        IOSimpleLockUnlock(txLock);
        if (!ready) return kIOReturnNotReady;
        if (!room) return kIOReturnNoResources;
        mbuf_t head=nullptr;
        const auto result=link->dequeueOutputPackets(room,&head);
        if (result || !head) {
            // The system also throttles output. End this pass on empty pulls to avoid spinning with pending
            // data.
            IOSimpleLockLock(txLock);
            if (result==kIOReturnNoFrames) ++stats.noFrames;
            else ++stats.outputErrors;
            IOSimpleLockUnlock(txLock);
            return result ? result : kIOReturnError;
        }
        while (head) {
            auto *m=head;
            head=mbuf_nextpkt(m);
            mbuf_setnextpkt(m,nullptr);
            pending|=acceptPacket(link,id,m,wmm);
            mbuf_freem(m);
        }
        return kIOReturnSuccess;
    }
    // Transfer notification duty to this task under txLock. Notify outside locks and the Wi-Fi gate.
    bool wakeDue(unsigned slots) {
        if (pressure!=Pressure::Full || normal.available()<slots) return false;
        pressure=Pressure::AwaitingPacket;
        return true;
    }
    void wakeOutput() {
        // On 25G332 drainOutputQueue sees the signal bit if notification precedes the NoResources return.
        if (auto *link=borrowLink()) {
            link->signalOutputThread();
            ++stats.signals;
            returnLink();
        }
    }
    // Share the BSD pairing borrow. Call after returning TX/RX buffers without queue locks or per-packet
    // gate entries. 25G332 takes (packets, bytes). A missing monitor may return zero. Never resubmit based
    // on that value.
    void reportInfra() {
        auto &batch=engine.infraBatch;
        if (!batch.mask) return;
        IO80211InfraProtocol *primary=nullptr;
        auto *link=borrowLink(&primary);
        for (unsigned i=0;i<5;++i) {
            auto &v=batch.lane[i];
            if (!v.packets) continue;
            if (primary && !cancelled()) {
                const auto result=i==InfraBatch::input ?
                    primary->recordInputPacket(int(v.packets),int(v.bytes)) :
                    primary->IO80211SkywalkInterface::recordOutputPacket(apple80211_wme_ac{i},int(v.packets),int(v.bytes));
#ifdef WA_EVENT_PROBE
                batch.trace.submitted.packets[i]+=v.packets;
                batch.trace.submitted.bytes[i]+=v.bytes;
                if (result) batch.trace.errors+=v.packets;
#else
                (void)result;
#endif
            }
#ifdef WA_EVENT_PROBE
            else batch.trace.missing+=v.packets;
#endif
            v={};
        }
        batch.mask=0;
        if (link) returnLink();
    }
    void endBurst() {
        reportInfra();
        // Notify remaining free slots this pass even on backend pause or queue exhaustion.
        IOSimpleLockLock(txLock);
        const bool wake=wakeDue(1);
        IOSimpleLockUnlock(txLock);
        if (wake) wakeOutput();
    }
    bool take(Packet &out,unsigned allowed,uint64_t before=0) override {
        IOSimpleLockLock(txLock);
        bool wake=false,got=false;
        if (const auto *p=priority.peek()) {
            out=*p;
            priority.pop();
            got=true;
        } else if (allowed && normal.take(out,allowed,before)) {
            got=true;
            wake=wakeDue(unsigned(wakeMode));
        }
        IOSimpleLockUnlock(txLock);
        if (wake) wakeOutput();
        return got;
    }
    void multicastMode(bool on) {
        IOLockLock(rxLock);
        multicast=on;
        IOLockUnlock(rxLock);
    }
    bool multicastList(const void *base,unsigned count,bool direct) {
        if (!base && count) return false;
        Multicast next{};
        auto *entry=static_cast<const uint8_t *>(base);
        for (unsigned i=0;i<count;++i,entry+=6) next.include(entry);
        IOLockLock(rxLock);
        subscribed[direct ? 1 : 0]=next;
        IOLockUnlock(rxLock);
        return true;
    }
    bool subscribedTo(const uint8_t *dest) {
        if (!(dest[0]&1) || (dest[0]&dest[1]&dest[2]&dest[3]&dest[4]&dest[5])==255) return true;
        const auto h=Multicast::index(dest);
        IOLockLock(rxLock);
        const bool allow=(multicast && subscribed[0].accepts(h)) || subscribed[1].accepts(h);
        IOLockUnlock(rxLock);
        return allow;
    }
    bool input(const Packet &p) override {
        if (!p.id || p.id!=active || p.size<14 || p.size>sizeof p.bytes || cancelled()) {
            ++stats.inputErrors;
            return false;
        }
        if (!subscribedTo(p.bytes)) return false;
        // Align the Ethernet header with two bytes of headroom. One mbuf holds the frame. inputPacket takes
        // ownership for the paired ifnet.
        mbuf_t m=nullptr;
        unsigned chunks=1;
        if (mbuf_allocpacket(MBUF_DONTWAIT,size_t(p.size)+2,&chunks,&m)) { ++stats.inputErrors; return false; }
        auto *data=static_cast<uint8_t *>(mbuf_data(m))+2;
        if (mbuf_setdata(m,data,p.size)) {
            mbuf_freem(m);
            ++stats.inputErrors;
            return false;
        }
        __builtin_memcpy(data,p.bytes,p.size);
        mbuf_pkthdr_setlen(m,p.size);
        auto *link=borrowLink();
        if (!link) { mbuf_freem(m); ++stats.inputErrors; return false; }
        const auto accepted=link->inputPacket(m,p.size,0,m);
        returnLink();
        if (!accepted) { ++stats.inputErrors; return false; }
        ++stats.input;
        return true;
    }
    // The MAC Agent may have set ifnet already. Repeating emits another address change. Pairing and later
    // changes share this path outside the gate and both queue locks.
    static bool applyAddress(IOEthernetInterface &link, IO80211InfraProtocol &primary,
                             ifnet_t ifp, MacAddress next) {
        MacAddress seen{};
        if (!next.valid() || ifnet_lladdr_copy_bytes(ifp,seen.bytes,sizeof seen.bytes)) return false;
        if (!(seen==next) && ifnet_set_lladdr(ifp,next.bytes,sizeof next.bytes)) return false;
        return link.setProperty(kIOMACAddress,next.bytes,sizeof next.bytes) &&
               primary.setProperty(kIOMACAddress,next.bytes,sizeof next.bytes) &&
               !ifnet_lladdr_copy_bytes(ifp,seen.bytes,sizeof seen.bytes) && seen==next;
    }
    bool setAddress(const MacAddress &next) override {
        if (!next.valid() || active || announced || cancelled()) return false;
        IOLockLock(rxLock);
        auto *link=bsd;
        auto *primary=infra;
        auto ifp=net;
        if (link && primary && ifp && !ifnet_reference(ifp)) {
            link->retain();
            primary->retain();
        } else link=nullptr;
        IOLockUnlock(rxLock);
        if (!link) return false;

        // Release TX and pairing locks before ifnet callbacks into the network stack. The device task has
        // stopped the old port.
        const bool ok=applyAddress(*link,*primary,ifp,next);
        ifnet_release(ifp);
        primary->release();
        link->release();
        ++(ok ? stats.addressChanges : stats.addressErrors);
        return ok;
    }
    // Hold a short-lived ifnet reference. Update flags without DMA, gate or queue locks.
    bool flags(bool up,bool &mismatch) {
        IOLockLock(rxLock);
        auto ifp=net;
        if (ifp && ifnet_reference(ifp)) ifp=nullptr;
        IOLockUnlock(rxLock);
        if (!ifp) { stats.flags=UINT32_MAX; return false; }
        constexpr uint16_t mask=IFF_UP|IFF_RUNNING;
        const auto verify=[&] {
            MacAddress seen{};
            const int error=ifnet_lladdr_copy_bytes(ifp,seen.bytes,sizeof seen.bytes);
            if (error) return error;
            mismatch=!(seen==engine.applied);
            return mismatch ? -1 : 0;
        };
        int status=up ? verify() : 0;
        if (!status) status=ifnet_set_flags(ifp,up ? mask : 0,up ? mask : IFF_RUNNING);
        if (up && !status) status=verify();
        ifnet_release(ifp);
        stats.flags=uint32_t(status);
        return status==0;
    }
};
}
