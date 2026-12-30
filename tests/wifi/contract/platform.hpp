#pragma once
// Host only. Model kernel borrowing, locking and events without linking IOKit or creating network interfaces.
#include "ifnet.hpp"
#include "media.hpp"
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>
#include <atomic>
#include <mutex>
#include <thread>
#include <condition_variable>
#include <deque>
#include <functional>

using IOReturn=int;
using UInt32=uint32_t;
using vm_size_t=size_t;
constexpr int kIOReturnError=-1, kIOReturnSuccess=0, kIOReturnNotReady=-2, kIOReturnBadArgument=-3,
              kIOReturnNotPermitted=-4, kIOReturnUnsupported=-5, kIOReturnBusy=-6,
              kIOReturnNoResources=-7, kIOReturnNoFrames=-8;
constexpr unsigned kIOMessageSystemWillSleep=1, kIOMessageSystemWillPowerOff=2,
    kIOMessageSystemWillRestart=3, kIOMessageSystemHasPoweredOn=4, kIOMessageSystemWillNotSleep=5,
    kIOMessageSystemWillPowerOn=6;
constexpr unsigned THREAD_CALL_PRIORITY_USER=1, THREAD_CALL_OPTIONS_ONCE=1, THREAD_UNINT=2;
constexpr unsigned MBUF_DONTWAIT=2;
inline uint64_t timer=1000000000;
inline uint64_t mach_absolute_time() { return timer; }
inline uint64_t sleptNs=0;
inline uint64_t mach_continuous_time() { return timer+sleptNs; }
inline void absolutetime_to_nanoseconds(uint64_t t,uint64_t *n) { *n=t; }
inline void clock_interval_to_deadline(unsigned t,unsigned scale,uint64_t *d) { *d=timer+uint64_t(t)*scale; }
struct Task {
    void (*fn)(void *,void *);
    void *target;
    uint64_t deadline;
    bool active;
};
using thread_call_t=Task *;
inline Task task{};
inline Task *thread_call_allocate_with_options(void (*cb)(void *,void *),void *t,int priority,int options) {
    assert(priority==THREAD_CALL_PRIORITY_USER && options==THREAD_CALL_OPTIONS_ONCE);
    task={cb,t,0,false};
    return &task;
}
inline void thread_call_enter(Task *t) { t->deadline=timer; }
// Allow a fresh edge just as a timer enqueue could overwrite the current wake.
inline std::function<void()> beforeDelay;
inline void thread_call_enter_delayed(Task *t,uint64_t n) {
    if (beforeDelay) beforeDelay();
    t->deadline=n;
}
struct IOLock { std::mutex m; };
struct IOSimpleLock { std::mutex m; };
inline IOLock locks[2];
inline unsigned allocations=0;
inline IOLock *IOLockAlloc() { return locks+(allocations++%2); }
inline void IOLockLock(IOLock *p) { p->m.lock(); }
inline void IOLockUnlock(IOLock *p) { p->m.unlock(); }
inline void IOLockSleep(IOLock *p,void *,int) {
    p->m.unlock();
    std::this_thread::yield();
    p->m.lock();
}
inline void IOLockWakeup(IOLock *, void *,bool) {}
inline IOSimpleLock spin;
inline IOSimpleLock *IOSimpleLockAlloc() { return &spin; }
inline void IOSimpleLockLock(IOSimpleLock *p) { p->m.lock(); }
inline void IOSimpleLockUnlock(IOSimpleLock *p) { p->m.unlock(); }
struct IONotifier {};
struct IOPowerStateChangeNotification { void *powerRef; unsigned returnValue; };
template<class T> IONotifier *registerPrioritySleepWakeInterest(T,void *,void *) {
    static IONotifier notifier;
    return &notifier;
}
inline void *ack=nullptr;
inline void acknowledgeSleepWakeNotification(void *key) { assert(!ack); ack=key; }

class OSObject {};
class IOWorkLoop {
public:
    bool locked=false;
    uint64_t nextWaitNs=0;
    unsigned controlEntries=0, packetEntries=0;
    bool servingPackets=false;
    IOReturn runAction(IOReturn (*act)(OSObject *,void *,void *,void *,void *),OSObject *owner,
                       void *a=nullptr,void *b=nullptr,void *c=nullptr,void *d=nullptr) {
        assert(!locked && !servingPackets);
        locked=servingPackets=true;
        ++packetEntries;
        const auto rc=act(owner,a,b,c,d);
        locked=servingPackets=false;
        return rc;
    }
    bool inGate() const { return locked; }
    bool onThread() const { return false; }
};
using IO80211WorkQueue=IOWorkLoop;
class IOService : public OSObject {
public:
    bool isInactive() const { return false; }
    bool *busy=nullptr;
    unsigned stamps=0;
    std::vector<unsigned> wake,latency,slices;
    std::vector<uint32_t> policies,roamStats;
#ifdef WA_AWDL
    std::vector<uint32_t> discovery;
#ifdef WA_EVENT_PROBE
    std::vector<uint8_t> clockReport,monitorReport,stepReport,sequenceReport,evidenceReport;
#endif
#endif
#ifdef WA_BA_PROBE
    uint32_t negotiation[26]{};
#endif
    template <class T> void setProperty(const char *name,T data,size_t bytes) {
#ifdef WA_AWDL
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WADiscoveryProbe")) {
            assert(bytes==165*4);
            discovery.resize(165);
            memcpy(discovery.data(),data,bytes);
        }
#ifdef WA_EVENT_PROBE
        if constexpr (__is_pointer(T)) {
            const auto copy=[&](std::vector<uint8_t> &to) {
                to.resize(bytes);
                memcpy(to.data(),data,bytes);
            };
            if (!strcmp(name,"WAAwdlClock")) copy(clockReport);
            if (!strcmp(name,"WAAwdlMonitor")) copy(monitorReport);
            if (!strcmp(name,"WAAwdlEvidence")) copy(evidenceReport);
            if (!strcmp(name,"WAAwdlStep")) copy(stepReport);
            if (!strcmp(name,"WAAwdlSequence")) copy(sequenceReport);
        }
#endif
#endif
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WARoam")) {
            assert(bytes==17*4);
            roamStats.resize(17);
            memcpy(roamStats.data(),data,bytes);
        }
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WAWclProbe")) {
            assert(bytes==97*4);
            policies.resize(97);
            memcpy(policies.data(),data,bytes);
        }
#ifdef WA_BA_PROBE
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WABaProbe")) {
            assert(bytes==sizeof negotiation);
            memcpy(negotiation,data,bytes);
        }
#endif
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WAWakeProbe")) {
            assert(bytes==16*4);
            wake.resize(16);
            memcpy(wake.data(),data,bytes);
        }
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WAScanProbe")) {
            assert(bytes==34*4);
            slices.resize(34);
            memcpy(slices.data(),data,bytes);
        }
        if constexpr (__is_pointer(T)) if (!strcmp(name,"WAQueueProbe")) {
            assert(bytes==34*4);
            latency.resize(34);
            memcpy(latency.data(),data,bytes);
        }
        assert(busy && !*busy);
        ++stamps;
    }
};
#include "sdk/tahoe/apple80211_wire.h"
struct IO80211SkywalkInterface : IOService {
    IOReturn recordInputPacket(int,int);
    IOReturn recordOutputPacket(apple80211_wme_ac,int,int);
};
struct IO80211Controller;
struct IO80211PostOffice {
    IO80211Controller *parent;
    IOReturn sendMail(IO80211SkywalkInterface *,unsigned,void *,unsigned long,bool);
};
struct IOEthernetAddress { uint8_t bytes[6]; };
struct IO80211Controller : IOService {
    IO80211PostOffice office{this};
    IO80211PostOffice *getPostOffice() { return &office; }
    IO80211WorkQueue queue;
    media::Station medium;
    IOEthernetAddress permanent{};
    IOReturn getHardwareAddress(IOEthernetAddress *address) {
        *address=permanent;
        return kIOReturnSuccess;
    }
    IO80211SkywalkInterface *primary=nullptr;
    auto *getPrimarySkywalkInterface() { return primary; }
    auto *getWorkQueue() { return &queue; }
    void *getIO80211CommandGate() { return &queue; }
};
// 25G332 infrastructure monitor consumes only record callbacks. Read packet and byte counts in getter order.
struct InterfaceMeter {
    uint64_t packets[5]{},bytes[5]{};
    bool available=true;
    void add(unsigned slot,int count,int length) {
        assert(slot<5 && count>0 && length>=14*count && length<=1518*count);
        if (!available) return; // The wrapper can still report success.
        packets[slot]+=count;
        bytes[slot]+=length;
    }
};
struct IO80211InfraProtocol : IO80211SkywalkInterface {
    InterfaceMeter meter;
    bool fastlaneCapable=false;
    // Simulate system addresses and gateway information supplied to IO80211DataPathInformAgent.
    uint8_t keepalive[2][42]{};
    uint32_t arpSize=42,arpReads[2]{};
    bool ipAvailable=false;
    struct Expansion { bool fRegistrationInfo=true; } a,b;
    Expansion *mExpansionData=&a,*mExpansionData2=&b;
    IO80211Controller *controller=nullptr;
    ifnet_t net=nullptr;
    uint8_t mac[6]{};
    unsigned refs=0;
    bool refuseMac=false;
    void retain() { ++refs; }
    void release() { assert(refs); --refs; }
    bool setProperty(const char *name,const void *value,unsigned n) {
        assert(refs && controller && !controller->queue.locked && !strcmp(name,"IOMACAddress") && n==6);
        if (refuseMac) { refuseMac=false; return false; }
        memcpy(mac,value,6);
        return true;
    }
    int quality=-2;
    auto *getController() { return controller; }
    auto getBSDInterface() { return net; }
    int prepareBSDInterface(ifnet_t n,int) { net=n; return 0; }
    void finalizeBSDInterface(ifnet_t n,int) { assert(net==n); net=nullptr; }
    void setLQM(unsigned long long q) { assert(controller->queue.locked); quality=int(q); }
};
struct apple80211ScanRequest { uint8_t data[0x1550]{}; };
struct Frame {
    uint8_t buf[1520]{};
    size_t len=0,offset=0;
    bool broken=false;
    int trafficClass=0;
    unsigned *readClass=nullptr;
    Frame *next=nullptr;
    unsigned *freed=nullptr;
};
using mbuf_t=Frame *;
enum { MBUF_TC_BE=0, MBUF_TC_BK=1, MBUF_TC_VI=2, MBUF_TC_VO=3 };
inline int mbuf_get_traffic_class(mbuf_t m) {
    assert(m && m->len && !m->broken);
    if (m->readClass) ++*m->readClass;
    return m->trafficClass;
}
inline size_t mbuf_pkthdr_len(mbuf_t m) { return m->len; }
inline int mbuf_copydata(mbuf_t m,int off,size_t n,void *dst) {
    if (m->broken || off || n>m->len) return -1;
    memcpy(dst,m->buf+m->offset,n);
    return 0;
}
inline bool noMemory=false;
inline int mbuf_allocpacket(unsigned flags,size_t n,unsigned *chunks,mbuf_t *out) {
    assert(flags==MBUF_DONTWAIT && *chunks==1 && n<=1520);
    if (noMemory) return -1;
    *out=new Frame;
    (*out)->len=n;
    return 0;
}
inline void *mbuf_data(mbuf_t m) { return m->buf+m->offset; }
inline void mbuf_pkthdr_setlen(mbuf_t m,size_t n) { m->len=n; }
inline int mbuf_setdata(mbuf_t m,void *p,size_t n) {
    assert(p==m->buf+2 && n+2==m->len);
    m->offset=2;
    return 0;
}
inline mbuf_t mbuf_nextpkt(mbuf_t m) { return m->next; }
inline void mbuf_setnextpkt(mbuf_t m,mbuf_t next) { m->next=next; }
inline void mbuf_freem(mbuf_t m) {
    assert(!m->next);
    if (m->freed) ++*m->freed;
    delete m;
}
#include "output.hpp"
constexpr auto kIOMACAddress="IOMACAddress";
struct IOEthernetInterface : IONetworkInterface {
    std::vector<uint8_t> last;
    std::vector<std::vector<uint8_t>> *capture=nullptr;
    unsigned delivered=0,refs=0;
    uint64_t acceptDelayNs=0;
    bool *busy=nullptr;
    uint8_t mac[6]{};
    void retain() { ++refs; }
    void release() { assert(refs); --refs; }
    bool setProperty(const char *name,const void *value,unsigned n) {
        assert(refs && !strcmp(name,kIOMACAddress) && n==6 && busy && !*busy);
        memcpy(mac,value,6);
        return true;
    }
    bool refuseInput=false;
    unsigned inputPacket(mbuf_t m, unsigned n,int,void *arg) {
        assert(m==arg && m->offset==2 && m->len==n && n>=14);
        if (refuseInput) { mbuf_freem(m); return 0; }
        if (acceptDelayNs) timer+=acceptDelayNs;
        last.assign(m->buf+m->offset,m->buf+m->offset+n);
        if (capture) capture->push_back(last);
        ++delivered;
        mbuf_freem(m);
        return 1;
    }
};
namespace wa::tahoe {
inline void setFastlaneCapable(IO80211InfraProtocol *iface,bool capable) {
    assert(iface->controller->queue.locked);
    iface->fastlaneCapable=capable;
}
inline IOReturn readArpImage(IO80211InfraProtocol *iface,void *out,bool garp) {
    assert(iface->controller->queue.locked && iface->net);
    ++iface->arpReads[garp];
    if (!iface->ipAvailable) return kIOReturnNotReady;
    memcpy(out,iface->keepalive[garp],42);
    memcpy(static_cast<uint8_t *>(out)+44,&iface->arpSize,4);
    return kIOReturnSuccess;
}
}
#include "frontends/apple/tahoe/station_endpoint.hpp"
#include "frontends/apple/tahoe/hardware_address.hpp"

inline IOReturn IO80211SkywalkInterface::recordInputPacket(int count,int length) {
    auto *iface=static_cast<IO80211InfraProtocol *>(this);
    assert(iface->net && iface->controller->primary==this && !iface->controller->queue.locked);
    iface->meter.add(4,count,length);
    return kIOReturnSuccess;
}
inline IOReturn IO80211SkywalkInterface::recordOutputPacket(apple80211_wme_ac ac,int count,int length) {
    auto *iface=static_cast<IO80211InfraProtocol *>(this);
    assert(iface->net && iface->controller->primary==this && !iface->controller->queue.locked);
    assert(ac.value<4);
    iface->meter.add(ac.value,count,length);
    return kIOReturnSuccess;
}
