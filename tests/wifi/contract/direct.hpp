#pragma once
#include "discovery_cases.hpp"
#include "frontends/apple/tahoe/direct.hpp"
#include "frontends/apple/tahoe/packet_storage.hpp"

namespace discovery_tests {
// One producer and the device thread reuse one slot, synchronized only by slot state. Also run under TSan.
inline void concurrentHandoff() {
    DirectQueue<1> q;
    constexpr unsigned rounds=4096;
    std::thread producer([&] {
        for (unsigned i=1;i<=rounds;++i) {
            uint8_t bytes[62];
            memset(bytes,uint8_t(i),sizeof bytes);
            while (!q.push(DirectKind::Data,{},i,1,2,i,3,bytes,sizeof bytes)) std::this_thread::yield();
        }
    });
    auto &slot=q.items[0];
    for (unsigned i=1;i<=rounds;++i) {
        while (slot.state()==DirectState::Free) std::this_thread::yield();
        assert(slot.state()==DirectState::Staged && slot.token==i && !slot.ok && !slot.reportable);
        slot.moveTo(DirectState::Queued);
        assert(slot.size==DirectPacket::header+48);
        for (auto b:slot.ethernet) assert(b==uint8_t(i));
        for (unsigned j=DirectPacket::header;j<slot.size;++j) assert(slot.bytes[j]==uint8_t(i));
        slot.moveTo(DirectState::Sent);
        slot.reportable=true;
        slot.finish(true);
        slot.release();
    }
    producer.join();
}

inline void wirelessStorage() {
    struct Descriptor { unsigned id; } desc{137};
    struct Pool { bool init=false; unsigned releases=0; } pool;
    struct Base { virtual ~Base()=default; };
    struct Wireless final : Base {
        Pool *owner=nullptr;
        unsigned id=0,count=1,offset=17,length=60;
        uint8_t storage[2048]{};
        bool initWithPool(Pool *p,Descriptor *d,unsigned flags) {
            assert(d && flags==0);
            owner=p; id=d->id;
            return p->init;
        }
        void release() { ++owner->releases; delete this; }
        unsigned getPacketBufferCount() { return count; }
        unsigned getDataOffset() { return offset; }
        unsigned getDataLength() { return length; }
        uintptr_t getDataVirtualAddress() { assert(count==1); return uintptr_t(storage); }
    };
    Base stale,*v=&stale;
    assert(!PacketStorage::bind<Wireless>(&pool,&desc,&v) && !v && pool.releases==1);
    pool.init=true;
    assert(PacketStorage::bind<Wireless>(&pool,&desc,&v));
    auto *p=static_cast<Wireless *>(v);
    assert(p->id==137 && p->owner==&pool);
    assert(PacketStorage::base(*p)==p->storage && PacketStorage::frame(*p,60)==p->storage+17);
    assert(!PacketStorage::frame(*p,61));
    p->offset=1988;
    assert(PacketStorage::frame(*p,60)==p->storage+1988);
    p->offset++;
    assert(!PacketStorage::frame(*p,60));
    p->length=~0u;
    assert(!PacketStorage::frame(*p,~0u));
    p->count=0;
    assert(!PacketStorage::base(*p));
    p->count=2;
    assert(!PacketStorage::base(*p));
    p->release();
    assert(pool.releases==2);
}

// 25G332 consumes cache, unicast and data results separately. Check ownership with an independent system pool.
inline void packetOwnership() {
    wirelessStorage();
    concurrentHandoff();
    struct Packet { unsigned transfers=0,drops=0; } entries[4]{};
    PendingInput<Packet,4> q;
    const auto done=[](Packet *p,bool accepted) {
        if (accepted) ++p->transfers; else ++p->drops;
        assert(p->transfers+p->drops==1);
    };
    assert(q.arrive(entries,true,false,done));
    assert(!q.arrive(entries+1,false,false,done));
    assert(q.arrive(entries+2,true,true,done));
    assert(q.arrive(entries+3,true,true,done));
    assert(entries[0].transfers==1 && entries[1].drops==1 && !entries[2].transfers && !entries[3].drops);
    Packet *posted[]={entries+2,nullptr,entries+2,entries};
    q.complete(posted,4,true,done);
    assert(entries[2].transfers==1);
    q.clear(done);
    assert(entries[3].drops==1);
    q.complete(posted,4,false,done);
    q.clear(done);
}

inline void cacheRequests() {
    Manager a;
    PeerDirectory d;
    uint8_t req[464]{1},event[464];
    memcpy(req+8,a.other.bytes,6);
    req[14]=0x39; req[15]=0xce;
    req[68]=3;
    req[69]=16;
    req[70]=3;
    req[76]=1;
    req[80]=149;
    assert(!d.submit(req,14,a.mine));
    assert(!d.submit(req,sizeof req,a.other));
    req[4]=1;
    assert(!d.submit(req,sizeof req,a.mine));
    req[4]=0;
    req[69]=33;
    assert(!d.submit(req,sizeof req,a.mine));
    req[69]=16;
    assert(d.submit(req,sizeof req,a.mine));
    auto add=d.at(0);
    assert(!d.admitted(a.other) && add.key && add.destination==a.other && add.slots[0]==149 && !add.slots[1]);
    // Revalidate same-address op 0. Malformed input preserves the request. New entries never inherit old packets.
    req[69]=33;
    assert(!d.submit(req,sizeof req,a.mine));
    assert(d.at(0).key==add.key);
    req[69]=16;
    assert(d.submit(req,sizeof req,a.mine));
    assert(!d.event(0,add.key,event) && d.at(0).lifetime!=add.lifetime);
    d.posted(0,add.key);
    assert(!d.admitted(a.other));
    add=d.at(0);
    assert(!d.event(0,add.key+1,event));
    // 25G332 fillInCacheParams emits op 6 in both waiting and cached branches.
    req[4]=6;
    req[80]=6;
    req[84]=0x10; // An entry with the same number in another band grants no 2.4 GHz opportunity.
    assert(d.submit(req,sizeof req,a.mine));
    assert(!d.event(0,add.key,event) && !d.at(0).slots[0] && d.at(0).lifetime==add.lifetime);
    add=d.at(0);
    req[84]=8;
    memset(event,0xbc,sizeof event);
    assert(d.event(0,add.key,event));
    for (unsigned i=0;i<sizeof event;++i)
        assert(event[i]==(i==4 ? 1 : i>=8 && i<16 ? req[i] : 0));
    assert(!d.admitted(a.other));
    d.posted(0,add.key);
    assert(d.admitted(a.other) && !d.event(0,add.key,event));
    req[4]=6;
    assert(d.submit(req,sizeof req,a.mine));
    auto update=d.at(0);
    assert(update.key!=add.key && update.lifetime==add.lifetime && d.event(0,update.key,event) && event[4]==1);
    d.posted(0,update.key);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine));
    assert(d.at(0).lifetime!=update.lifetime && !d.admitted(a.other));
    d.posted(0,d.at(0).key);
    req[4]=2;
    memset(req+16,0xfa,sizeof req-16);
    assert(d.submit(req,sizeof req,a.mine));
    auto removed=d.at(0);
    req[4]=0;
    memset(req+16,0,sizeof req-16);
    assert(!d.submit(req,sizeof req,a.mine) && d.at(0).key==removed.key);
    assert(!d.admitted(a.other) && !d.event(0,update.key,event));
    assert(d.event(0,removed.key,event) && event[4]==3);
    d.posted(0,removed.key);
    assert(!d.admitted(a.other));
    d.clear();
    for (unsigned i=0;i<Counters::peers;++i) {
        req[13]=uint8_t(i+10);
        assert(d.submit(req,sizeof req,a.mine));
    }
    req[13]=99;
    assert(!d.submit(req,sizeof req,a.mine));
    assert(!d.event(0,add.key,event) && !d.event(0,removed.key,event));
    // Advance the monotonic fence on direct op 0 replacement and op 2 removal, but not initial creation or op 6.
    // Recreation inherits removal time even after slot cleanup. abandon preserves the fence and clear resets it.
    d.clear();
    memcpy(req+8,a.other.bytes,6);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,1000) && d.at(0).since==0);
    req[4]=6;
    assert(d.submit(req,sizeof req,a.mine,2000) && d.at(0).since==0);
    d.posted(0,d.at(0).key);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,3000) && d.at(0).since==3000);
    req[4]=6;
    assert(d.submit(req,sizeof req,a.mine,4000) && d.at(0).since==3000);
    d.posted(0,d.at(0).key);
    req[4]=2;
    assert(d.submit(req,sizeof req,a.mine,5000) && d.at(0).removing && d.at(0).since==5000);
    d.posted(0,d.at(0).key);
    assert(!d.at(0).key);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,6000) && d.at(0).since==5000);
    d.posted(0,d.at(0).key);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,7000) && d.at(0).since==7000);
    assert(d.abandon(d.at(0).key));
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,8000) && d.at(0).since==7000);
    // Rotate 16+1 addresses. After A and 16 others retire, the eviction watermark must still exclude pre-removal samples for A.
    d.clear();
    memcpy(req+8,a.other.bytes,6);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,10000));
    d.posted(0,d.at(0).key);
    req[4]=2;
    assert(d.submit(req,sizeof req,a.mine,11000));
    d.posted(0,d.at(0).key);
    for (unsigned i=0;i<16;++i) {
        uint8_t otherMac[6]={2,0x30,0,0,0,uint8_t(i+1)};
        memcpy(req+8,otherMac,6);
        req[4]=0;
        assert(d.submit(req,sizeof req,a.mine,12000+i*100));
        d.posted(0,d.at(0).key);
        req[4]=2;
        assert(d.submit(req,sizeof req,a.mine,12050+i*100));
        d.posted(0,d.at(0).key);
    }
    memcpy(req+8,a.other.bytes,6);
    req[4]=0;
    assert(d.submit(req,sizeof req,a.mine,20000) && d.at(0).since>=11000);
    d.clear();
    assert(d.submit(req,sizeof req,a.mine,21000) && d.at(0).since==0);
}
}

namespace discovery_tests {
// Advance the manager only from received announcements, 51 and 69. BSD records only returned packets.
// Never derive expectations from cached driver addresses, table indices, channels or generations.
struct DataManager : Observer {
    IOWorkLoop *watch=nullptr;
    bool online=false,cached=false,waiting=false,decline=false;
    // Use nonzero reserved sentinels in byte tests. Zero them per fillInCacheParams in system tests.
    uint8_t echo[2]{0x9a,0x37};
    std::vector<unsigned> notifications,ack;
    std::vector<Bytes> delivered;
    std::vector<uint64_t> done;
    unsigned refused=0,wrongState=0;
    static bool expects(void *ctx,MacAddress target) {
        auto &a=*static_cast<DataManager *>(ctx);
        // Allow queries before 51 and during native TX queue reentry on the same work loop.
        if (a.watch) assert(a.watch->inGate());
        return (a.waiting || a.cached) && !a.heard.empty() && !memcmp(target.bytes,a.heard.front().data()+10,6);
    }
    static bool eventData(void *ctx,unsigned id,void *raw,size_t n) {
        auto &a=*static_cast<DataManager *>(ctx);
        if (a.watch) assert(a.watch->inGate() && !a.watch->servingPackets);
        const auto *p=static_cast<const uint8_t *>(raw);
        if (id==51) {
            assert(n==464 && !read(p) && !memcmp(p+8,a.other.bytes,6));
            assert(!memcmp(p+14,a.echo,2) && (read(p+4)==1 || read(p+4)==3));
            for (unsigned i=16;i<n;++i) assert(!p[i]);
            if (a.decline) { ++a.refused; return false; }
            // Even with 51 queued, 25G332 handlePeerAddIndication can still reject stale completions.
            if (p[4]==1 && !a.waiting && !a.cached) { ++a.wrongState; return true; }
            a.notifications.push_back(p[4]);
            a.waiting=false;
            a.cached=p[4]==1;
            return true;
        }
        if (id==69) {
            assert(n==7 && !memcmp(p,a.other.bytes,6) && p[6]<2);
            a.ack.push_back(p[6]);
            return true;
        }
        return Observer::event(static_cast<Observer *>(&a),id,raw,n);
    }
    static bool input(void *ctx,const uint8_t *p,unsigned n) {
        auto &a=*static_cast<DataManager *>(ctx);
        if (a.watch) assert(a.watch->inGate() && a.watch->servingPackets);
        assert(a.online && n>=54 && n<=1514);
        if (a.heard.empty() || memcmp(a.heard.front().data()+10,p+6,6)) return false;
        a.delivered.emplace_back(p,p+n);
        return true;
    }
    static void running(void *ctx,bool enabled) { static_cast<DataManager *>(ctx)->online=enabled; }
    static void finish(void *ctx,uint64_t token,bool ok,bool reported) {
        assert(!ok || reported);
        auto &a=*static_cast<DataManager *>(ctx);
        if (a.watch) assert(a.watch->inGate() && a.watch->servingPackets);
        a.done.push_back(ok ? token : token+10000);
    }
    template<class S> void start(S &s,bool linked=false,uint8_t home=161) {
        if (!linked) for (unsigned i=0;i<16;++i) slot(i,6);
        install(s,linked,6,home);
        auto &sink=s.e.direct.sink;
        sink.context=this;
        sink.event=eventData;
        sink.input=input;
        sink.running=running;
        sink.complete=finish;
        sink.expects=expects;
        activate(s);
        for (unsigned i=0;i<30 && (!online || !open);++i) s.tick();
        assert(online && open && !s.access.broadcasts.empty());
        s.injectAt(neighbour(),expectedChannel);
        s.tick(2);
        assert(heard.size()==1);
    }
    template<class S> bool requestPeer(S &s,unsigned op,uint8_t ch=0,unsigned count=16) {
        uint8_t req[464]{1};
        req[4]=op;
        memcpy(req+8,heard.front().data()+10,6);
        memcpy(req+14,echo,2);
        if (op!=2) {
            assert(count<=16);
            req[68]=1; req[69]=uint8_t(count); req[70]=3; req[71]=3;
            for (unsigned i=0;i<count;++i) {
                req[76+12*i]=1;
                req[80+12*i]=ch ? ch : uint8_t(expectedChannel);
                req[84+12*i]=req[80+12*i]<=14 ? 8 : 16;
            }
        }
        bool ok=false;
        s.request([&] {
            const bool previous=waiting;
            if (op==0) waiting=true;
            ok=!s.e.directRequest(true,143,req);
            if (!ok) waiting=previous;
        });
        memset(req,0xba,sizeof req);
        return ok;
    }
    template<class S> bool unicast(S &s,bool wrong=false) {
        bool ok=false;
        s.request([&] {
            uint8_t request[56]{};
            memcpy(request+4,heard.front().data()+10,6);
            memcpy(request+22,heard.front().data()+16,6);
            if (wrong) request[23]^=2;
            request[20]=6; request[40]=sizeof mi;
            const uint8_t *content=mi;
            memcpy(request+48,&content,8);
            TemplateView view{};
            assert(view.borrow(149,request,mi,sizeof mi));
            ok=!s.e.directRequest(true,149,request,&view);
        });
        return ok;
    }
    Bytes ethernet(bool tx,bool group=false,unsigned payload=0) const {
        assert(payload<=1436);
        Bytes packet(62+payload);
        const uint8_t all[]={51,51,0,0,0,1};
        memcpy(packet.data(),group ? all : tx ? other.bytes : mine.bytes,6);
        memcpy(packet.data()+6,tx ? mine.bytes : other.bytes,6);
        packet[12]=0x86; packet[13]=0xdd;
        auto *ip=packet.data()+14;
        ip[0]=0x60; ip[4]=uint8_t((8+payload)>>8); ip[5]=uint8_t(8+payload); ip[6]=58; ip[7]=64;
        ip[8]=0xfe; ip[9]=0x80; ip[23]=tx ? 1 : 2;
        ip[24]=group ? 0xff : 0xfe; ip[25]=group ? 2 : 0x80; ip[39]=group || !tx ? 1 : 2;
        ip[40]=(tx || group) ? 128 : 129;
        for (unsigned i=0;i<payload;++i) ip[48+i]=uint8_t(i+1);
        unsigned sum=8+payload+58;
        for (unsigned i=8;i<48+payload;i+=2)
            sum+=unsigned(ip[i])*256+(i+1<48+payload ? ip[i+1] : 0);
        while (sum>>16) sum=(sum&65535)+(sum>>16);
        ip[42]=uint8_t(~sum>>8); ip[43]=uint8_t(~sum);
        return packet;
    }
    Bytes airData(const Bytes &eth,bool qos=false) const {
        Bytes p(qos ? 42 : 40);
        p[0]=qos ? 0x88 : 8;
        memcpy(p.data()+4,eth.data(),12);
        memcpy(p.data()+16,heard.front().data()+16,6);
        p[22]=0x40;
        const uint8_t llc[]={170,170,3,0,23,242,8,0,3,4,9,0,0,0,134,221};
        memcpy(p.data()+(qos ? 26 : 24),llc,sizeof llc);
        p.insert(p.end(),eth.begin()+14,eth.end());
        return p;
    }
    template<class S> bool offer(S &s,unsigned token,bool group=false) {
        auto p=ethernet(true,group);
        p[56]=p[57]=0;
        bool ok=false;
        s.request([&] { ok=s.e.offerDirect(token,p.data(),unsigned(p.size())); });
        return ok;
    }
    void check(const Bytes &frame,bool group=false,bool qos=false) const {
        auto expected=airData(ethernet(true,group),qos);
        assert(frame.size()==expected.size());
        const unsigned seqOff=qos ? 36 : 34;
        for (unsigned i:{22u,23u,seqOff,seqOff+1}) expected[i]=frame[i];
        assert(frame==expected);
    }
};

// Only system packet I/O in this window. Manager RX runs on its own loop without rerunning STA control handoff.
template<class Backend> void dataLane() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &queue=s.controller.queue;
    a.watch=&queue;
    a.start(s);
    assert(a.requestPeer(s,0));
    for (unsigned i=0;i<10 && !a.cached;++i) s.tick();
    assert(a.cached);
    const auto before=queue.controlEntries;
    const auto batches=queue.packetEntries;
    for (unsigned i=1;i<=9;++i) assert(a.offer(s,i));
    const auto eth=a.ethernet(false);
    for (unsigned i=0;i<6;++i) s.injectAt(a.airData(eth),6);
    s.tick();
    // The simulated devices accept 5 and 16 frames. The first batch fills capacity or sends all nine packets.
    assert(s.access.directFrames.size()==std::min(9u,Backend::directBurst));
    for (unsigned i=0;i<4 && a.done.size()<9;++i) s.tick();
    assert(a.delivered==std::vector<Bytes>(6,eth));
    assert(a.done.size()==9 && s.access.directFrames.size()==9);
    std::sort(a.done.begin(),a.done.end());
    for (unsigned i=1;i<=9;++i) assert(a.done[i-1]==i);
    assert(queue.controlEntries==before);
    assert(queue.packetEntries>batches && queue.packetEntries-batches<6);
    // Also return packets unseen by the device thread. None may survive shutdown into another session.
    assert(a.offer(s,10) && a.offer(s,11,true));
    s.sleep();
    assert(a.done.size()==11 && a.done[9]==10010 && a.done[10]==10011 && !a.online);
    s.wake();
    DataManager next;
    next.start(s);
    assert(s.access.directFrames.size()==9 && next.done.empty());
    s.sleep();
}

template<class Backend> void directTransfer() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.directFrames;
    a.start(s);
    uint32_t capacity[2]{};
    s.request([&]{ assert(!s.e.directRequest(false,130,capacity)); });
    assert(capacity[0]==1 && capacity[1]==8);
    const auto eth=a.ethernet(false);
    auto rx=a.airData(eth);
    s.injectAt(rx,149);
    auto bad=rx;
    bad[16]^=2;
    s.injectAt(bad,6);
    s.tick();
    assert(a.delivered.empty());
    s.injectAt(rx,6);
    rx[1]=8;
    s.injectAt(rx,6);
    s.tick();
    assert(a.delivered==std::vector<Bytes>{eth} && !a.cached);
    a.decline=true;
    assert(a.requestPeer(s,0) && a.offer(s,1));
    s.tick(5);
    assert(a.refused && !a.cached && air.empty() && a.done.empty());
    a.decline=false;
    for (unsigned i=0;i<120 && a.done.empty();++i) s.tick();
    assert(a.cached && a.notifications==std::vector<unsigned>{1});
    assert(air.size()==1 && air.back().channel==6 && a.done==std::vector<uint64_t>{1});
    a.check(air.front().bytes);
    assert(a.requestPeer(s,6,149));
    s.tick(3);
    assert(a.notifications.size()==2 && a.offer(s,2));
    s.tick(4);
    assert(air.size()==1);
    assert(a.offer(s,3,true));
    s.tick(4);
    assert(air.size()==2 && a.done.back()==3);
    a.check(air.back().bytes,true);
    assert(a.requestPeer(s,2));
    s.tick(4);
    assert(!a.cached && a.notifications.size()==3 && a.notifications.back()==3 && a.done.back()==10002);
    assert(a.requestPeer(s,0));
    s.tick(4);
    assert(a.cached && a.offer(s,4));
    s.tick(4);
    assert(air.size()==3 && a.done.back()==4 && a.ack.empty());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &record=s.owner.discovery;
    assert(record[78]==1 && record[80]==2 && record[81]==1 && record[82]==1);
    assert(record[84]==4 && record[85] && record[103]==2 && !record[104]);
    assert(record[106]==2 && record[107]==2 && !record[108] && record[109]==1 && record[110]==1);
    assert(record[116]==1 && record[117] && record[118]==1 && record[119]);
    // Observe raw 143 and result 51. The system rejects the first 51. Same-address recreation cannot inherit packets.
    using E=CacheEdges;
    const auto &edges=s.io.sequences.log.cache;
    const auto *ev=edges.row;
    assert(edges.count==8+a.refused && ev[0].kind==E::Add);
    for (unsigned i=1;i<=a.refused;++i)
        assert(ev[i].kind==E::PostFailed && ev[i].key==ev[0].key);
    const auto *done=ev+1+a.refused;
    assert(done->kind==E::Posted && done->key==ev[0].key && !done->flags);
    assert(done[1].kind==E::Update && done[1].lifetime==ev[0].lifetime &&
           done[1].key!=ev[0].key && done[1].slots[0]==149);
    assert(done[2].kind==E::Posted && done[2].key==done[1].key);
    assert(done[3].kind==E::Delete && done[4].kind==E::Posted && done[4].flags==1);
    assert(done[5].kind==E::Add && done[5].previousLife==ev[0].lifetime &&
           done[5].lifetime!=ev[0].lifetime && !done[5].priorSample);
    assert(done[6].kind==E::Posted && done[6].key==done[5].key);
#endif
    a.activate(s,false);
    s.tick(6);
    assert(!a.online && !a.offer(s,5));
}

template<class Backend> void directReceipts() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.start(s);
    auto &air=s.access.directFrames;
    assert(!a.unicast(s,true));
    s.holdNext();
    assert(a.unicast(s) && !a.unicast(s));
    for (unsigned i=0;i<10 && air.empty();++i) s.tick();
    assert(air.size()==1 && a.ack.empty());
    const auto &mi=air.front().bytes;
    assert(mi[0]==0xd0 && mi[30]==3 && !memcmp(mi.data()+4,a.other.bytes,6));
    s.receipt(false);
    s.tick(3);
    assert(a.ack==std::vector<unsigned>{1});
    s.duplicateReceipt(true);
    s.tick();
    assert(a.ack.size()==1);
    assert(a.unicast(s));
    s.tick(4);
    assert(a.ack.size()==2 && !a.ack.back() && air.size()==2);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &record=s.owner.discovery;
    assert(record[100]==2 && record[101]==2 && !record[102]);
    assert(record[111]==2 && record[112]==1 && record[113]==1);
#endif
    s.holdNext();
    assert(a.unicast(s));
    for (unsigned i=0;i<10 && air.size()<3;++i) s.tick();
    assert(air.size()==3);
    a.activate(s,false);
    s.tick();
    s.receipt(true);
    s.tick(5);
    assert(a.ack.size()==2 && !a.online);
}
}

namespace discovery_tests {
inline void nativeOwnership() {
    struct Packet { unsigned n; };
    Packet p[3]{{1},{2},{3}};
    PendingInput<Packet,2> input;
    std::vector<unsigned> delivered,freed;
    const auto finish=[&](Packet *v,bool ok) {
        (ok ? delivered : freed).push_back(v->n);
    };
    assert(input.arrive(p,true,true,finish));
    input.invalidate();
    assert(input.arrive(p+1,true,true,finish));
    assert(!input.available());
    Packet *batch[]={p+1,p,p+1,p+2};
    input.complete(batch,4,true,finish);
    assert(input.available() && delivered==std::vector<unsigned>{2} && freed==std::vector<unsigned>{1});

    // The completion queue may refuse or synchronously submit the next packet as the first returns.
    NativeReturns<Packet,2> tx;
    const auto a=tx.accept(p);
    const auto b=tx.accept(p+1);
    assert(a && b && a!=b && !tx.accept(p+2));
    assert(!tx.finish(b+1) && tx.finish(b)==p+1 && !tx.finish(b));
    assert(!tx.drain([](Packet *) { return false; }));
    assert(!tx.accept(p+2));
    assert(tx.drain([&](Packet *v){ assert(v==p+1); return true; }));
    uint64_t c=0;
    assert(tx.finish(a)==p);
    assert(tx.drain([&](Packet *v) {
        assert(v==p);
        c=tx.accept(p+2);
        assert(c && c!=a && c!=b && !tx.finish(a));
        return true;
    }));
    assert(tx.finish(c)==p+2 && !tx.finish(c));
    assert(tx.drain([&](Packet *v) { assert(v==p+2); return true; }));
    assert(tx.empty());
}

template<class Backend> void directInterruption() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.start(s);
    auto &air=s.access.directFrames;
    assert(a.requestPeer(s,0));
    s.tick(3);
    assert(a.cached);
    s.holdNext();
    assert(a.offer(s,7));
    for (unsigned i=0;i<12 && air.empty();++i) s.tick();
    assert(air.size()==1 && a.done.empty());
    assert(a.requestPeer(s,2));
    s.tick(3);
    assert(a.cached && a.done.empty() && !a.requestPeer(s,0));
    s.receipt(true);
    s.tick(5);
    assert(!a.cached && a.done==std::vector<uint64_t>{10007});
    assert(a.requestPeer(s,0));
    s.tick(4);
    s.duplicateReceipt(true);
    s.tick(2);
    assert(a.cached && a.done.size()==1 && a.ack.empty());
    assert(a.offer(s,8));
    s.tick(4);
    assert(a.done.size()==2 && a.done.back()==8);
    // A peer awaiting the manager cannot block another's multicast. Expiry without overlap generates no ACK.
    assert(a.requestPeer(s,6,149));
    s.tick(3);
    assert(a.offer(s,9));
    const auto stamp=timer;
    for (unsigned i=0;timer-stamp<2300000000ULL && a.done.size()<3;++i) {
        assert(i<4000);
        s.tick();
    }
    assert(timer-stamp>=1900000000ULL);
    assert(a.done.back()==10009 && air.size()==2 && a.ack.empty());
}

struct Pair : DataManager { DataManager second; };
template<class S> void hearSecond(Pair &a,S &s,uint8_t channel) {
    auto &b=a.second;
    b.other.bytes[5]=0x33;
    b.expectedChannel=channel;
    auto &sink=s.e.direct.sink;
    sink.action=[](void *ctx,const uint8_t *p,size_t n,const ActionMetadata &meta) {
        auto &first=*static_cast<Pair *>(static_cast<DataManager *>(ctx));
        auto &second=first.second;
        return Observer::action(n>=16 && !memcmp(p+10,second.other.bytes,6) ? &second : &first,p,n,meta);
    };
    sink.event=[](void *ctx,unsigned id,void *raw,size_t n) {
        auto &first=*static_cast<Pair *>(static_cast<DataManager *>(ctx));
        auto &second=first.second;
        const auto *p=static_cast<const uint8_t *>(raw);
        return DataManager::eventData(id==51 && n>=14 && !memcmp(p+8,second.other.bytes,6) ?
                                      &second : &first,id,raw,n);
    };
    sink.expects=[](void *ctx,MacAddress target) {
        auto &first=*static_cast<Pair *>(static_cast<DataManager *>(ctx));
        return DataManager::expects(&first,target) || DataManager::expects(&first.second,target);
    };
    s.injectAt(b.neighbour(),channel);
    s.tick(2);
    assert(b.heard.size()==1 && a.heard.size()==1);
}

template<class S> void pairOnSix(Pair &a,S &s) {
    a.start(s);
    hearSecond(a,s,6);
}

// Between 41 and 43, announcements, unicast MI, multicast and two peers share a physical visit.
template<class Backend> void sharedWindow() {
    Pair a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &b=a.second;
    auto &air=s.access.directFrames;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && b.requestPeer(s,0));
    for (unsigned i=0;i<10 && !(a.cached && b.cached);++i) s.tick();
    assert(a.cached && b.cached && a.open);
    const auto opened=a.windows.size(),ends=a.ends.size(),ads=s.access.broadcasts.size();
    a.once(s);
    assert(a.offer(s,51) && b.offer(s,52) && a.offer(s,53,true) && a.unicast(s));
    for (unsigned i=0;i<10 && (a.done.size()<3 || a.ack.empty());++i) s.tick();
    assert(a.open && a.windows.size()==opened && a.ends.size()==ends);
    assert(s.access.broadcasts.size()>ads && s.access.broadcasts.back().channel==6);
    assert(air.size()==4 && air.front().bytes.front()==0xd0 && air.front().bytes[30]==3);
    a.check(air[1].bytes);
    b.check(air[2].bytes);
    a.check(air[3].bytes,true);
    for (const auto &f:air) assert(f.channel==6);
    assert(a.ack==std::vector<unsigned>{0});
    std::sort(a.done.begin(),a.done.end());
    assert((a.done==std::vector<uint64_t>{51,52,53}));
    s.sleep();
}

// Submit A then B. Use distinct lengths on air to check destination rotation and per-peer FIFO order.
template<class Backend> void peerRotation() {
    Pair a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &b=a.second;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && b.requestPeer(s,0));
    for (unsigned i=0;i<10 && !(a.cached && b.cached);++i) s.tick();
    assert(a.cached && b.cached && a.open);
    constexpr unsigned count=7;
    for (auto *d:{static_cast<DataManager *>(&a),&b}) for (unsigned i=1;i<=count;++i) {
        auto bytes=d->ethernet(true,false,i);
        bytes[56]=bytes[57]=0;
        const auto token=d==&b ? i+count : i;
        s.request([&]{ assert(s.e.offerDirect(token,bytes.data(),unsigned(bytes.size()))); });
    }
    for (unsigned i=0;i<20 && a.done.size()!=2*count;++i) s.tick();
    const auto &frames=s.access.directFrames;
    assert(a.open && frames.size()==2*count && a.done.size()==frames.size());
    std::sort(a.done.begin(),a.done.end());
    for (unsigned i=0;i<frames.size();++i) {
        const auto &d=i%2 ? b : static_cast<DataManager &>(a);
        auto expected=d.airData(d.ethernet(true,false,1+i/2));
        const auto &bytes=frames[i].bytes;
        assert(a.done[i]==i+1 && frames[i].channel==6 && bytes.size()==expected.size());
        for (unsigned k:{22,23,34,35}) expected[k]=bytes[k];
        assert(bytes==expected);
    }
    s.sleep();
}

// After one peer fills the shared pool, admit another peer's first packet. Prevent repeat borrowing per address.
template<class Backend> void firstPacket() {
    Pair a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &b=a.second;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && b.requestPeer(s,0));
    for (unsigned i=0;i<10 && !(a.cached && b.cached);++i) s.tick();
    assert(a.cached && b.cached && a.open);
    for (unsigned i=1;i<=32;++i) assert(a.offer(s,i));
    assert(!a.offer(s,33) && b.offer(s,34) && !b.offer(s,35));
    s.holdDirect();
    s.tick();
    const auto &frames=s.access.directFrames;
    assert(frames.size()==Backend::directBurst && a.done.empty());
    a.check(frames[0].bytes);
    b.check(frames[1].bytes);
    s.releaseDirect();
    for (unsigned i=0;i<45 && a.done.size()<33;++i) s.tick();
    assert(frames.size()==33 && a.done.size()==33);
    std::sort(a.done.begin(),a.done.end());
    for (unsigned i=0;i<32;++i) assert(a.done[i]==i+1);
    assert(a.done.back()==34);
    s.sleep();
}

// Partial table rebuild cannot signal full readiness. Accept only new requests after shutdown and restart.
template<class Backend> void bandRecovery() {
    Pair a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && a.second.requestPeer(s,0));
    s.tick(4);
    assert(a.cached && a.second.cached);
    const auto boots=s.attempts;
    unsigned failures=0;
    s.onStop=[&](Cause why){ if (why==Cause::Hardware) ++failures; };
    s.failBandChange();
    for (unsigned i=0;i<16;++i) a.slot(i,149);
    s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    assert(a.requestPeer(s,6,149) && a.offer(s,98));
    for (unsigned i=0;i<150 && !failures;++i) s.tick();
    assert(failures==1 && !a.online && !s.hardwareActive && s.access.directFrames.empty());
    assert(a.done==std::vector<uint64_t>{10098} && a.notifications.size()==1);
    for (unsigned i=0;i<20 && !s.hardwareActive;++i) s.tick();
    assert(s.hardwareActive && s.attempts==boots+1);
    DataManager next;
    next.start(s);
    assert(next.requestPeer(s,0) && next.offer(s,99));
    s.tick(8);
    assert(next.cached && next.done==std::vector<uint64_t>{99} && s.access.directFrames.size()==1);
    s.onStop={};
    s.sleep();
}

// Each peer has its own windows. Changing shared hardware for B invalidates A's previous readiness.
template<class Backend> void alternatingPeers() {
    Pair a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &b=a.second;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0,6) && b.requestPeer(s,0,149));
    s.tick(4);
    assert(a.cached && b.cached);
    unsigned n=0;
    for (uint8_t ch:{149,6,149,6}) {
        for (unsigned i=0;i<16;++i) a.slot(i,ch);
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
        auto &sender=ch==6 ? static_cast<DataManager &>(a) : b;
        assert(sender.offer(s,70+n));
        for (unsigned i=0;a.done.size()==n;++i) { assert(i<180); s.tick(); }
        assert(a.open && a.windows.back().channel==ch && a.done.back()==70+n);
        const auto &air=s.access.directFrames;
        ++n;
        assert(air.size()==n && air.back().channel==ch);
        sender.check(air.back().bytes);
    }
    assert(a.cached && b.cached && a.notifications.size()==1 && b.notifications.size()==1);
    s.sleep();
}

// Only the schedule changes. Both cached peers must track band switches without transmitting on stale tables.
template<class Backend> void directBandChange() {
    Pair a;
    auto &b=a.second;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.directFrames;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && b.requestPeer(s,0));
    s.tick(3);
    assert(a.cached && b.cached);
    unsigned token=300;
    for (const auto ch:{149u,161u,149u,161u,6u,149u,6u}) {
        const auto start=air.size(),windows=a.windows.size();
        for (unsigned i=0;i<16;++i) a.slot(i,uint8_t(ch));
        s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
        for (unsigned i=0;i<180 && (!a.open || a.windows.size()==windows || a.windows.back().channel!=ch);++i)
            s.tick();
        assert(a.open && a.windows.size()>windows && a.windows.back().channel==ch);
        assert(a.requestPeer(s,6,uint8_t(ch)) && b.requestPeer(s,6,uint8_t(ch)));
        assert(a.offer(s,token) && b.offer(s,token+1));
        s.tick(6);
        assert(air.size()==start+2 && air[start].channel==ch && air[start+1].channel==ch);
        a.check(air[start].bytes);
        b.check(air[start+1].bytes);
        assert(a.done.size()==start+2 && a.done[start]==token && a.done[start+1]==token+1);
        // Both directions follow the new window after leaving the old channel. RX comes from an independent peer.
        const auto rx=a.ethernet(false);
        const auto count=a.delivered.size();
        s.injectAt(a.airData(rx),ch==149 ? 161 : 149);
        s.tick(2);
        assert(a.delivered.size()==count);
        s.injectAt(a.airData(rx),uint8_t(ch));
        s.tick(2);
        assert(a.delivered.size()==count+1 && a.delivered.back()==rx);
        token+=2;
    }
    assert(a.cached && b.cached);
    // Recreate the same address. Old cache success cannot mask a rejection even within the same band.
    assert(a.requestPeer(s,2) && b.requestPeer(s,2));
    for (unsigned i=0;a.cached || b.cached;++i) { assert(i<100); s.tick(); }
    const auto count=air.size(),events=a.notifications.size();
    s.refuseContext(0x81e60405u);
    assert(a.requestPeer(s,0) && a.offer(s,token));
    s.tick(8);
    assert(!a.cached && a.notifications.size()==events && air.size()==count);
    assert(a.requestPeer(s,6));
    for (unsigned i=0;a.done.size()==count;++i) { assert(i<120); s.tick(); }
    assert(a.cached && a.notifications.size()==events+1 && a.done.size()==count+1 && a.done.back()==token);
    assert(air.size()==count+1 && air.back().channel==6);
    a.check(air.back().bytes);
    s.sleep();
}

// The first removal remains unconfirmed. Software firmware waits asynchronously. MT7922 rejects via UNI.
// OS decisions use only address publication, final scan status and association notices, never controller internals.
template<class Backend> void directRelease(unsigned action) {
    enum { Scan, Address, Join, CachedJoin, Cancel };
    const uint8_t replacement[6]={2,3,4,5,6,9};
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.access.channel=6;
    if (action==CachedJoin) {
        s.requestScan({6});
        for (unsigned i=0;i<48 && s.scanStatus.empty();++i) s.tick();
        assert(!s.scanStatus.empty() && !s.scanStatus.back() && !s.beacons.empty());
    }
    Pair a;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0) && a.second.requestPeer(s,0));
    s.tick(4);
    assert(a.cached && a.second.cached);
    const auto sent=s.access.searches,auth=s.access.authRequests,updates=s.net.updates;
    const auto previous=s.scanStatus.size();
    const auto boots=s.attempts;
    s.delayDetach(true);
    if (action==Scan || action==Cancel) s.requestScan({6});
    else if (action==Address) s.request([&] { assert(!s.e.changeAddress(replacement,6)); });
    else s.request([&] { assert(!s.requestJoin(commandFor(s.access.address))); });
    for (unsigned i=0;i<160 && !s.detachAttempts();++i) s.tick();
    assert(s.detachAttempts());
    s.tick(4);
    assert(s.scanStatus.size()==previous && s.access.searches==sent && s.access.authRequests==auth &&
           s.net.updates==updates && !linkUp && s.attempts==boots);
    if (action==Cancel) s.request([&]{assert(!s.e.cancel());});
    s.delayDetach(false);
    if (action==Address) {
        for (unsigned i=0;i<280 && s.net.updates==updates;++i) s.tick();
        assert(s.net.updates==updates+1 && !memcmp(s.net.address,replacement,6));
    } else if (action==Scan || action==Cancel) {
        for (unsigned i=0;i<280 && s.scanStatus.size()==previous;++i) s.tick();
        assert(s.scanStatus.size()==previous+1 && bool(s.scanStatus.back())==(action==Cancel));
        assert(s.access.searches==sent+unsigned(action==Scan));
    } else {
        for (unsigned i=0;i<280 && !s.access.authRequests;++i) s.tick();
        assert(s.access.authRequests==auth+1 && s.access.searches==sent+unsigned(action==Join));
        s.tick(8);
        s.announce();
        s.tick(4);
        assert(linkUp && s.net.active && s.scanStatus.size()==previous);
    }
    // Internal teardown needs no 143 replay. Both peers remain reusable after address change, scan, join and cancel.
    assert(a.offer(s,281) && a.second.offer(s,282));
    for (unsigned i=0;i<350 && a.done.size()<2;++i) s.tick();
    assert((a.done==std::vector<uint64_t>{281,282}) && s.attempts==boots);
    assert(a.notifications.size()==1 && a.second.notifications.size()==1);
    s.sleep();
}

// On address change, forgetting the associated port locally does not establish firmware removal.
template<class Backend> void directWhileLeaving() {
    for (bool conflict:{false,true}) {
        DataManager a;
        auto host=networkHost<Backend>();
        auto &s=*host;
        if (!conflict) { s.access.channel=161; s.connect(); }
        a.start(s,!conflict);
        assert(a.requestPeer(s,0));
        s.tick(4);
        assert(a.cached);
        const auto boots=s.attempts;
        const uint8_t replacement[6]={2,3,4,5,6,9};
        const auto *next=conflict ? a.mine.bytes : replacement;
        s.delayDetach(true);
        s.request([&] { assert(!s.e.changeAddress(next,6)); });
        for (unsigned i=0;i<180 && !s.detachAttempts();++i) s.tick();
        s.tick(4);
        assert(s.detachAttempts() && memcmp(s.net.address,next,6) && s.attempts==boots);
        s.delayDetach(false);
        for (unsigned i=0;i<280 && memcmp(s.net.address,next,6);++i) s.tick();
        assert(!memcmp(s.net.address,next,6) && s.attempts==boots);
        if (conflict) assert(!a.open);
        s.sleep();
    }
}

template<class Backend> void twoDevices() {
    Pair a;
    auto &b=a.second;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.directFrames;
    pairOnSix(a,s);
    assert(a.requestPeer(s,0,149) && b.requestPeer(s,0,6));
    s.tick(3);
    assert(a.cached && b.cached);
    // A's off-channel appointment must not block B. A can still send while B awaits ACK and removal.
    s.holdNext();
    assert(a.offer(s,61) && b.offer(s,62));
    s.tick(4);
    assert(air.size()==1 && a.done.empty());
    b.check(air.front().bytes);
    assert(b.requestPeer(s,2) && a.requestPeer(s,6,6));
    s.tick(5);
    assert(air.size()==2 && a.done==std::vector<uint64_t>{61} && b.cached);
    a.check(air.back().bytes);
    s.receipt(true);
    s.tick(4);
    assert(!b.cached && a.cached && b.notifications.size()==2 && a.done.back()==10062);
    assert(a.offer(s,63));
    s.tick(4);
    assert(air.size()==3 && a.done.back()==63);
    a.check(air.back().bytes);
    s.sleep();
}

template<class Backend> void contextRecovery() {
    DataManager a,b;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.directFrames;
    a.start(s);
    // A failed add after backend receipt must neither produce a successful 51 nor retry silently.
    s.refuseContext(0x81e60405u);
    assert(a.requestPeer(s,0) && a.offer(s,123));
    s.tick(8);
    assert(!a.cached && a.notifications.empty() && a.done.empty() && air.empty());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.discovery[79]==0x81e60405u && s.owner.discovery[104]==1);
#endif
    assert(a.requestPeer(s,6));
    s.tick(6);
    assert(a.cached && a.notifications==std::vector<unsigned>{1});
    assert(air.size()==1 && a.done==std::vector<uint64_t>{123});
    a.check(air.back().bytes);
    s.sleep();
    assert(!a.online);
    s.wake();
    b.start(s);
    assert(b.offer(s,124));
    s.tick(3);
    assert(!b.cached && b.done.empty() && air.size()==1);
    assert(b.requestPeer(s,0));
    s.tick(6);
    assert(b.cached && b.notifications==std::vector<unsigned>{1});
    assert(air.size()==2 && b.done==std::vector<uint64_t>{124});
    b.check(air.back().bytes);
    s.sleep();
}

template<class Backend> void earlyCache() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.start(s);
    a.activate(s,false);
    s.tick(4);
    assert(!a.online);
    // Vary ordering independently. After announcement receipt and 143 acceptance, idle time before enable must preserve it.
    assert(a.requestPeer(s,0));
    s.tick(3);
    assert(!a.cached && a.notifications.empty());
    s.request([&] { a.syncTemplate(s); });
    a.activate(s);
    s.tick(8);
    assert(a.online && a.cached && a.notifications==std::vector<unsigned>{1});
    assert(a.offer(s,88));
    s.tick(4);
    assert(a.done==std::vector<uint64_t>{88});
    s.sleep();
}

template<class Backend> void sparseDirect() {
    DataManager a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.directFrames;
    a.start(s);
    // Read local slots from 41. A peer supplying only index 0 grants no implicit slots 1 or 2 via modulo.
    for (unsigned i=0;i<200 && a.windows.back().number<4;++i) s.tick();
    assert(a.windows.back().number==4);
    assert(a.requestPeer(s,0,6,1));
    assert(a.offer(s,101));
    s.tick(5);
    assert(a.cached && air.empty() && a.done.empty());
    assert(a.requestPeer(s,6,6,0));
    s.tick(4);
    assert(air.empty());
    // Without a schedule, neither a past on-channel announcement nor background PSF (kind=0) establishes presence.
    // Only an MI (kind=3) received in this window allows unscheduled TX.
    s.injectAt(a.neighbour(),149);
    s.tick(2);
    assert(air.empty());
    s.injectAt(a.neighbour(),6);
    s.tick(3);
    assert(air.empty() && a.done.empty());
    auto mi=a.neighbour();
    mi[22]=0x10;
    mi[30]=3;
    s.injectAt(mi,6);
    s.tick(3);
    assert(air.size()==1 && a.done==std::vector<uint64_t>{101});
    assert(a.requestPeer(s,6,6));
    s.tick(2);
    s.access.channel=6;
    s.connect();
    assert(linkUp && a.offer(s,102));
    for (unsigned i=0;i<100 && a.done.size()<2;++i) s.tick();
    assert(air.size()==2 && a.done.back()==102);
    s.sleep();
}
}
