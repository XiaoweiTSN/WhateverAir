#pragma once
#include "direct.hpp"
#include "frontends/apple/tahoe/direct_packets.hpp"

namespace discovery_tests {
// Pool, Apple cache and BSD inbox track ownership independently. Obtain 143 destinations only from AF.
// Allow late, duplicate or rejected notifications and synchronous reentry on wake, independent of worker depth and tables.
struct Skywalk : DataManager {
    struct Packet {
        Bytes bytes;
        bool submitted=false,disposed=false;
        uint64_t heldAt=0;
        void *scratch=nullptr;
        uint64_t queuedAt=0;
        bool completed=false;
        bool success=false;
        uint64_t completedAt=0,disposedAt=0;
    };
    Endpoint &e;
    using Queues=DirectPackets<Skywalk,Packet,Packet>;
    Queues data;
    explicit Skywalk(Endpoint &endpoint) : e(endpoint) { echo[0]=echo[1]=0; }
    Endpoint &endpoint() { return e; }
    bool ready=false,deny=false,accept=true,defer=false;
    unsigned asking=0,returned=0,wakes=0,rejected=0;
    unsigned noCaps=0,tooSoon=0;
    uint64_t lastAttempt=0;
    Packet *next=nullptr;
    std::vector<unsigned> reports;
    unsigned logged=0,queuedToCache=0;
    uint64_t lastQueue=0,lastCompletion=0,lastUnicast=0;
    bool removing=false;
    // 25G332 regular cache path without real-time traffic, pending UMI or protected session.
    // Packets awaiting PPP registration count as RX activity. The OS evaluates at sampling time independently of driver timers.
    bool idleAt(uint64_t now,bool tcpEnded=false) const {
        if (!cached || waiting || removing) return false;
        const auto expired=[&](uint64_t at) {
            assert(now>=at);
            return (now-at)/1000000>(tcpEnded ? 500u : 3000u);
        };
        return expired(lastAttempt) && expired(lastUnicast) && expired(lastQueue) && expired(lastCompletion);
    }
    template<class S> bool sampleActivity(S &s,bool tcpEnded=false) {
        if (!idleAt(mach_absolute_time(),tcpEnded)) return false;
        removing=true;
        if (!requestPeer(s,2)) removing=false;
        return removing;
    }
    std::vector<std::unique_ptr<Packet>> packets;
    std::vector<Packet *> held;
    MacAddress registered{};
    // Model one peer. Retain observation history but look up only the current object.
    struct Neighbour {
        MacAddress address{};
        uint8_t ht[28]{},vht[14]{},slots[38]{},requested[16]{};
        bool present=false;
        int32_t difference=0;
        uint32_t fw=0;
#ifdef WA_EVENT_PROBE
        uint64_t processed=0;
        uint32_t counter=0,down=0;
#endif
        bool measured=false;
        bool matches(const uint8_t *mac) const { return present && !memcmp(address.bytes,mac,6); }
        // 25G332 getPacket ordinary unicast intersection. Caller separately checks queues, windows and cache lifetime.
        bool shares(const Window &w) const {
            if (!present || slots[0]!=15 || slots[1]!=3) return false;
            const auto step=unsigned(slots[3])+1;
            const auto count=unsigned(slots[0])+1;
            const auto ch=slots[6+2*((w.number%(count*step))/step)];
            return ch && w.channel==ch && (w.flags&0x2018)==(ch<=14 ? 8u : 16u);
        }
        void learn(const Bytes &af) {
            assert(!present || matches(af.data()+10));
            memcpy(address.bytes,af.data()+10,6);
            present=true;
            for (size_t pos=40;pos+3<=af.size();) {
                const auto len=unsigned(af[pos+1])+(unsigned(af[pos+2])<<8);
                assert(len<=af.size()-pos-3);
                const auto *value=af.data()+pos+3;
                if (af[pos]==18 && len>=38 && value[0]==15 && value[1]==3) {
                    memcpy(slots,value,sizeof slots);
                } else if (af[pos]==7 && len>2 && len<=28) {
                    ht[0]=45;
                    ht[1]=26;
                    memset(ht+2,0,26);
                    memcpy(ht+2,value+2,len-2);
                } else if (af[pos]==17 && len>=14 && value[0]==191 && value[1]==12) {
                    memcpy(vht,value,sizeof vht);
                }
                pos+=len+3;
            }
        }
    } current;
    void startData() { assert(!online); online=ready=true; }
    void stopData() { assert(online); online=false; registered={}; }
    void finishData() { assert(!online); ready=false; }
    const uint8_t *txBytes(Packet *p,unsigned &n) {
        assert(online && p && !p->disposed);
        n=unsigned(p->bytes.size());
        return p->bytes.data();
    }
    bool demand(MacAddress mac) {
        assert(watch && watch->inGate());
        if (!current.matches(mac.bytes)) return false;
        if (removing) return false;
        if (waiting || cached) return true;
        // Use the 25G332 ordinary uncached peer request. Model only a type 3 table with 16 slots.
        const auto *sequence=current.slots;
        assert(sequence[0]==15 && sequence[1]==3);
        uint8_t request[464]{1};
        memcpy(request+16,current.ht,sizeof current.ht);
        request[45]=current.vht[0]==191;
        memcpy(request+46,current.vht,sizeof current.vht);
        if (!request[16] && !request[45]) { ++noCaps; return false; }
        const auto now=mach_absolute_time();
        if (now-lastAttempt<1000000000) { ++tooSoon; return false; }
        lastAttempt=now;
        ++asking;
        memcpy(request+8,mac.bytes,6);
        request[44]=1;
        request[68]=1;
        request[69]=16;
        request[70]=3;
        request[71]=sequence[3];
        for (unsigned i=0;i<16;++i) {
            const auto channel=sequence[6+i*2];
            request[76+12*i]=1;
            request[80+12*i]=channel;
            request[84+12*i]=channel ? (channel<=14 ? 8 : 16) : 0;
        }
        // addPeerToFWCache sets waiting before ioctl and clears it on refusal.
        waiting=true;
        if (e.directRequest(true,143,request)) waiting=false;
        else for (unsigned i=0;i<16;++i) current.requested[i]=request[80+12*i];
        return waiting;
    }
    // findOrCreateFlowQueueWithCache may request hardware cache before enqueue and driver dequeue.
    bool createFlow(const Packet &p) {
        assert(!p.submitted && p.bytes.size()>=14 && !(p.bytes[0]&1));
        MacAddress to;
        memcpy(to.bytes,p.bytes.data(),6);
        return demand(to);
    }
    // 25G332 checks cache at request and completion. 51 may still be pending at first request.
    bool logRequest(Packet *p,void *scratch) {
        assert(watch && watch->inGate() && online && !p->submitted && !p->disposed);
        assert(!(p->bytes[0]&1) && scratch && !p->scratch && !(uintptr_t(scratch)&7));
        const uint8_t clean[0x98]{};
        assert(!memcmp(clean,scratch,sizeof clean));
        p->scratch=scratch;
        p->queuedAt=mach_absolute_time();
        ++logged;
        auto *b=static_cast<uint8_t *>(scratch);
        memcpy(b+0x14,&p->queuedAt,8);
        b[0x26]=uint8_t(logged);
        if (cached && current.matches(p->bytes.data())) {
            lastQueue=p->queuedAt;
            ++queuedToCache;
        }
        return true;
    }
    bool report(Packet *p,bool success,void *scratch) {
        if (p->bytes[0]&1) return false;
        assert(cached && online && p->submitted && !p->disposed && !(p->bytes[0]&1));
        assert(watch && watch->inGate() && !p->completed && scratch && scratch==p->scratch);
        assert(!memcmp(static_cast<uint8_t *>(scratch)+0x14,&p->queuedAt,8));
        p->completed=true;
        // Record valid callback time and success independently. Activity time cannot establish ACK.
        lastCompletion=mach_absolute_time();
        p->success=success;
        p->completedAt=lastCompletion;
        assert(lastCompletion>=p->queuedAt);
        reports.push_back(success);
        return true;
    }
    bool post(Packet *p) {
        assert(ready && p->submitted && !p->disposed);
        if (deny) return false;
        p->disposed=true;
        p->disposedAt=mach_absolute_time();
        ++returned;
        return true;
    }
    unsigned offer(Packet **v,unsigned count) {
        assert(watch && watch->inGate());
        const auto n=data.pull(*this,v,count);
        assert(n<=count);
        for (unsigned i=0;i<n;++i) {
            assert(!v[i]->submitted);
            v[i]->submitted=true;
        }
        return n;
    }
    bool dequeue() {
        assert(online);
        ++wakes;
        if (next && offer(&next,1)) next=nullptr;
        return true;
    }
    Packet *makeRx(const uint8_t *p,unsigned n) {
        packets.emplace_back(std::make_unique<Packet>());
        auto *q=packets.back().get();
        q->bytes.assign(p,p+n);
        return q;
    }
    bool offerRx(Packet *p,bool &pending) {
        assert(watch && watch->inGate() && watch->servingPackets);
        assert(online && !p->submitted && !p->disposed);
        p->submitted=true;
        // 25G332 role 6 looks up peers by Ethernet source. Only manager-received announcements establish the mapping.
        assert(p->bytes.size()>=14);
        if (!current.matches(p->bytes.data()+6)) return false;
        if (accept && !(p->bytes[0]&1)) lastUnicast=mach_absolute_time();
        if (accept && defer && memcmp(registered.bytes,p->bytes.data()+6,6)) {
            p->heldAt=mach_absolute_time();
            held.push_back(p);
            pending=true;
        }
        return accept;
    }
    // System resolves 415 locally without driver SET. Unknown peers also return 0.
    // Compute age on system checks only. A callback need not arrive exactly after 2001 ms.
    static bool aged(uint64_t start,uint64_t now) {
        return now>=start && (now-start)/1000000>=2001;
    }
    void flushPeer(const uint8_t *address,bool present,bool removed=false) {
        assert(watch && watch->inGate());
        Packet *batch[64];
        unsigned count=0;
        for (auto *p:held) {
            if (p->disposed || memcmp(p->bytes.data()+6,address,6)) continue;
            if (!present && !removed && !aged(p->heldAt,mach_absolute_time())) break;
            batch[count++]=p;
            if (count==64) break;
        }
        if (count) data.pending(*this,batch,count,present);
    }
    void removeUncachedPeer() {
        // Without hardware cache, removePeer's flushPacketsWaitingForPPP invokes release callbacks
        // without waiting for expiry or user-space 415. Retain original announcements for assertions.
        assert(!waiting && !cached && current.present);
        flushPeer(current.address.bytes,false,true);
        current={};
        registered={};
        lastAttempt=lastUnicast=lastQueue=lastCompletion=0;
    }
    int presenceDone(const uint8_t (&request)[12]) {
        if (current.matches(request+4)) {
            memcpy(registered.bytes,request+4,6);
            flushPeer(request+4,true);
        }
        return 0;
    }
    bool finishRx(Packet *p,bool accepted) {
        assert(p->submitted && !p->disposed);
        p->disposed=true;
        if (accepted) {
            assert(online && ready);
            delivered.push_back(p->bytes);
        } else ++rejected;
        return accepted;
    }
    bool ingest(const uint8_t *p,size_t n,const ActionMetadata &meta,const Observer &manager) {
        const auto count=heard.size();
        const bool posted=action(static_cast<Observer *>(this),p,n,meta);
        if (heard.size()>count) {
            current.learn(heard.back());
            if (!manager.windows.empty()) {
                const auto report=SyncReport::parse(heard.back(),meta);
                current.fw=__builtin_bswap32(report.us);
#ifdef WA_EVENT_PROBE
                current.processed=timer/1000;
                current.counter=report.counter;
                current.down=report.down;
#endif
                current.difference=report.difference(manager.windows.back());
                current.measured=true;
            }
        }
        return posted;
    }
    // Only regular cached unicast with a live schedule and no special traffic uses this.
    bool pullCurrent(Packet *p) {
        assert(watch->inGate() && p && p->bytes.size()>=14 && !(p->bytes[0]&1));
        if (!open || !cached || waiting || removing || !current.matches(p->bytes.data()) ||
            !current.shares(windows.back())) return false;
        return offer(&p,1)==1;
    }
    template<class S> void setup(S &s,bool linked=false,bool learn=true,uint8_t home=161) {
        watch=&s.controller.queue;
        for (unsigned i=0;i<16;++i) slot(i,6);
        install(s,linked,6,home);
        s.e.direct.sink={this,[](void *obj,unsigned id,void *raw,size_t n) {
            auto &a=*static_cast<Skywalk *>(obj);
            const auto posted=eventData(static_cast<DataManager *>(&a),id,raw,n);
            if (posted && id==51 && static_cast<const uint8_t *>(raw)[4]==3) {
                a.removing=false;
                memset(a.current.requested,0,sizeof a.current.requested);
            }
            return posted;
        },[](void *obj,const uint8_t *p,size_t n,const ActionMetadata &meta) {
            auto &a=*static_cast<Skywalk *>(obj);
            return a.ingest(p,n,meta,a);
        },[](void *obj,const uint8_t *p,unsigned n) {
            // Check delivery before pool filtering. Empty reorder slots are never data frames.
            assert(p && n>=54 && n<=1514);
            return Queues::input(obj,p,n);
        },Queues::complete,Queues::running,Queues::service,[](void *obj,MacAddress target) {
            auto &a=*static_cast<Skywalk *>(obj);
            assert(a.watch->inGate());
            return a.current.matches(target.bytes) && (a.waiting || a.cached);
        }};
        activate(s);
        for (unsigned i=0;i<32 && !open;++i) s.tick();
        assert(online && open);
        if (!learn) return;
        advertise(s,true);
        assert(heard.size()==1);
    }
    template<class S> void advertise(S &s,bool ht,const uint8_t *slots=nullptr,MacAddress root={}) {
        const auto ordinal=unsigned(heard.size());
        auto peer=neighbour(uint16_t(16+4*ordinal));
        if (root.valid()) {
            memcpy(peer.data()+64,root.bytes,6);
            if (root==mine) localTree.stamp(peer,timer/1000);
        }
        if (slots) for (const auto start:{82u,125u}) for (unsigned i=0;i<16;++i) {
            // The neighbor announces on its listening channel. Its two advertised tables define later availability.
            peer[start+2*i]=slots[i];
            peer[start+2*i+1]=!slots[i] ? 0 : slots[i]<=14 ? 81 : 124;
        }
        peer[22]=uint8_t(ordinal<<4);
        // Short HT capability from a public owly sample follows the channel sequence. Continue parsing past the sequence.
        if (ht) {
            peer[30]=3;
            peer.insert(peer.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
        }
        s.injectAt(peer,expectedChannel);
        s.tick(3);
        assert(heard.size()==ordinal+1);
    }
};

// Build verifiable ICMPv6 data of observed lengths without assuming the phone's payload type.
// Deliver immediately if registered. Otherwise await system confirmation. Suppress duplicate retries.
template<class Backend> void directReceiveBurst(bool registered) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true);
    h.defer=true;
    uint8_t confirmation[12]{1};
    memcpy(confirmation+4,h.heard.back().data()+10,6);
    const auto confirm=[&] { s.request([&] { assert(!h.presenceDone(confirmation)); }); };
    if (registered) confirm();
    const auto send=[&](const Bytes &air) {
        s.injectAt(air,h.expectedChannel);
        s.tick(3);
    };
    std::vector<Bytes> expected;
    for (unsigned n:{126u,460u,153u}) {
        const bool qos=n!=153;
        auto eth=h.ethernet(false,n!=126,n-(qos ? 90u : 88u));
        auto air=h.airData(eth);
        if (qos) {
            air[0]=0x88;
            air.insert(air.begin()+24,{0,0});
        }
        assert(air.size()==n);
        air[22]=uint8_t((1+expected.size())<<4);
        send(air);
        expected.push_back(eth);
        air[1]|=8;
        send(air);
        if (!registered) {
            assert(h.delivered.empty() && h.held.size()==1);
            confirm();
            registered=true;
        }
        assert(h.delivered==expected);
    }
    s.sleep();
}

// Passive home RX grants no TX rights. Simulated delivery cannot prove real hardware reception.
template<class Backend> void receiveOnHome() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true);
    s.request([&]{ h.automatic(s.e,0); }); // Passive listening only. Request no off-channel announcements.
    for (unsigned i=0;i<16;++i) h.slot(i,i==8 ? 6 : 149);
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    for (unsigned i=0;h.open;++i) { assert(i<100); s.tick(); }
    const auto windows=h.windows.size(),broadcasts=s.access.broadcasts.size();
    const auto eth=h.ethernet(false);
    auto frame=h.airData(eth);
    const auto send=[&](const Bytes &p,unsigned channel) { s.injectAt(p,channel); s.tick(3); };
    h.defer=true;
    send(frame,149);
    auto bad=frame;
    bad[16]^=2;
    send(bad,h.expectedChannel);
    bad=frame;
    bad[4]^=2;
    send(bad,h.expectedChannel);
    assert(h.packets.empty() && h.delivered.empty());
    bad=frame;
    bad[15]^=2;
    send(bad,h.expectedChannel);
    assert(h.rejected==1 && h.held.empty());
    send(frame,h.expectedChannel);
    frame[1]|=8;
    send(frame,h.expectedChannel);
    assert(h.held.size()==1 && h.delivered.empty());
    // The manager learns peers from delivered announcements. No 415 before registration.
    uint8_t confirmation[12]={1};
    memcpy(confirmation+4,h.heard.back().data()+10,6);
    s.request([&]{
        confirmation[9]^=2;
        assert(!h.presenceDone(confirmation));
        confirmation[9]^=2;
    });
    assert(h.delivered.empty() && !h.held.front()->disposed);
    const auto start=h.held.front()->heldAt;
    assert(!Skywalk::aged(start,start+2000999999ULL) && Skywalk::aged(start,start+2001000000ULL));
    s.request([&]{ h.flushPeer(confirmation+4,false); });
    assert(!h.held.front()->disposed);
    for (unsigned i=0;timer-start<2001000000ULL;++i) { assert(i<3000); s.tick(); }
    s.request([&]{ h.flushPeer(confirmation+4,false); });
    assert(h.held.front()->disposed && h.rejected==2 && h.delivered.empty());
    frame[1]=0;
    frame[22]+=16;
    send(frame,h.expectedChannel);
    assert(h.held.size()==2 && h.delivered.empty());
    s.request([&]{
        assert(!h.presenceDone(confirmation));
        assert(!h.presenceDone(confirmation));
    });
    assert(h.delivered==std::vector<Bytes>{eth} && h.rejected==2);
    frame[22]+=16;
    send(frame,h.expectedChannel);
    assert(h.held.size()==2 && h.delivered==std::vector<Bytes>({eth,eth}));
    assert(!h.open && h.windows.size()==windows && broadcasts==s.access.broadcasts.size());
    assert(!h.asking && s.access.directFrames.empty() && linkUp);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &trace=s.owner.discovery;
    assert(trace.size()==165 && trace[0]==8 && trace[120]==7 &&
           trace[121]==6 && !trace[122] && trace[123]==1);
    assert(!trace[124] && !trace[125] && trace[126]==1 && !trace[127] &&
           trace[128]==1 && trace[129]==4 && trace[133]==h.expectedChannel);
#endif
    s.sleep();
}

template<class Backend> void cacheMonitoring() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet tx{h.ethernet(true)};
    auto *packet=&tx;
    s.request([&]{ assert(h.createFlow(tx)); });
    for (unsigned i=0;!h.cached;++i) { assert(i<100); s.tick(); }
    const auto t=h.lastAttempt;
    assert(h.asking==1 && !h.lastQueue && !h.lastCompletion);
    assert(!h.idleAt(t+500999999,true) && h.idleAt(t+501000000,true));
    assert(!h.idleAt(t+3000999999) && h.idleAt(t+3001000000));
    // Place dequeue and completion on opposite sides of the three-second cache request boundary to isolate activity sources.
    for (unsigned i=0;timer-t<2990000000;++i) { assert(i<4000); s.tick(); }
    s.holdNext();
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    for (unsigned i=0;s.access.directFrames.empty();++i) { assert(i<80); s.tick(); }
    for (unsigned i=0;timer-t<3001000000;++i) { assert(i<32); s.tick(); }
    assert(!tx.completed && !tx.disposed && !h.idleAt(timer));
    s.receipt(true);
    s.tick(4);
    assert(tx.completed && tx.disposed && h.reports==std::vector<unsigned>{1});
    assert(!h.idleAt(tx.queuedAt+3001000000));
    for (unsigned i=0;timer-h.lastCompletion<3001000000;++i) { assert(i<4000); s.tick(); }
    assert(h.sampleActivity(s) && !h.sampleActivity(s));
    for (unsigned i=0;h.cached;++i) { assert(i<100); s.tick(); }
    assert((h.notifications==std::vector<unsigned>{1,3}));
    s.sleep();
}

// Relative 25G332 times in ns. The 3.543 s inactivity cleanup was observed once, independent of driver deadlines.
// Inject unassociated operation without residence. Cancel stale requests even when setup stalls.
template<class Backend> void cacheWithoutWindow(bool linked) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    if (linked) s.connect();
    Skywalk h(s.e);
    h.setup(s,linked);
    s.request([&]{ h.automatic(s.e,0); });
    const auto plan=[&](bool restore) {
        for (unsigned i=0;i<16;++i)
            h.slot(i,restore ? h.expectedChannel : linked ? (i==8 ? 6 : 149) : 0);
        s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    };
    plan(false);
    for (unsigned i=0;h.open;++i) { assert(i<100); s.tick(); }
    const auto windows=h.windows.size(),broadcasts=s.access.broadcasts.size();
    const auto start=timer;
    const auto advance=[&](uint64_t elapsed) {
        for (unsigned i=0;timer-start<elapsed;++i) { assert(i<10000); s.tick(); }
    };
    Skywalk::Packet first{h.ethernet(true)},second{h.ethernet(true)};
    Skywalk::Packet *packet=&first;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    assert(h.asking==1 && h.waiting && !h.cached);
    advance(3543000000ULL);
    assert(first.disposed && h.reports.empty() && !h.wrongState && first.scratch && !first.completed);
    const bool installed=h.cached;
    // While adding, deletePeerFromFWCache records only removal intent. clearCacheState clears both.
    if (installed) assert(h.requestPeer(s,2));
    h.waiting=h.cached=false;
    advance(8677000000ULL);
    assert(!h.open && h.windows.size()==windows && s.access.broadcasts.size()==broadcasts);
    assert(s.access.directFrames.empty() && h.reports.empty());
    plan(true);
    for (unsigned i=0;i<50 && !h.open;++i) s.tick();
    s.tick(6);
    assert(!h.wrongState && h.open && !h.cached && !h.waiting);
    assert(installed==linked && (!linked || linkUp));
    assert((h.notifications==(linked ? std::vector<unsigned>{1,3} : std::vector<unsigned>{})));
    // Start anew with a fresh main announcement. Stale 51 or cache cannot grant access.
    h.advertise(s,true);
    packet=&second;
    s.request([&]{ assert(h.offer(&packet,1)==1); });
    assert(h.asking==2 && h.waiting);
    for (unsigned i=0;i<60 && !second.disposed;++i) s.tick();
    assert(h.cached && !h.waiting && !h.wrongState && second.disposed && h.returned==2);
    assert(s.access.directFrames.size()==1 && h.reports==std::vector<unsigned>{1});
#ifdef WA_HT20
    h.check(s.access.directFrames.front().bytes,false,true);
#else
    h.check(s.access.directFrames.front().bytes);
#endif
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &trace=s.owner.discovery;
    assert(trace[130]==unsigned(linked) && trace[131]==unsigned(!linked) && !trace[132]);
    assert(trace[134]==h.expectedChannel && trace[135]==unsigned(!linked));
    assert(trace[136]<=trace[137] && trace[137]<3543000);
#endif
    s.sleep();
}

// Sync announcement contains schedule only. Wait for HT from the main announcement before requesting cache.
template<class Backend> void cacheNeedsCapabilities() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    h.defer=true;
    s.injectAt(h.airData(h.ethernet(false)),6);
    s.tick(3);
    assert(h.held.size()==1 && !h.held.front()->disposed && h.delivered.empty());
    uint8_t confirmation[12]{1};
    memcpy(confirmation+4,h.heard.back().data()+10,6);
    s.request([&]{
        h.removeUncachedPeer();
        assert(h.held.front()->disposed && h.rejected==1);
        assert(!h.presenceDone(confirmation) && !h.registered.valid() && h.delivered.empty());
    });
    h.advertise(s,false);
    Skywalk::Packet first{h.ethernet(true)},second{h.ethernet(true)};
    first.bytes[21]=61;
    second.bytes[21]=62;
    Skywalk::Packet *p=&first;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    s.tick(10);
    assert(!h.asking && h.noCaps==1 && !h.waiting && !h.cached && h.notifications.empty());
    assert(!first.disposed && s.access.directFrames.empty());
    h.advertise(s,true);
    h.advertise(s,false); // Later PSF without HT must preserve capabilities from the main announcement.
    p=&second;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    assert(h.asking==1 && h.waiting);
    for (unsigned i=0;i<100 && h.returned<2;++i) s.tick();
    assert(first.disposed && second.disposed && h.cached && !h.wrongState);
    assert(h.notifications==std::vector<unsigned>{1} && h.reports.size()==2);
    assert(first.scratch!=second.scratch && first.completed && second.completed && h.logged==2);
    const auto &sent=s.access.directFrames;
    const auto payloadByte=[](const Bytes &f,unsigned offset) {
        assert(!f.empty() && (f[0]==0x08 || f[0]==0x88));
        return f.at((f[0]==0x88 ? 42u : 40u)+offset);
    };
    assert(sent.size()==2 && payloadByte(sent[0].bytes,7)==61 && payloadByte(sent[1].bytes,7)==62);
    s.sleep();
}

// System withdrew request one. A second packet arrives before 51 retry. Never reuse the previous same-address request.
template<class Backend> void cacheBeforeRetry() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet first{h.ethernet(true)},second{h.ethernet(true)},third{h.ethernet(true)};
    first.bytes[21]=61;
    second.bytes[21]=62;
    third.bytes[21]=63;
    Skywalk::Packet *p=&first;
    h.decline=true;
    const auto attempt=timer;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    for (unsigned i=0;i<20 && !h.refused;++i) s.tick();
    assert(h.refused==1 && h.waiting && !h.cached && h.asking==1);
    h.waiting=h.decline=false;
    p=&second;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    // Ordinary peers wait one second before repeating 143 even after cancellation.
    assert(!h.waiting && h.asking==1 && h.tooSoon==1 && timer-attempt<1000000000);
    for (unsigned i=0;timer-attempt<1000000000;++i) { assert(i<2000); s.tick(); }
    assert(first.disposed && !second.disposed && h.notifications.empty() && s.access.directFrames.empty());
    p=&third;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    assert(h.waiting && h.asking==2);
    for (unsigned i=0;i<100 && h.returned<3;++i) s.tick();
    assert(h.returned==3 && second.disposed && third.disposed && h.cached && !h.wrongState);
    assert(h.notifications==std::vector<unsigned>{1} && (h.reports==std::vector<unsigned>{1,1}));
    const auto &sent=s.access.directFrames;
    const auto payloadByte=[](const Bytes &f,unsigned offset) {
        assert(!f.empty() && (f[0]==0x08 || f[0]==0x88));
        return f.at((f[0]==0x88 ? 42u : 40u)+offset);
    };
    assert(sent.size()==2 && payloadByte(sent[0].bytes,7)==62 && payloadByte(sent[1].bytes,7)==63);
    s.sleep();
}

template<class Backend> void cacheBeforePull() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    const auto plan=[&](unsigned channel) {
        for (unsigned i=0;i<16;++i) h.slot(i,channel);
        s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    };
    plan(0);
    for (unsigned i=0;h.open;++i) { assert(i<100); s.tick(); }
    Skywalk::Packet old{h.ethernet(true)},current{h.ethernet(true)};
    old.bytes[21]=61;
    current.bytes[21]=62;
    auto *p=&old;
    const auto start=timer;
    s.request([&]{
        assert(h.createFlow(old));
        assert(h.offer(&p,1)==1);
    });
    // Inject cancellation without residence. Submit again after the system interval while the old packet remains valid.
    for (unsigned i=0;timer-start<1100000000;++i) { assert(i<2000); s.tick(); }
    assert(h.waiting && !h.cached && !h.returned && h.notifications.empty());
    s.request([&]{
        h.waiting=false;
        assert(h.createFlow(current));
        assert(h.asking==2 && h.waiting && !h.cached);
        p=&current;
        assert(h.offer(&p,1)==1);
    });
    plan(6);
    for (unsigned i=0;i<100 && h.returned<2;++i) s.tick();
    assert(timer-start<2000000000 && old.disposed && current.disposed);
    assert(h.cached && !h.wrongState && h.notifications==std::vector<unsigned>{1});
    assert(h.reports==std::vector<unsigned>{1} && s.access.directFrames.size()==1);
    const auto &f=s.access.directFrames.front().bytes;
    assert(!f.empty() && (f[0]==0x08 || f[0]==0x88) && f.at((f[0]==0x88 ? 42u : 40u)+7)==62);
    s.sleep();
}

template<class Backend> void independentRetries() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    h.decline=h.deny=true;
    Skywalk::Packet packet{h.ethernet(true)},bad{Bytes(13)};
    Skywalk::Packet *pieces[]={&packet,&bad};
    s.request([&] { assert(h.offer(pieces,2)==2); });
    for (unsigned i=0;i<16 && !h.refused;++i) s.tick();
    assert(h.refused==1 && h.waiting && !h.returned);
    const auto rejected=timer;
    h.deny=false;
    for (unsigned i=0;i<8 && !h.returned;++i) s.tick();
    assert(bad.disposed && !packet.disposed && timer-rejected<10000000);
    // Short TX completion retries must not repeatedly resend 51 within 10 ms of refusal.
    assert(h.refused==1 && h.waiting && !h.cached);
    h.decline=false;
    for (unsigned i=0;i<40 && !packet.disposed;++i) s.tick();
    assert(timer-rejected>=10000000 && h.cached && !h.waiting && packet.disposed);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &trace=s.owner.discovery;
    assert(trace[136]>=10000 && trace[136]==trace[137]);
#endif
    assert(h.reports==std::vector<unsigned>{1});
    s.sleep();
}

template<class Backend> void packetExchange() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s);
    Skywalk::Packet p{h.ethernet(true)},bad{Bytes(13)};
    Skywalk::Packet *v[]={&p,&bad};
    h.deny=true;
    s.holdNext();
    s.request([&] { assert(h.offer(v,2)==2); });
    assert(h.logged==1 && p.scratch && !bad.scratch && !h.queuedToCache && !h.lastCompletion);
    for (unsigned i=0;i<80 && s.access.directFrames.empty();++i) s.tick();
    assert(h.asking==1 && h.cached && s.access.directFrames.size()==1 && h.reports.empty() && !h.returned);
    h.deny=false;
    s.tick(6);
    assert(h.returned==1 && bad.disposed && !p.disposed && h.reports.empty());
    s.receipt(true);
    s.tick(3);
    assert(p.disposed && h.returned==2 && h.reports==std::vector<unsigned>{1});
    assert(p.completed && h.lastCompletion>p.queuedAt);
    auto in=h.ethernet(false);
    const auto inject=[&](unsigned sn) {
        auto wire=h.airData(in);
        wire[22]=uint8_t(sn<<4);
        s.injectAt(wire,6);
        s.tick(2);
    };
    h.defer=true;
    inject(1);
    inject(2);
    assert(h.held.size()==2 && h.delivered.empty());
    s.request([&] {
        Skywalk::Packet *twice[]={h.held[0],h.held[0]};
        h.data.pending(h,twice,2,true);
        h.data.pending(h,h.held.data()+1,1,false);
    });
    assert(h.delivered==std::vector<Bytes>{in} && h.rejected==1);
    h.accept=false;
    inject(3);
    assert(h.delivered.size()==1 && h.rejected==2);
    h.accept=true;
    inject(4);
    assert(h.held.size()==3);
    std::vector<Skywalk::Packet> burst(33);
    Skywalk::Packet *pieces[33];
    for (unsigned i=0;i<33;++i) {
        burst[i].bytes=h.ethernet(true,true);
        pieces[i]=&burst[i];
    }
    s.request([&] {
        const auto n=h.offer(pieces,33);
        assert(n==32 && !pieces[32]->submitted);
        h.next=pieces[32];
    });
    for (unsigned i=0;i<300 && h.returned<35;++i) s.tick();
    assert(!h.next && h.wakes && h.returned==35 && h.reports.size()==1);
    assert(s.access.directFrames.size()==34);
    // Hardware failure updates completion time. System reclamation retries cannot recount the result.
    Skywalk::Packet missed{h.ethernet(true)};
    auto *again=&missed;
    h.deny=true;
    s.holdNext();
    s.request([&]{ assert(h.offer(&again,1)==1); });
    assert(h.logged==2 && h.queuedToCache==1 && h.lastQueue>h.lastCompletion);
    for (unsigned i=0;i<100 && s.access.directFrames.size()<35;++i) s.tick();
    s.tick(3);
    assert(s.access.directFrames.size()==35 && !missed.completed && !missed.disposed);
    s.receipt(false);
    s.tick(5);
    assert(missed.completed);
    assert(!missed.disposed);
    assert(h.lastCompletion>h.lastQueue);
    const auto completion=h.lastCompletion;
    h.deny=false;
    s.tick(5);
    assert(missed.disposed && h.lastCompletion==completion && (h.reports==std::vector<unsigned>{1,0}));
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.discovery.at(164)==2);
#endif
    h.activate(s,false);
    s.tick(4);
    assert(!h.online && !h.ready && !h.held.back()->disposed);
    h.activate(s,true);
    s.tick(4);
    assert(h.online);
    s.request([&] { h.data.pending(h,h.held.data(),3,true); });
    assert(h.rejected==3 && h.delivered.size()==1 && h.held.back()->disposed);
    s.sleep();
    assert(!h.online && !h.ready);
}
}
