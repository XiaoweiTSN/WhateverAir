#pragma once
#include "shared.hpp"
#include "bridge/rsn.hpp"

extern "C" {
void ap_create(const uint8_t *,const uint8_t *,const uint8_t *,const uint8_t *,size_t);
void ap_accept(uint8_t *,size_t);
unsigned ap_next(uint8_t *,int *);
void ap_rotate();
void ap_check(const uint8_t *,unsigned,const uint8_t *);
void ap_destroy();
void ap_broadcast(uint8_t *,size_t,size_t,uint64_t,uint8_t *);
int wa_ccm_open(const uint8_t *,const uint8_t *,const uint8_t *,size_t,
                const uint8_t *,size_t,const uint8_t *,uint8_t *,size_t);
int wa_pmk(const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *);
int wa_unwrap(const uint8_t *,const uint8_t *,size_t,uint8_t *);
void wa_random(uint8_t *);
}

namespace {
template<class Base> struct PersonalAp : Base {
    uint8_t pair[16]{}, groupKey[16]{};
    unsigned pairs = 0, groups = 0;
    bool active = false, protectedReply = false;
    Bytes reply;
    PersonalAp() { this->secured = true; }
    ~PersonalAp() { if (active) ap_destroy(); }
    void start(const uint8_t *master) {
        if (active) ap_destroy();
        assert(this->station.valid() && (this->joins || this->reassociations));
        ap_create(this->address,this->station.bytes,master,rsn,sizeof rsn);
        active = true;
        this->counter = 0;
    }
    void eapol(const uint8_t *p,unsigned n,bool encrypted) override {
        assert(reply.empty() && n>=99 && p[1]==3);
        reply.assign(p,p+n);
        protectedReply = encrypted;
    }
    void installed(bool group,uint8_t index,const uint8_t *key) override {
        if (group) {
            ++groups;
            this->slot=index;
            memcpy(groupKey,key,16);
        } else {
            ++pairs;
            memcpy(pair,key,16);
        }
    }
    Bytes message(bool encrypted) {
        uint8_t raw[1500];
        int enc;
        auto n = ap_next(raw,&enc);
        assert(n>=99 && n<=1500 && bool(enc)==encrypted);
        auto v = data(this->address,this->station.bytes,true,encrypted);
        v.insert(v.end(),raw,raw+n);
        return v;
    }
    template<class Device> void submit(Device &s,const Bytes &v,bool encrypted=false) {
        s.injectFrame(v,0,encrypted ? ++this->counter : 0);
        s.step();
    }
    void accept(bool encrypted) {
        assert(!reply.empty() && protectedReply==encrypted);
        ap_accept(reply.data(),reply.size());
        reply.clear();
    }
    // AP-side wlantest builds complete frames with IV and MIC using only the authenticator's GTK.
    Bytes seal(const Bytes &packet,uint64_t pn,unsigned tid=16,bool htc=false) {
        assert(packet.size()>=14 && (packet[0]&1) && (!htc || tid<16));
        auto plain=data(this->address,packet.data(),false,false,tid);
        if (htc) {
            plain[1]|=0x80;
            plain.insert(plain.begin()+26,{1,2,3,4});
        }
        const size_t header=plain.size()-8;
        plain.resize(header+6);
        plain.insert(plain.end(),packet.begin()+12,packet.end());
        Bytes sealed(plain.size()+16);
        ap_broadcast(plain.data(),plain.size(),header,pn,sealed.data());
        return sealed;
    }
    void validate() const { ap_check(pair,this->slot,groupKey); }
};

inline void vectors() {
    // Public WPA PSK vector and RFC 3394 section 4.1. Inputs are synthetic.
    const uint8_t expected[]={0xf4,0x2c,0x6f,0xc5,0x2d,0xf0,0xeb,0xef,0x9e,0xbb,0x4b,0x90,
        0xb3,0x8a,0x5f,0x90,0x2e,0x83,0xfe,0x1b,0x13,0x5a,0x70,0xe2,0x3a,0xed,0x76,0x2e,0x97,0x10,0xa1,0x2e};
    uint8_t pmk[32]{};
    const uint8_t name[] = "IEEE", password[] = "password";
    assert(!wa_pmk(password,8,name,4,pmk) && !memcmp(expected,pmk,32));
    assert(wa_pmk(password,7,name,4,pmk));
    const uint8_t kek[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    uint8_t wrapped[] = {0x1f,0xa6,0x8b,0x0a,0x81,0x12,0xb4,0x47,0xae,0xf3,0x4b,0xd8,
                         0xfb,0x5a,0x7b,0x82,0x9d,0x3e,0x86,0x23,0x71,0xd2,0xcf,0xe5};
    assert(!wa_unwrap(kek,wrapped,sizeof wrapped,pmk));
    for (unsigned i=0; i<16; ++i) assert(pmk[i]==17*i);
    wrapped[22]^=2;
    assert(wa_unwrap(kek,wrapped,sizeof wrapped,pmk));
    // IEEE 802.11-2012 M.6.4. Use wlantest/test_vectors.c inputs and cross-check ciphertext and tag
    // with OpenSSL AES-128-CCM. A 20-byte input exercises a partial final AES block.
    const uint8_t tk[]={0xc9,0x7c,0x1f,0x67,0xce,0x37,0x11,0x85,0x51,0x4a,0x8a,0x19,0xf2,0xbd,0xd5,0x2f};
    const uint8_t nonce[]={0,0x50,0x30,0xf1,0x84,0x44,8,0xb5,3,0x97,0x76,0xe7,0x0c};
    const uint8_t aad[]={8,0x40,15,0xd2,0xe1,0x28,0xa5,0x7c,0x50,0x30,0xf1,0x84,0x44,8,
                         0xab,0xae,0xa5,0xb8,0xfc,0xba,0,0};
    const uint8_t cipher[]={0xf3,0xd0,0xa2,0xfe,0x9a,0x3d,0xbf,0x23,0x42,0xa6,0x43,0xe4,
                            0x32,0x46,0xe8,0x0c,0x3c,4,0xd0,0x19};
    const uint8_t plain[]={0xf8,0xba,0x1a,0x55,0xd0,0x2f,0x85,0xae,0x96,0x7b,0xb6,0x2f,
                           0xb6,0xcd,0xa8,0xeb,0x7e,0x78,0xa0,0x50};
    uint8_t tag[]={0x78,0x45,0xce,0x0b,0x16,0xf9,0x76,0x23};
    uint8_t block[34];
    memset(block,0x55,sizeof block);
    auto decode=[&](size_t cap) {
        return wa_ccm_open(tk,nonce,aad,sizeof aad,cipher,sizeof cipher,tag,block+1,cap);
    };
    assert(decode(31) && block[1]==0x55);
    assert(!decode(32) && !memcmp(block+1,plain,sizeof plain));
    for (unsigned i=21;i<=32;++i) assert(!block[i]);
    tag[7]^=1;
    assert(decode(32));
    for (unsigned i=1;i<=32;++i) assert(!block[i]);
    assert(block[0]==0x55 && block[33]==0x55);
}

// Start independent hostap after WCL receives association results. Extract key addresses from AP-received frames.
// Each heap device owns full rings and diagnostics to avoid stacking inlined scenarios on the main thread.
template<class Backend>
struct PersonalTask final : NetworkTask<Backend> {
    using Base=NetworkTask<Backend>;
    using Base::tick;
    using Base::io;
    using Base::e;
    using Base::access;
    using Base::net;
    unsigned processed=0;
    void step() { tick(); }
    void beginJoin(const uint8_t *target, const uint8_t *password) {
        auto req=commandFor(target,password,24);
        this->request([&]{ assert(!this->requestJoin(req)); });
        erase(req.data(),req.size());
    }
    void secondMessage(const uint8_t *pmk) {
        auto &ap=access;
        for (unsigned i=0; i<60 && this->associations==processed; ++i) tick();
        assert(e.menu.pending() && e.menu.aid==32 && !linkUp && !io.active);
        ++processed;
        assert(this->associations==processed);
        ap.start(pmk);
        this->groupPn=0;
        this->announce();
        ap.submit(*this,ap.message(false));
        ap.accept(false);
        tick();
        assert(!io.active && !linkUp);
    }
    void handshake(const uint8_t *pmk,bool incorrect=false) {
        auto &ap=access;
        secondMessage(pmk);
        if (incorrect) {
            timer+=13000000000ULL;
            tick(5);
            assert(!e.menu.pending() && io.runtime->idle() && !io.active && !linkUp);
            assert(!ap.pairs && !ap.groups && e.menu.trace.lastCause==unsigned(Cause::KeyTimeout));
            return;
        }
        ap.submit(*this,ap.message(false));
        assert(!linkUp);
        ap.accept(false);
        tick();
        ap.validate();
        assert(linkUp && e.menu.connected() && io.active && (net.flags&IFF_RUNNING));
    }
};

enum class Confirmation { Retry, Cancel, RejectKey, Missing, Late };

// Authenticator receipt of M4 does not imply a successful STA completion. Advance independently without driver-derived AP replies.
template<class Backend>
void confirmation(Confirmation fault) {
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    const auto &t=s.e.menu.trace;
    s.beginJoin(ap.address,secret);
    s.secondMessage(pmk);
    const auto third=ap.message(false);
    auto corrupt=third;
    corrupt[32+81]^=1;
    ap.submit(s,corrupt);
    assert(ap.reply.empty() && !ap.pairs);
    s.holdNext();
    ap.submit(s,third);
    assert(ap.reply.size()==99);
    s.tick(2);
    assert(!linkUp && !ap.pairs && !ap.groups && !t.connects);
    if (fault==Confirmation::Retry) {
        ap.reply.clear();
        s.receipt(false);
        s.tick();
        assert(ap.reply.size()==99 && !ap.pairs && !linkUp);
        ap.accept(false);
        s.duplicateReceipt(true);
        s.tick();
        assert(linkUp && t.connects==1 && ap.pairs==1 && ap.groups==1);
        ap.validate();
        ap.submit(s,third);
        s.tick();
        assert(ap.reply.size()==99 && ap.pairs==1 && ap.groups==1 && t.connects==1);
        ap.reply.clear();
    } else {
        ap.accept(false);
        if (fault==Confirmation::Cancel) {
            s.request([&] { assert(!s.e.leave(true)); });
            s.receipt(true);
            s.tick(4);
            assert(t.abortReplies==1 && !t.connects);
        } else if (fault==Confirmation::RejectKey) {
            s.failInstall();
            s.receipt(true);
            s.tick();
            assert(!s.io.runtime && !s.e.announced);
        } else {
            timer+=3100000000ULL;
            s.tick();
            assert(t.lastCause==unsigned(Cause::KeyTimeout) && !linkUp && !ap.pairs);
            if (fault==Confirmation::Missing) {
                timer+=2100000000ULL;
                s.tick();
                assert(!s.io.runtime && !s.e.announced);
            } else {
                s.receipt(true);
                s.tick(4);
                assert(s.io.runtime && s.attempts==1);
            }
        }
        s.tick(5);
        assert(!s.e.menu.pending() && !linkUp && !t.connects && !ap.pairs && !ap.groups);
        assert(s.io.runtime && s.e.announced && t.joins==t.abortReplies+t.joinReplies);
        s.beginJoin(ap.address,secret);
        s.handshake(pmk);
        assert(t.connects==1 && ap.pairs==1 && ap.groups==1);
    }
    s.exercise();
    s.sleep();
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
}

template<class Backend>
void keyFailures() {
    for (auto fault:{Confirmation::Retry, Confirmation::Cancel, Confirmation::RejectKey,
                     Confirmation::Missing, Confirmation::Late}) confirmation<Backend>(fault);
    puts("WPA2 passed message 4 ACK retry, cancellation, key installation failure, missing or late ACKs and reconnection");
}

// AP delivers protected GTK update during scanning. Cancellation and actual return may be several ticks apart.
template<class Backend> void rotationInFlight(ScanSchedule schedule,bool host=false) {
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    auto &t=s.e.menu.trace;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    if constexpr (Backend::canProtectScan) s.hostScans=host;
    else assert(!host);
    s.io.runtime->background=schedule;
    s.holdScan();
    s.requestScan();
    s.tick(2);
    const auto scans=ap.searches;
    assert(ap.asleep==host);
    ap_rotate();
    const auto rotate=ap.message(true);
    ap.submit(s,rotate,true);
    s.tick(4);
    assert(t.cancelled==1 && t.scanAcks==1 && t.scans==1 && linkUp);
    assert(ap.reply.empty() && ap.groups==1 && ap.searches==scans);
    const auto wakes=ap.wakeFrames;
    if (schedule.sliceUs) s.holdNext();
    s.finishScan();
    if (schedule.sliceUs) {
        for (unsigned i=0;i<24 && ap.wakeFrames==wakes;++i) s.tick();
        s.tick(2);
        assert(ap.wakeFrames==wakes+1 && ap.reply.empty() && ap.groups==1 && t.scanAcks==1);
        s.receipt(true);
    }
    for (unsigned i=0;ap.reply.empty() && i<24;++i) s.tick();
    assert(ap.reply.size()==99 && ap.groups==1 && ap.searches==scans);
    ap.accept(true);
    s.tick(3);
    assert(ap.groups==2 && ap.pairs==1 && t.connects==1 && t.scanAcks==1);
    ap.validate();
    ap.submit(s,rotate,true);
    s.tick(2);
    assert(ap.reply.size()==99 && ap.groups==2 && ap.pairs==1);
    ap.reply.clear();
    s.exercise();
    s.sleep();
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    assert(!ap.asleep);
}

// Inject verified MPDUs in firmware order. Check ordering and PN from Ethernet frames delivered to BSD.
template<class Backend> void encryptedReorder(PersonalTask<Backend> &s) {
    auto &hw=static_cast<Coordinator &>(*s.io.runtime);
    auto &ap=s.access;
    auto first=std::make_unique<RxStream>();
    auto second=std::make_unique<RxStream>();
    const Flow best{s.io.active}, other{s.io.active,{Interface::Station,0,3}};
    assert(hw.openRx(best,1,ap.channel,101,64,*first));
    assert(hw.openRx(other,2,ap.channel,101,8,*second));
    std::vector<Bytes> received,sent;
    s.bsd.capture=&received;
    auto packet=[&](unsigned label) {
        auto p=echo(s.localMac,true);
        put16(p.data()+40,label);
        put16(p.data()+36,0);
        put16(p.data()+36,checkSum(p.data()+34,1480));
        return p;
    };
    auto send=[&](unsigned sn,unsigned pn,unsigned label,unsigned tid=0) {
        s.injectFrame(numbered(ap.address,packet(label),tid,sn,true),0,pn);
    };
    auto wrong=numbered(ap.address,packet(1),0,150,true);
    s.injectFrame(wrong,1,300);
    wrong[10]^=2;
    s.injectFrame(wrong,0,300);
    send(102,102,102);
    send(102,400,402);
    send(101,101,301,3);
    s.tick();
    sent.push_back(packet(301));
    assert(received==sent);
    send(101,101,101);
    s.tick();
    sent.push_back(packet(101));
    sent.push_back(packet(102));
    assert(received==sent);
    send(103,101,1);  // Old PN cannot occupy a fresh slot.
    send(104,103,2);  // Below the missing 103 PN. Recheck at delivery.
    send(103,104,103);
    send(105,105,105);
    s.tick();
    sent.push_back(packet(103));
    sent.push_back(packet(105));
    assert(received==sent);
    // One gap filler releases 64 frames, exceeding a frontend batch.
    for (unsigned i=107;i<=169;++i)
        s.injectBurst(numbered(ap.address,packet(i),0,i,true),i);
    s.tick(2);
    assert(received==sent);
    send(106,106,106);
    s.tick(3);
    for (unsigned i=106;i<=169;++i) sent.push_back(packet(i));
    assert(received==sent);
    send(171,171,171);
    s.tick();
    assert(received==sent && hw.closeRx(best,1) && hw.closeRx(other,2));
    assert(hw.openRx(best,2,ap.channel,170,8,*first));
    send(170,170,170);
    s.tick();
    sent.push_back(packet(170));
    assert(received==sent && hw.closeRx(best,2));
    assert(hw.openRx(best,3,ap.channel,171,8,*first));
    send(172,172,172);
    s.tick();
    assert(received==sent);
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    assert(ap.reply.size()==99);
    ap.accept(true);
    s.tick();
    assert(ap.groups==2 && ap.pairs==1 && received==sent);
    ap.validate();
    send(171,171,171);
    s.tick();
    sent.push_back(packet(171));
    sent.push_back(packet(172));
    assert(received==sent && hw.closeRx(best,3));
    s.bsd.capture=nullptr;
    puts("WPA2 reordering passed early SN 102, mixed priorities, identity mismatch, PN recheck at delivery, 64-frame release and slot reuse");
}

template<class Backend> void encryptedQos() {
    struct Managed : Backend {
        using Setup=StationSetup<StationMode::Ht20,BlockAckPolicy::Device,BlockAckPolicy::Device>;
    };
    auto task=std::make_unique<PersonalTask<Managed>>();
    auto &s=*task;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    assert(ap.requestedQos && ap.requestedHt);
    encryptedReorder(s);
    auto packet=echo(s.localMac,false);
    s.queuePacket(packet);
    s.tick(3);
    assert(ap.last.size()==packet.size()+20 && ap.last[0]==0x88 && ap.last[1]==0x41 &&
           !ap.last[24] && !memcmp(ap.last.data()+32,packet.data()+12,packet.size()-12));
    Frame voice{};
    voice.len=packet.size();
    voice.trafficClass=3;
    memcpy(voice.buf,packet.data(),voice.len);
    s.bsd.submit(voice);
    s.tick(3);
    assert(ap.last[0]==0x88 && ap.last[1]==0x41 && ap.last[24]==6 &&
           !memcmp(ap.last.data()+32,packet.data()+12,packet.size()-12));
    s.sleep();
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
}

// The GTK request carries stale home metadata. Recall the visit first,
// then let hostap verify response and key change after home TX resumes.
template<class Backend> void rotationDuringVisit() {
    VirtualVisit hw;
    hw.tuned=161;
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    s.tick(2);
    auto &r=static_cast<Coordinator &>(*s.io.runtime);
    hw.ap=&ap;
    const Flow peer{27,{Interface::Direct,1,0}};
    assert(r.attach(peer,161,hw));
    const auto id=r.requestVisit(visiting(peer,timer/1000),hw);
    assert(id);
    for (unsigned i=0;i<10 && !hw.submitted;++i) s.tick();
    assert(hw.submitted==1 && ap.asleep);
    hw.tuned=149;
    assert(r.readyVisit(id,149,timer/1000,timer/1000+80000));
    timer+=2000000;
    s.tick();
    assert(r.pull(peer,false,id)==Pull::All);
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    s.tick(3);
    assert(hw.recalls==1 && !hw.closedCount && ap.asleep && ap.reply.empty() && ap.groups==1);
    assert(r.pull(peer,false,id)==Pull::Stop && hw.home(r));
    for (unsigned i=0;ap.reply.empty() && i<24;++i) s.tick();
    assert(hw.lastClosed==id && !ap.asleep && ap.reply.size()==99 && ap.groups==1);
    ap.accept(true);
    s.tick(3);
    assert(ap.groups==2 && ap.pairs==1 && s.e.menu.trace.connects==1);
    ap.validate();
    s.exercise();
    // Pause departure after rekey while the AP keeps sending. Deliver unicast and broadcast once each.
    for (unsigned i=0;!r.available();++i) { assert(i<40); s.tick(); }
    hw.defer=true;
    const auto next=r.requestVisit(visiting(peer,timer/1000),hw);
    assert(next);
    for (unsigned i=0;hw.work.id!=next;++i) { assert(i<10); s.tick(); }
    const auto sent=ap.outbound;
    for (const auto &packet:{echo(s.localMac,true),gatewayArp()}) {
        s.receive(packet);
        s.receive(packet,true);
    }
    assert(ap.outbound==sent && !ap.asleep && ap.dozeFrames==1 && r.pull({s.io.active},false)==Pull::Stop);
    assert(r.cancelVisit(next));
    s.tick();
    assert(hw.recalled && r.returnedVisit(next,hw.tuned));
    s.tick();
    assert(hw.lastClosed==next && !ap.asleep && ap.wakeFrames==1 && r.pull({s.io.active},false)==Pull::All);
    s.sleep();
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
}

// Complete the handshake before link-up. Rekey immediately if scanning still awaits departure at home.
template<class Backend> void rotationBeforeDeparture() {
#ifdef WA_SCAN_SLICES
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    const auto linked=timer;
    const auto before=ap.searches;
    s.requestScan({1,161});
    s.tick();
    s.transmit(requestDhcp(s.net,1));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==dhcp(s.net.cached.bytes,2));
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    for (unsigned i=0;i<10 && ap.reply.empty();++i) s.tick();
    assert(ap.reply.size()==99 && ap.groups==1 && timer<linked+200000000);
    assert(s.scanStatus.size()==1 && s.scanStatus.back()==0xe00002ebu);
    ap.accept(true);
    s.tick(3);
    ap.validate();
    assert(ap.groups==2 && ap.pairs==1 && linkUp);
    timer+=200000000;
    s.tick();
    assert(ap.searches==before && !ap.wakeFrames && !ap.dozeFrames);
    s.transmit(requestDhcp(s.net,3));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==dhcp(s.net.cached.bytes,5));
    s.requestScan({1});
    s.tick(40);
    assert(ap.searches==before+1 && ap.wakeFrames==1 && s.scanStatus.size()==2 && !s.scanStatus.back());
    s.sleep();
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
#endif
}

// Use dialog IDs observed at the AP. Check handshake, both BA directions, inter-slice traffic and GTK in order.
template<class Backend,class Report> void protectedAggregation(Report report) {
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    for (uint8_t home:{1,161}) {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=home;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
#ifdef WA_HE80
        ap.advertisedHt=ap.acceptedHt=home>14 ? he80(home,155,27) : he40_2g(home,19);
#elif defined(WA_VHT80)
        ap.advertisedHt=ap.acceptedHt=home>14 ? vht80(home,155) : ht20(home);
#else
        ap.advertisedHt=ap.acceptedHt=ht20(home);
#endif
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        assert(ap.requestedHt && ap.requestedQos && ap.actions.empty());
#ifdef WA_HE80
        assert(ap.requestedHe && ap.requestedVht==(home>14) &&
               ap.requestedWidth==(home>14 ? 80 : 40) && ap.requestedStreams==2);
        assert(s.e.menu.phy.he() && s.e.menu.phy.vht()==(home>14) &&
               s.e.menu.phy.operating()==ChannelSpec(home>14 ? 5 : 2,home,home>14 ? 155 : 3,home>14 ? 80 : 40));
        assert(s.e.menu.phy.streams==2);
#elif defined(WA_VHT80)
        assert(!ap.requestedHe && ap.requestedVht==(home>14) &&
               ap.requestedWidth==(home>14 ? 80 : 40) && ap.requestedStreams==2);
        assert(s.e.menu.phy.operating()==ChannelSpec(home>14 ? 5 : 2,home,home>14 ? 155 : 3,home>14 ? 80 : 40));
        assert(s.e.menu.phy.streams==2);
#endif
        s.transmit(requestDhcp(s.net,1));
        s.receive(gatewayReply(ap));
        s.transmit(requestDhcp(s.net,3));
        s.receive(gatewayReply(ap));
        assert(s.bsd.last==dhcp(s.localMac,5) && ap.actions.empty());
        std::vector<Bytes> frames,received;
        ap.capture=&frames;
        s.bsd.capture=&received;
        auto up=[&](unsigned label) { s.queuePacket(numberedEcho(s.localMac,uint16_t(label))); };
        auto check=[&](unsigned index,unsigned label) {
            const auto &v=frames.at(index);
            auto packet=numberedEcho(s.localMac,uint16_t(label));
            assert(v.size()==packet.size()+20 && v[0]==0x88 && v[1]==0x41 && v[24]==0 &&
                   (unsigned(v[23]<<4|v[22]>>4)==index) &&
                   !memcmp(v.data()+32,packet.data()+12,packet.size()-12));
        };
        up(1);
        s.tick(4);
        check(0,1);
        assert(ap.actions.size()==1 && ap.actions[0][25]==0 && ap.actions[0][26]);
        const auto dialog=ap.actions[0][26];
        // Use current PTK while the reply waits. Verify AP bytes without predicting driver sequence.
        std::vector<Bytes> singles;
        ap.capture=&singles;
        s.holdNext();
        up(201);
        s.tick(3);
        auto echo=numberedEcho(s.localMac,201);
        assert(singles.size()==1 && singles[0].size()==echo.size()+18 && !ap.lastAggregate);
        assert(singles[0][0]==8 && singles[0][1]==0x41 &&
               !memcmp(singles[0].data()+30,echo.data()+12,echo.size()-12));
        ap.capture=&frames;
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,dialog,32,0));
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,79,64,100));
        s.tick(4);
        assert(ap.actions.size()==2 && ap.actions[1][25]==1 && ap.actions[1][26]==79 &&
               !ap.actions[1][27] && !ap.actions[1][28] && ap.actions[1][30]==16);
        s.receipt(true);
        s.tick(2);
        s.holdNext();
        up(2);
        s.tick(2);
        check(1,2);
        assert(ap.lastAggregate);
        const auto searches=ap.searches, wakes=ap.wakeFrames;
        timer+=250000000;
        s.requestScan({1,6,11,161});
        s.tick(4);
        assert(ap.searches==searches && s.scanStatus.empty());
        s.receipt(true);
        // Span a scan return with system packets independent of slice count and queue depth.
        for (unsigned i=3;i<=150;++i) s.submitPacket(numberedEcho(s.localMac,uint16_t(i)));
        for (unsigned i=0;i<500 && (s.scanStatus.empty() || frames.size()<150);++i) s.tick();
        assert(s.scanStatus.size()==1 && !s.scanStatus[0] && ap.wakeFrames>wakes &&
               !ap.asleep && frames.size()==150 && ap.actions.size()==2 && linkUp);
        for (unsigned i=2;i<150;++i) check(i,i+1);
        auto down=[&](unsigned payload) {
            auto p=ipv4(s.localMac,true,false,17,payload+8);
            put16(p.data()+34,50001);
            put16(p.data()+36,50002);
            put16(p.data()+38,uint16_t(payload+8));
            return p;
        };
        auto a=down(1448),b=down(1472);
        s.injectAggregate(numbered(ap.address,b,0,101,true),102);
        s.tick();
        assert(received.empty());
        s.observe();
        assert(s.metrics.link.rxWindow==1 && !s.metrics.link.rxAmpdu);
        ap_rotate();
        ap.submit(s,ap.message(true),true);
        ap.accept(true);
        s.tick();
        ap.validate();
        assert(ap.pairs==1 && ap.groups==2 && received.empty());
        s.injectFrame(numbered(ap.address,a,0,100,true),0,101);
        s.tick(2);
        assert(received.size()==2 && received[0]==a && received[1]==b);
        s.injectAggregate(numbered(ap.address,b,0,101,true),102);
        up(151);
        s.tick(4);
        check(150,151);
        assert(received.size()==2 && ap.lastAggregate && ap.actions.size()==2 && linkUp);
        s.e.observe();
        const auto &now=s.metrics.link;
        assert(now.txQos==151 && now.txEligible==150 && now.rxQos==2 && now.rxWindow==2);
#ifdef WA_HE80
        assert(now.rxDetails==1 && now.rxAmpdu==1 && now.rxDiscarded==1 && !now.rxHt20);
        assert(now.phyMode==3u && now.widthMHz==(home>14 ? 80u : 40u) &&
               now.centerChannel==(home>14 ? 155u : 3u) && now.streams==2 && now.htMcs2==255);
        assert(now.heRxMcs==0xfffa && now.heTxMcs==0xfffa && now.bssColor==(home>14 ? 27u : 19u));
        assert(now.rxHe==1u && !now.rxVht && now.rxWide80==(home>14 ? 1u : 0u) &&
               now.rxWide40==(home>14 ? 0u : 1u) && now.rxTwoStream==1 &&
               now.txBudget>0);
#elif defined(WA_VHT80)
        assert(now.rxDetails==1 && now.rxAmpdu==1 && now.rxDiscarded==1 && !now.rxHt20);
        assert(now.phyMode==(home>14 ? 2u : 1u) && now.widthMHz==(home>14 ? 80u : 40u) &&
               now.centerChannel==(home>14 ? 155u : 3u) && now.streams==2 && now.htMcs2==255);
        assert(now.rxVht==(home>14 ? 1u : 0u) && now.rxWide80==(home>14 ? 1u : 0u) &&
               now.rxWide40==(home>14 ? 0u : 1u) && now.rxTwoStream==1);
#else
        assert(now.rxDetails==1 && now.rxAmpdu==1 && now.rxHt20==1 && now.rxDiscarded==1);
#endif
        report(s,home);
        ap.capture=s.bsd.capture=nullptr;
        s.sleep();
    }
    puts("Dual-band WPA2 drained pending TX before scanning, then passed 151 ordered packets, GTK change and 1448/1472-byte out-of-order RX");
#else
    (void)report;
#endif
}

// Encrypted RX BA expiry under backpressure on two TIDs.
// 1) While TID 0 retires, TID 6 expiry triggers a synchronous command exposing a higher TID 0 PN on the shared ring.
//    Do not advance replay PN prematurely and discard the buffered tail.
// 2) As slots free up, drain Retiring before polling fresh higher-PN frames. Preserve order and all packets.
template<class Backend> void retiringReplayProtection() {
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    auto box=std::make_unique<Desktop<Backend>>(Backend::defaults(),BlockAckPolicy{BlockAckPolicy::Disabled,BlockAckPolicy::Host});
    auto &d=*box;
    auto &ap=d.access;
    auto &hw=static_cast<Coordinator &>(*d.machine);
    hw.mode=StationMode::Ht20;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    uint8_t secret[32], pmk[32];
    wa_random(secret);
    for (auto &x : secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,32,name,4,pmk));
    auto req=commandFor(ap.address,secret,32);
    d.associate(req);
    erase(req.data(),req.size());
    d.run(12);
    assert(d.ui.pending() && !d.link && d.ui.aid==32);
    ap.start(pmk);
    d.announce();
    ap.submit(d,ap.message(false));
    ap.accept(false);
    d.step();
    ap.submit(d,ap.message(false));
    ap.accept(false);
    d.step();
    assert(d.link && d.ui.trace.authorized && ap.pairs==1 && ap.groups==1);
    ap.validate();

    auto stream0=std::make_unique<RxStream>();
    auto stream6=std::make_unique<RxStream>();
    assert(hw.reserveRx({d.link,{Interface::Station,0,0}},8,*stream0));
    assert(hw.reserveRx({d.link,{Interface::Station,0,6}},8,*stream6));
    auto taggedDown=[&](uint8_t tag) {
        auto p=echo(d.localMac,true);
        p.back()^=tag;
        return p;
    };
    auto popOne=[&](std::vector<Bytes> &out) {
        const auto *pkt=d.worker.incoming.peek();
        assert(pkt);
        out.emplace_back(pkt->bytes,pkt->bytes+pkt->size);
        d.worker.incoming.pop();
    };
    const auto filler=echo(d.localMac,true);

    // A. Higher PN arrives on TID 0 during its retirement and synchronous TID 6 teardown.
    d.injectFrame(blockAction(ap.address,d.localMac,0,0,41,8,100,10));
    d.step(1000);
    d.injectFrame(blockAction(ap.address,d.localMac,0,6,42,8,200,25));
    d.step(1000);
    assert(stream0->bound() && stream6->bound());
    const auto p1=taggedDown(0x31), p2=taggedDown(0x32), pJump=taggedDown(0x33), pFresh=taggedDown(0x34);
    d.injectFrame(numbered(ap.address,p1,0,101,true),0,101);
    d.injectFrame(numbered(ap.address,p2,0,102,true),0,102);
    d.step(1000);
    assert(d.worker.incoming.size()==0 && d.incoming==0);
    while (d.worker.incoming.available())
        assert(d.worker.incoming.put(d.link,filler.data(),unsigned(filler.size())));
    d.worker.published=0;
    d.now+=11000;
    assert(hw.update(d.now));
    assert(stream0->bound() && stream6->bound() && !d.worker.incoming.available());
    // Inject PN 110 on the shared ring (MT7922 RX4 or SoftwareRadio pollOnAgreement), then expire TID 6.
    d.radio.injectBurst(numbered(ap.address,pJump,0,103,true),110);
    d.radio.pollOnAgreement();
    d.now+=15000;
    assert(hw.update(d.now));
    assert(!stream6->bound() && stream0->bound() && !d.worker.incoming.available());
    std::vector<Bytes> drainedA;
    for (unsigned step=0;step<2;++step) {
        popOne(drainedA);
        d.now+=1000;
        assert(hw.update(d.now));
        assert(stream0->bound()==(step==0));
    }
    while (d.worker.incoming.size()) popOne(drainedA);
    assert(drainedA.size()==50 && drainedA[48]==p1 && drainedA[49]==p2);
    d.worker.published=d.link;
    d.step(1000);
    d.injectFrame(numbered(ap.address,pFresh,0,104,true),0,111);
    d.step(1000);
    assert(d.payload==pFresh);

    // B. Encrypted frames wait in the normal ring during TID 0 retirement. Drain the tail first, then deliver new frames in order.
    d.injectFrame(blockAction(ap.address,d.localMac,0,0,43,8,200,10));
    d.step(1000);
    assert(stream0->bound());
    const auto pA=taggedDown(0x41), pB=taggedDown(0x42), pC=taggedDown(0x43);
    d.injectFrame(numbered(ap.address,pA,0,201,true),0,201);
    d.injectFrame(numbered(ap.address,pB,0,202,true),0,202);
    d.step(1000);
    while (d.worker.incoming.available())
        assert(d.worker.incoming.put(d.link,filler.data(),unsigned(filler.size())));
    d.worker.published=0;
    d.now+=11000;
    assert(hw.update(d.now));
    assert(stream0->bound() && !d.worker.incoming.available());
    d.injectFrame(numbered(ap.address,pC,0,203,true),0,203);
    std::vector<Bytes> drainedB;
    for (unsigned step=0;step<3;++step) {
        popOne(drainedB);
        d.now+=1000;
        assert(hw.update(d.now));
        assert(stream0->bound()==(step==0));
    }
    while (d.worker.incoming.size()) popOne(drainedB);
    assert(drainedB.size()==51 && drainedB[48]==pA && drainedB[49]==pB && drainedB[50]==pC);
    d.worker.published=d.link;
    d.step(1000);
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("WPA2 RX BA retirement on two TIDs prevented PN races during synchronous firmware commands and delivered in order without loss after backpressure");
#endif
}

template<class Backend> void widebandScenarios([[maybe_unused]] unsigned singleStreamDepth) {
    // Allocate ten hosts one at a time. Each has device, firmware and pool. Avoid a single large ASan stack frame.
#ifdef WA_VHT80
    // 1. Negotiate 80 MHz with a single-stream 5 GHz VHT80 AP. Report exactly one stream.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=vht80(161,155,0xfffe,0xfffe);
        // Check Tahoe SystemChannels width flags against regional permissions.
        SystemChannels sys{};
        describe(sys,s.region);
        for (unsigned i=0;i<sys.count;++i) {
            assert(sys.wide40[i]==s.region.supportsWidth(sys.primary[i],40));
            assert(sys.wide80[i]==s.region.supportsWidth(sys.primary[i],80));
            if (sys.primary[i]==161) assert(sys.wide40[i] && sys.wide80[i]);
            if (sys.primary[i]==1) assert(sys.wide40[i] && !sys.wide80[i]);
            if (sys.primary[i]==165 || sys.primary[i]==52) assert(!sys.wide40[i] && !sys.wide80[i]);
        }
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==2 && link.widthMHz==80 && link.centerChannel==155 &&
               link.streams==1 && link.vhtRxMcs==0xfffe && link.vhtTxMcs==0xfffe);
        assert(s.e.menu.phy.streams==1 && s.e.menu.phy.operating()==ChannelSpec(5,161,155,80));
        s.sleep();
    }
    // 2. VHT80 beacon, HT40-only association response. Fall back to HT40 2SS and restore 40 MHz after scanning.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=vht80(161,155);
        ap.acceptedHt=ht20(161);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==1 && link.widthMHz==40 && link.centerChannel==159 && link.streams==2);
        assert(s.e.menu.phy.operating()==ChannelSpec(5,161,159,40) && s.e.menu.phy.streams==2);
        timer+=250000000;
        const auto wakes=ap.wakeFrames;
        s.requestScan({1,161});
        for (unsigned i=0;i<200 && s.scanStatus.empty();++i) s.tick();
        assert(s.scanStatus.size()==1 && !s.scanStatus[0] && ap.wakeFrames>wakes && linkUp);
        assert(s.e.menu.phy.operating()==ChannelSpec(5,161,159,40) && s.e.menu.phy.streams==2);
        s.transmit(requestDhcp(s.net,1));
        s.receive(gatewayReply(ap));
        s.transmit(arp(s.localMac,false));
        s.receive(gatewayReply(ap));
        std::vector<Bytes> sent;
        ap.capture=&sent;
        auto pkt=numberedEcho(s.localMac,1);
        s.queuePacket(pkt);
        s.tick(4);
        assert(sent.size()==1 && sent[0][0]==0x88 && sent[0][1]==0x41 && sent[0].size()==pkt.size()+20);
        ap.capture=nullptr;
        s.sleep();
    }
    // 3. Ht20 mode on a VHT80 2SS AP limits operation to one stream at 20 MHz. Omit VHT capabilities.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        s.io.runtime->mode=StationMode::Ht20;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=vht80(161,155);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.observe();
        const auto &link=s.metrics.link;
        assert(!ap.requestedVht && ap.requestedWidth==20 && ap.requestedStreams==1);
        assert(link.phyMode==1 && link.widthMHz==20 && link.centerChannel==161 &&
               link.streams==1 && !link.htMcs2);
        s.sleep();
    }
    // 4. Accept misadvertised all-zero VHT basic_mcs_set (0x0000) as Linux does in lenient mode. Keep VHT80 2SS.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=vht80(161,155,0xfffa,0xfffa,0x338001b0,0x0000);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==2 && link.widthMHz==80 && link.centerChannel==155 &&
               link.streams==2 && link.vhtRxMcs==0xfffa && link.vhtTxMcs==0xfffa);
        s.sleep();
    }
    // 5. Asymmetric VHT80, both directions. Incoming aggregate streams correspond to AP TX (local RX), independent of AP RX.
    for (const bool apTxTwo : {true, false}) {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        const uint16_t peerRx = apTxTwo ? 0xfffe : 0xfffa;
        const uint16_t peerTx = apTxTwo ? 0xfffa : 0xfffe;
        ap.advertisedHt=ap.acceptedHt=vht80(161,155,peerRx,peerTx);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,81,64,100));
        s.tick(4);
        const auto delivered=s.bsd.delivered;
        s.injectAggregate(numbered(ap.address,echo(s.localMac,true),0,100,true),101);
        s.tick(2);
        assert(s.bsd.delivered==delivered+1);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==2 && link.widthMHz==80 && link.centerChannel==155 &&
               link.vhtTxMcs==peerRx && link.vhtRxMcs==peerTx &&
               link.rxVht==1 && link.rxWide80==1 && link.rxTwoStream==unsigned(apTxTwo));
        s.sleep();
    }
#ifdef WA_HE80
    // 6. A 5 GHz HE80 AP with trailing PPE padding and all-zero basic_mcs_set negotiates HE80 2SS and BSS Color.
    // Clip HE RX ADDBA windows 128/256 to 64, reorder normally and reject 257 with status 38.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=he80(161,155,27,0xfffa,0xfffa,4,1023,0x0000,4);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        assert(ap.requestedHe && ap.requestedVht && ap.requestedWidth==80 && ap.requestedStreams==2);
        auto checkRxClamped=[&](uint8_t dialog,unsigned reqWidth,uint16_t head,uint64_t pnBase) {
            const auto beforeActions=ap.actions.size();
            s.injectFrame(blockAction(ap.address,s.localMac,0,0,dialog,reqWidth,head));
            s.tick(4);
            assert(ap.actions.size()==beforeActions+1);
            const auto &resp=ap.actions.back();
            assert(resp.size()==33 && resp[25]==1 && resp[26]==dialog &&
                   !resp[27] && !resp[28] && resp[29]==2 && resp[30]==16);
            auto first=echo(s.localMac,true), second=first;
            second.back()^=1;
            const auto delivered=s.bsd.delivered;
            s.injectAggregate(numbered(ap.address,second,0,uint16_t(head+1),true),pnBase+1);
            s.tick(2);
            assert(s.bsd.delivered==delivered);
            s.injectAggregate(numbered(ap.address,first,0,head,true),pnBase);
            s.tick(2);
            assert(s.bsd.delivered==delivered+2 && s.bsd.last==second);
        };
        checkRxClamped(83,128,100,101);
        checkRxClamped(84,256,200,201);
        // 257 exceeds the HE maximum and requires status 38.
        const auto beforeBad=ap.actions.size();
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,85,257,300));
        s.tick(4);
        assert(ap.actions.size()==beforeBad+1);
        const auto &badResp=ap.actions.back();
        assert(badResp.size()==33 && badResp[25]==1 && badResp[26]==85 &&
               badResp[27]==38 && !badResp[28] && badResp[29]==2 && !badResp[30]);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==3 && link.widthMHz==80 && link.centerChannel==155 && link.streams==2 &&
               link.heRxMcs==0xfffa && link.heTxMcs==0xfffa && link.bssColor==27 &&
               link.rxHe==4 && !link.rxVht && link.rxWide80==4 && link.rxTwoStream==4 &&
               link.rxGranted==2 && link.rxRefused==1);
        s.sleep();
    }
    // 7. HE80 beacon, VHT80-only association response. Fall back to VHT80 2SS and reject non-HE width 65.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=he80(161,155,27);
        ap.acceptedHt=vht80(161,155);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        assert(ap.requestedHe && ap.requestedVht);
        // Non-HE links must still reject a 65-frame window.
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,82,65,100));
        s.tick(4);
        assert(ap.actions.size()==1 && ap.actions[0][25]==1 && ap.actions[0][26]==82 &&
               ap.actions[0][27]==38 && !ap.actions[0][28] && !ap.actions[0][30]);
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,84,64,100));
        s.tick(4);
        assert(ap.actions.size()==2 && ap.actions[1][25]==1 && ap.actions[1][26]==84 &&
               !ap.actions[1][27] && ap.actions[1][30]==16);
        const auto delivered=s.bsd.delivered;
        s.injectAggregate(numbered(ap.address,echo(s.localMac,true),0,100,true),101);
        s.tick(2);
        assert(s.bsd.delivered==delivered+1);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==2 && link.widthMHz==80 && link.centerChannel==155 && link.streams==2 &&
               !link.bssColor && !link.rxHe && link.rxVht==1 && link.rxWide80==1 && link.rxTwoStream==1 &&
               link.rxGranted==1 && link.rxRefused==1);
        s.sleep();
    }
    // 8. Negotiate HE40 2SS on 2.4 GHz without VHT, retain BSS Color and restore 40 MHz after scan.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=1;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=he40_2g(1,19);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        assert(ap.requestedHe && !ap.requestedVht && ap.requestedWidth==40 && ap.requestedStreams==2);
        assert(s.e.menu.phy.he() && !s.e.menu.phy.vht() &&
               s.e.menu.phy.operating()==ChannelSpec(2,1,3,40));
        timer+=250000000;
        const auto wakes=ap.wakeFrames;
        s.requestScan({1,161});
        for (unsigned i=0;i<200 && s.scanStatus.empty();++i) s.tick();
        assert(s.scanStatus.size()==1 && !s.scanStatus[0] && ap.wakeFrames>wakes && linkUp);
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,85,64,100));
        s.tick(4);
        const auto delivered=s.bsd.delivered;
        s.injectAggregate(numbered(ap.address,echo(s.localMac,true),0,100,true),101);
        s.tick(2);
        assert(s.bsd.delivered==delivered+1);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==3 && link.widthMHz==40 && link.centerChannel==3 && link.streams==2 &&
               link.bssColor==19 && link.rxHe==1 && !link.rxVht && link.rxWide40==1 && link.rxTwoStream==1);
        s.sleep();
    }
    // 9. Unsupported nonzero basic_mcs_set (3SS, 0xffea) skips HE at beacon or falls back to VHT80 if raised in response.
    for (const bool beaconRequires3 : {true, false}) {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        const auto he3=he80(161,155,27,0xffea,0xffea,4,1023,0xffea);
        ap.advertisedHt=beaconRequires3 ? he3 : he80(161,155,27);
        ap.acceptedHt=he3;
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        assert(ap.requestedHe==!beaconRequires3 && ap.requestedVht);
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==2 && link.widthMHz==80 && link.centerChannel==155 &&
               link.streams==2 && !link.bssColor);
        s.sleep();
    }
    // 10. Explicit BSS Color disable (0x80) with asymmetric HE80 (AP RX 1SS / TX 2SS).
    // Retain dual-stream downlink. Check only the current backend's actual TX credits.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=he80(161,155,0x80,0xfffe,0xfffa);
        uint8_t pass[32],pmk[32];
        wa_random(pass);
        for (auto &x:pass) x='A'+x%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(pass,24,name,4,pmk));
        s.beginJoin(ap.address,pass);
        s.handshake(pmk);
        erase(pass,sizeof pass);
        erase(pmk,sizeof pmk);
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,86,128,100));
        s.tick(4);
        const auto delivered=s.bsd.delivered;
        s.injectAggregate(numbered(ap.address,echo(s.localMac,true),0,100,true),101);
        s.tick(2);
        assert(s.bsd.delivered==delivered+1);
#ifdef WA_TX_BA
        s.queuePacket(numberedEcho(s.localMac,1));
        s.tick(4);
        assert(ap.actions.size()==2 && ap.actions[1][25]==0);
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,ap.actions[1][26],64,0));
        s.tick(4);
#endif
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.phyMode==3 && link.widthMHz==80 && link.centerChannel==155 && link.streams==2 &&
               link.heTxMcs==0xfffe && link.heRxMcs==0xfffa && !link.bssColor &&
               link.rxHe==1 && link.rxWide80==1 && link.rxTwoStream==1);
#ifdef WA_TX_BA
        assert(link.txBudget==singleStreamDepth);
#endif
        s.sleep();
    }
    puts("Cross-vendor HE80 passed PPE padding, zero and nonzero basic_mcs, 128/256 window clipping, disabled BSS Color, asymmetric streams, VHT fallback and 2.4 GHz HE40");
#endif
    puts("Cross-vendor wide channels passed 5 GHz single-stream VHT80, HT40 fallback and scan return, HT20 cap, zero basic_mcs, asymmetric dual-stream RX and system channel tables");
#endif
}

// Measure regular queue capacity by AP receipt. The independent test port sets its own admission limit.
struct FlightExpectations {
    unsigned base,voice,bestEffort,portCapacity,constrained,singleStream;
};
template<class Backend> void dynamicBudgetScenarios([[maybe_unused]] FlightExpectations depth) {
#if defined(WA_HE80) && defined(WA_TX_BA)
    {
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    auto &ap=s.access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    uint8_t pass[32],pmk[32];
    wa_random(pass);
    for (auto &x:pass) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(pass,24,name,4,pmk));
    s.beginJoin(ap.address,pass);
    s.handshake(pmk);
    erase(pass,sizeof pass);
    erase(pmk,sizeof pmk);
    auto &coord=static_cast<Coordinator &>(*s.io.runtime);

    auto submitClass=[&](const Bytes &packet,uint8_t tc) {
        Frame m{};
        assert(packet.size()>=14 && packet.size()<=sizeof m.buf);
        m.len=packet.size();
        m.trafficClass=tc;
        memcpy(m.buf,packet.data(),m.len);
        s.bsd.submit(m);
    };
    auto measureFlight=[&](unsigned expected,uint8_t tc=0) {
        if (!tc) {
            s.observe();
            assert(s.metrics.link.txBudget==expected);
        }
        std::vector<Bytes> seen;
        ap.capture=&seen;
        s.holdData(tc!=0);
        for (unsigned i=0;i<expected+12;++i) submitClass(numberedEcho(s.localMac,uint16_t(i+1)),tc);
        for (unsigned i=0;i<8;++i) s.tick();
        assert(seen.size()==expected);
        s.resumeData(expected);
        for (unsigned i=0;i<32 && seen.size()<expected+12;++i) s.tick();
        assert(seen.size()==expected+12);
        ap.capture=nullptr;
    };

    // Enable TX BA only on VO (TID 6). Preserve BE (TID 0) credits.
    s.observe();
    assert(s.metrics.link.txBudget==depth.base);
    submitClass(numberedEcho(s.localMac,1),3);
    s.bsd.service();
    s.tick(4);
    assert(ap.actions.size()==1 && ap.actions[0][25]==0 && ((ap.actions[0][27]>>2)&15)==6);
    s.injectFrame(blockAction(ap.address,s.localMac,1,6,ap.actions[0][26],64,0));
    s.tick(4);
    s.observe();
    assert(s.metrics.link.txBa==(1u<<6) && s.metrics.link.txBudget==depth.base);
    // Leave BE ADDBA pending and measure both queues separately.
    s.queuePacket(numberedEcho(s.localMac,2));
    s.tick(4);
    assert(ap.actions.size()==2 && ap.actions[1][25]==0 && ((ap.actions[1][27]>>2)&15)==0);
    measureFlight(depth.base,0);
    measureFlight(depth.voice,3);

    // Measure again after successful BE ADDBA.
    s.injectFrame(blockAction(ap.address,s.localMac,1,0,ap.actions[1][26],64,0));
    s.tick(4);
    measureFlight(depth.bestEffort,0);

    // Concurrent direct peers have independent credits.
    {
        VirtualVisit directPort;
        directPort.capacity=depth.portCapacity;
        directPort.supported=directPort.tuned=ChannelSpec(5,161,155,80);
        const Flow peer{27,{Interface::Direct,1,0}};
        assert(coord.attach(peer,directPort.tuned,directPort));
        const uint8_t payload[2]={1,0};
        for (unsigned i=0;i<depth.portCapacity;++i) assert(coord.send(peer,timer/1000,payload,2)==Offer::Queued);
        assert(coord.send(peer,timer/1000,payload,2)==Offer::Busy && directPort.sent.size()==depth.portCapacity);
        for (const auto &t:directPort.sent) assert(coord.finish(t,TxResult::Confirmed));
        assert(coord.detach(peer));
    }

    // Limit over-the-air aggregation to 16. Fixed-queue backends can keep their host credits.
    s.limitAggregation(16);
    measureFlight(depth.constrained,0);
    s.limitAggregation(0);
    measureFlight(depth.bestEffort,0);

    // Explicit disconnect restores device defaults.
    s.request([&]{ assert(!s.e.leave(false)); });
    s.tick(8);
    s.observe();
    assert(!linkUp && s.metrics.link.txBudget==depth.base);
    s.sleep();
    }

    // Observe device credit changes with asymmetric HE80 (AP RX 1SS / TX 2SS).
    {
        PersonalTask<Backend> asym;
        auto &aap=asym.access;
        aap.channel=161;
        aap.advertisedQos=aap.acceptedQos=wmmParams();
        aap.advertisedHt=aap.acceptedHt=he80(161,155,0x80,0xfffe,0xfffa);
        uint8_t p2[32],k2[32];
        wa_random(p2);
        for (auto &x:p2) x='A'+x%26;
        const uint8_t n2[]={'t','e','s','t'};
        assert(!wa_pmk(p2,24,n2,4,k2));
        asym.beginJoin(aap.address,p2);
        asym.handshake(k2);
        erase(p2,sizeof p2);
        erase(k2,sizeof k2);
        asym.queuePacket(numberedEcho(asym.localMac,1));
        asym.tick(4);
        assert(aap.actions.size()==1 && aap.actions[0][25]==0);
        asym.injectFrame(blockAction(aap.address,asym.localMac,1,0,aap.actions[0][26],64,0));
        asym.tick(4);
        asym.observe();
        assert(asym.metrics.link.txBudget==depth.singleStream && !asym.metrics.link.bssColor);
        std::vector<Bytes> seen;
        aap.capture=&seen;
        asym.holdData();
        const unsigned total=depth.singleStream+12;
        for (unsigned i=0;i<total;++i) asym.submitPacket(numberedEcho(asym.localMac,uint16_t(i+1)));
        for (unsigned i=0;i<8;++i) asym.tick();
        assert(seen.size()==depth.singleStream);
        asym.resumeData(depth.singleStream);
        for (unsigned i=0;i<32 && seen.size()<total;++i) asym.tick();
        assert(seen.size()==total);
        aap.capture=nullptr;
        asym.sleep();
    }
    printf("In-flight backpressure passed, initial %u, VO %u, BE %u, simulated port %u, coexistence %u, single stream %u\n",
           depth.base,depth.voice,depth.bestEffort,depth.portCapacity,depth.constrained,depth.singleStream);
#endif
}

// Cross-vendor recovery and AWDL coexistence on HE80 2SS with TX/RX BA. Check full-load drain before departure,
// RX reordering across visits, short BA expiry flush, minimum home service between slices, separate direct credits, staged and QoS GTK retries,
// peer changes, wrong-width resets, 25G332 wake reconnect (49/55, scan 201, address selection/cache, DHCP) and device loss under load.
template<class Backend> void heCoexistenceAndRecovery([[maybe_unused]] FlightExpectations depth) {
#if defined(WA_HE80) && defined(WA_TX_BA) && defined(WA_RX_BA)
    constexpr ChannelSpec wideHome{5,161,155,80};
    const unsigned directLimit=depth.portCapacity;
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));

    auto setupHe80=[&](PersonalTask<Backend> &s,uint16_t rxHead=100,unsigned rxTimeout=0,
                       bool useCache=false,const uint8_t *customMac=nullptr,const uint8_t *targetBssid=nullptr) {
        auto &ap=s.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
        ap.actions.clear();
        auto req=commandFor(targetBssid ? targetBssid : ap.address,secret,24);
        if (useCache) s.request([&]{ assert(!s.joinFromCache(req)); });
        else if (customMac) s.request([&]{ assert(!s.requestJoin(req,customMac)); });
        else s.request([&]{ assert(!s.requestJoin(req)); });
        erase(req.data(),req.size());
        s.handshake(pmk);
        // 1. Establish BE TX BA with 64 frames.
        ap.report=WirelessAp::He80Mid;
        s.queuePacket(numberedEcho(s.localMac,1));
        s.tick(4);
        ap.report=WirelessAp::NoSample;
        s.request([&] {
            uint32_t rate[6]{},idx[2]{},vht[5]{};
            assert(!s.e.txQuery(8,rate,24) && rate[2]==1134);
            assert(!s.e.txQuery(57,idx,8) && idx[1]==11);
            assert(!s.e.txQuery(55,idx,8) && idx[1]==1600);
            assert(s.e.txQuery(195,vht,20)==kIOReturnUnsupported);
        });
        assert(ap.actions.size()==1 && ap.actions[0][25]==0 && ((ap.actions[0][27]>>2)&15)==0);
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,ap.actions[0][26],64,0));
        s.tick(4);
        // 2. Establish BE RX BA (HE 128 clipped to 64, optional nonzero idle timeout).
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,81,128,rxHead,rxTimeout));
        s.tick(4);
        s.observe();
        const auto &link=s.metrics.link;
        const unsigned expectedBudget=s.description().enabled.streams>=2 ? depth.bestEffort : depth.singleStream;
        assert(link.phyMode==3 && link.widthMHz==80 && link.centerChannel==155 &&
               link.streams==s.description().enabled.streams && link.txBa==1 && link.rxBa==1 &&
               link.txBudget==expectedBudget);
    };

    auto verifyHeTraffic=[&](PersonalTask<Backend> &s,uint16_t &rxSeq,bool checkDhcp=false) {
        auto &ap=s.access;
        if (checkDhcp) {
            for (unsigned type:{1u,3u}) {
                s.transmit(requestDhcp(s.net,type));
                s.receive(gatewayReply(ap));
                assert(s.bsd.last==dhcp(s.net.cached.bytes,type==1 ? 2 : 5));
            }
            assert(s.io.engine.traffic.dhcpTx>=2 && s.io.engine.traffic.dhcpAck>=1);
        }
        // Check non-QoS priority ARP and encrypted QoS data round trips.
        s.transmit(arp(s.localMac,false));
        s.receive(gatewayReply(ap));
        assert(s.bsd.last==arp(s.localMac,true));
        const auto outBefore=ap.outbound;
        s.queuePacket(echo(s.localMac,false));
        s.tick(4);
        assert(ap.outbound==outBefore+1 && ap.last.size()==echo(s.localMac,false).size()+20 &&
               ap.last[0]==0x88 && ap.last[1]==0x41);
        const auto down=echo(s.localMac,true);
        const auto inBefore=s.bsd.delivered;
        s.injectAggregate(numbered(ap.address,down,0,rxSeq++,true),++ap.counter);
        s.tick(2);
        assert(s.bsd.delivered==inBefore+1 && s.bsd.last==down);
    };

#ifdef WA_AWDL
    for (const uint8_t target : {149,6}) {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        setupHe80(s);
        auto &ap=s.access;
        uint16_t sequence=100;
        verifyHeTraffic(s,sequence,true);
        // Wait for OS link publication. Check departure and return order via data and PM bits observed at the AP.
        const auto linked=timer;
        for (unsigned i=0;timer-linked<210000000;++i) { assert(i<300); s.tick(); }
        s.announce();
        s.tick();
        discovery_tests::Skywalk h(s.e);
        h.setup(s,true);
        const uint8_t peer[16]={161,target,target,0,0,0,0,0,target,target,target,0,0,0,0,0};
        h.advertise(s,true,peer);
        discovery_tests::appleSlots(s,h,{149,149,149,0,0,0,0,0,6,149,149,0,0,0,0,0});
        for (unsigned i=0;h.open;++i) { assert(i<80); s.tick(); }
        discovery_tests::Skywalk::Packet offer{h.ethernet(true)};
        auto *packet=&offer;
        const auto sent=ap.outbound;
        s.holdNext();
        s.queuePacket(echo(s.localMac,false));
        for (unsigned i=0;ap.outbound==sent;++i) { assert(i<24); s.tick(); }
        s.request([&]{ assert(h.offer(&packet,1)==1); });
        s.tick(4);
        assert(!ap.asleep && !ap.dozeFrames && ap.directFrames.empty());
        s.receipt(true);
        for (unsigned i=0;ap.directFrames.empty();++i) { assert(i<1400); s.tick(); }
        assert(ap.asleep && !ap.wakeFrames && ap.dozeFrames==1 && ap.directFrames.size()==1);
        assert(h.open && h.windows.back().channel==target && ap.directFrames.back().channel==target);
        h.check(ap.directFrames.back().bytes,false,true);
        // One radio input. Separate wrong-channel, infrastructure and direct RX queues.
        const auto rx=h.ethernet(false);
        const auto posted=s.bsd.delivered;
        s.injectAt(h.airData(rx),161);
        s.injectAt(h.airData(rx),target);
        s.queuePacket(echo(s.localMac,false));
        s.tick(3);
        assert(h.delivered==std::vector<Bytes>{rx} && s.bsd.delivered==posted);
        assert(ap.outbound==sent+1 && ap.asleep && offer.disposed && h.reports==std::vector<unsigned>{1});
        // Queued home GTK triggers early return. Wait for PM0 and full HE80 before replying.
        ap_rotate();
        ap.submit(s,ap.message(true),true);
        for (unsigned i=0;ap.reply.empty();++i) { assert(i<24); s.tick(); }
        assert(!ap.asleep && ap.wakeFrames==1 && !h.open && ap.reply.size()==99 && ap.groups==1);
        ap.accept(true);
        s.tick(6);
        ap.validate();
        assert(ap.groups==2 && ap.pairs==1 && ap.outbound==sent+2 && linkUp);
        // After rekey, queue home traffic if already in another direct slot. Deliver ARP only after actual return.
        if (ap.asleep) {
            const auto before=ap.outbound;
            s.queuePacket(arp(s.localMac,false));
            for (unsigned i=0;ap.outbound==before;++i) {
                assert(i<200);
                s.tick();
            }
            assert(!ap.asleep && ap.wakeFrames==ap.dozeFrames && ap.outbound==before+1);
            s.receive(gatewayReply(ap));
            assert(s.bsd.last==arp(s.localMac,true));
        }
        verifyHeTraffic(s,sequence,true);
        s.observe();
        assert(s.metrics.link.widthMHz==80 && s.metrics.link.centerChannel==155 &&
               s.metrics.link.txBa==1 && s.metrics.link.rxBa==1);
        s.sleep();
        assert(!h.online);
    }
    puts("HE80 on 161 with bidirectional aggregation passed direct visits to 149 and 6, drain, rekey on return, data and DHCP");
    {
        discovery_tests::DataManager manager;
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        setupHe80(s,100);
        manager.start(s,true);
        const auto before=s.bsd.delivered;
        const auto eth=manager.ethernet(false);
        s.injectAt(manager.airData(eth),161);
        s.tick();
        assert(s.bsd.delivered==before && manager.delivered==std::vector<Bytes>{eth});
        assert(manager.requestPeer(s,0) && manager.offer(s,1));
        for (unsigned i=0;i<60 && manager.done.empty();++i) s.tick();
        assert(manager.cached && manager.done==std::vector<uint64_t>{1});
        assert(s.access.directFrames.size()==1 && s.access.directFrames.front().channel==161);
        manager.check(s.access.directFrames.front().bytes);
        uint16_t sequence=100;
        verifyHeTraffic(s,sequence,true);
        assert(manager.requestPeer(s,2));
        s.tick(6);
        assert(!manager.cached);
        verifyHeTraffic(s,sequence,true);
        s.sleep();
        assert(!manager.online);
        puts("Same-channel direct unicast, setup and teardown stayed separate from encrypted HE80. Bidirectional aggregation and DHCP passed");
    }
    {
        discovery_tests::Observer manager;
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        setupHe80(s,100);
        auto &ap=s.access;
        manager.install(s,true);
        manager.activate(s);
        s.tick();
        assert(manager.open && !ap.broadcasts.empty() && ap.broadcasts[0].channel==161);
        assert(!memcmp(ap.broadcasts[0].bytes.data()+10,manager.mine.bytes,6));
        auto action=manager.neighbour(24);
        // Interleave same-channel announcements with encrypted traffic. Reject identical announcements on another channel.
        s.injectAt(action,149);
        s.injectAt(action,161);
        s.tick();
        assert(manager.heard.size()==1 && manager.heard[0]==action);
        // 16 slots from the 25G332 share sheet. Index 6 corresponds to AW24 and home 161.
        constexpr unsigned slots[]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
        for (unsigned i=0;i<16;++i) manager.slot(i,slots[i]);
        s.request([&]{ assert(!s.e.directRequest(true,129,manager.sequence)); });
        manager.elect(s,1);
        for (unsigned i=0;manager.windows.size()<2;++i) { assert(i<20); s.tick(); }
        const auto &follow=manager.windows[1];
        assert(follow.channel==161 && follow.number==24 && follow.state==3 &&
               follow.parent==manager.other && follow.root==manager.other);
        uint16_t rxSeq=100;
        verifyHeTraffic(s,rxSeq,true);
        ap_rotate();
        ap.submit(s,ap.message(true),true);
        for (unsigned i=0;i<24 && ap.reply.empty();++i) s.tick();
        ap.accept(true);
        s.tick(3);
        ap.validate();
        assert(ap.groups==2 && ap.pairs==1 && linkUp);
        verifyHeTraffic(s,rxSeq);
        manager.activate(s,false);
        s.tick(4);
        s.observe();
        assert(!manager.open && !ap.dozeFrames && !ap.wakeFrames && linkUp);
        assert(s.metrics.link.widthMHz==80 && s.metrics.link.centerChannel==155 &&
               s.metrics.link.txBa==1 && s.metrics.link.rxBa==1);
        for (const auto &v:ap.broadcasts) assert(v.channel==161 && !(v.bytes[1]&0x40));
        puts("Same-channel AWDL and encrypted HE80 with bidirectional aggregation passed DHCP, ARP, GTK rotation and data checks");
        s.sleep();
    }
#endif

    // 1. HE80, full TX BA drain, RX reordering across visits, direct isolation on 149 and queued scan awaiting return.
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        setupHe80(s,100);
        // Check 25G332 getWCL_EXTENDED_BSS_INFO Mbps rates, basic bits and HT/VHT/HE MCS sets against HE80 negotiation.
        uint8_t ext[0x214]{};
        describeExtendedBss(ext,s.e.menu.ap,s.e.menu.phy);
        const auto ext16=[&](unsigned off) { return uint16_t(ext[off] | (unsigned(ext[off+1])<<8)); };
        assert(ext16(4)==8 && ext[12]==6 && ext[16]==1 && ext[0xc0]==0xff && ext[0xc1]==0xff &&
               ext16(0xd0)==0xfffa && ext16(0xd8)==0xfffa);
        uint16_t rxSeq=102;
        auto &ap=s.access;
        auto &r=static_cast<Coordinator &>(*s.io.runtime);
        const unsigned staBudget=depth.bestEffort;
        assert(s.metrics.link.txBudget==staBudget);
        r.background={90000,30000};
        timer+=250000000;
        s.tick();

        VirtualVisit hw;
        hw.ap=&ap;
        hw.capacity=directLimit;
        hw.defer=true;
        hw.tuned=wideHome;
        hw.supported=149;
        const Flow p1{27,{Interface::Direct,1,0}}, p2{28,{Interface::Direct,1,0}}, sta{s.io.active};
        // Wide home requires 80 MHz binding. Reject 20 MHz.
        assert(!r.attach(p1,161,hw));
        assert(r.attach(p1,wideHome,hw));

        // Inject encrypted downlink 101 without 100 so RX BA holds it.
        const auto down101=echo(s.localMac,true);
        const auto deliveredBefore=s.bsd.delivered;
        s.observe();
        const auto dropsBefore=s.metrics.station.drops;
        s.injectAggregate(numbered(ap.address,down101,0,101,true),++ap.counter);
        s.tick();
        const auto receivedAt=timer;
        const auto reorderDeadline=receivedAt+100000000ull;
        assert(s.bsd.delivered==deliveredBefore);

        // Fill STA credits, hold completions and request 149. No PM1 or visit submission before drain.
        std::vector<Bytes> seen;
        ap.capture=&seen;
        s.holdData();
        for (unsigned i=0;i<staBudget;++i) s.submitPacket(numberedEcho(s.localMac,uint16_t(i+10)));
        // Advance based on AP frame count across queue depths, leaving time to depart before reorder timeout.
        for (unsigned i=0;seen.size()<staBudget && timer<reorderDeadline;++i) {
            assert(i<128);
            s.tick();
        }
        assert(seen.size()==staBudget);
        if (timer<receivedAt+40000000) timer=receivedAt+40000000;

        const auto id=r.requestVisit(visiting(p1,timer/1000),hw);
        assert(id);
        s.tick(3);
        assert(!ap.asleep && !hw.submitted && !ap.dozeFrames);

        // Return all pending completions. After drain, send PM1 then submit visit on 149 with 80 MHz home recorded.
        s.resumeData(staBudget);
        ap.capture=nullptr;
        s.tick();
        hw.drained();
        for (unsigned i=0;i<16 && !hw.submitted;++i) s.tick();
        assert(hw.submitted==1 && hw.work.home==wideHome && ap.asleep);

        // Once on 149, use separate direct credits. Queue the background scan without interrupting the visit.
        hw.tuned=149;
        const auto grantedAt=timer;
        assert(grantedAt<reorderDeadline && s.bsd.delivered==deliveredBefore);
        assert(r.readyVisit(id,149,timer/1000,timer/1000+80000));
        timer+=2000000;
        s.tick();
        const auto searchesBefore=ap.searches;
        const auto scanCountBefore=s.scanStatus.size();
        s.requestScan({1,161});
        s.tick();
        assert(!hw.recalls && ap.searches==searchesBefore);

        for (unsigned i=0;i<directLimit;++i) assert(direct(r,timer/1000,p1,id)==Offer::Queued);
        assert(direct(r,timer/1000,p1,id)==Offer::Busy && hw.sent.size()==directLimit);
        assert(r.pull(sta,false)==Pull::Stop);

        // Ensure reorder timeout falls inside the granted 80 ms. Neither deliver nor discard while away.
        if (timer<=reorderDeadline) timer=reorderDeadline+1000000;
        s.tick();
        s.observe();
        assert(timer>reorderDeadline && timer<grantedAt+80000000 && !hw.recalls);
        assert(s.bsd.delivered==deliveredBefore && s.metrics.station.drops==dropsBefore);

        // Return direct frames, restore home at 80 MHz, send PM0 then immediately deliver 101 intact.
        for (const auto &t:hw.sent) assert(r.finish(t,TxResult::Confirmed));
        assert(hw.receipts.size()==directLimit);
        assert(r.cancelVisit(id));
        s.tick();
        assert(hw.recalls==1 && hw.home(r));
        const auto returnedAt=timer; // Report return now. The next worker pass reports closed.
        for (unsigned i=0;i<16 && hw.closedCount<1;++i) s.tick();
        s.observe();
        assert(hw.lastClosed==id && !ap.asleep && s.bsd.delivered==deliveredBefore+1 &&
               s.bsd.last==down101 && s.metrics.station.drops==dropsBefore);
        assert(s.metrics.link.phyMode==3 && s.metrics.link.widthMHz==80 &&
               s.metrics.link.txBa==1 && s.metrics.link.rxBa==1 && s.metrics.link.txBudget==staBudget);

        // Scan may start immediately on visit return. Only departures after scan return observe the 30 ms service period.
        const auto scanLimit=timer+2000000000ull;
        uint64_t scanStartedAt=ap.searches>searchesBefore ? timer : 0;
        while (timer<scanLimit && s.scanStatus.size()==scanCountBefore) {
            s.tick();
            if (!scanStartedAt && ap.searches>searchesBefore) scanStartedAt=timer;
        }
        assert(scanStartedAt>=returnedAt && scanStartedAt<returnedAt+30000000ull);
        assert(s.scanStatus.size()==scanCountBefore+1 && !s.scanStatus.back());
        const auto freeLimit=timer+500000000ull;
        while (timer<freeLimit && !r.available()) s.tick();
        s.observe();
        assert(r.available() && s.metrics.link.widthMHz==80 && s.metrics.link.txBudget==staBudget && linkUp);

        // 2a. GTK arrives awaiting PM1. Withdraw departure and compensate with PM0 before rekeying.
        const auto submitsBefore=hw.submitted;
        const auto groupsBefore=ap.groups;
        hw.hold=true;
        const auto id2=r.requestVisit(visiting(p1,timer/1000),hw);
        assert(id2);
        s.tick(2);
        assert(ap.asleep && hw.submitted==submitsBefore);
        ap_rotate();
        ap.submit(s,ap.message(true),true);
        s.tick();
        assert(hw.recalled && ap.reply.empty());
        hw.confirm(r,true);
        for (unsigned i=0;i<24 && ap.reply.empty();++i) s.tick();
        assert(hw.submitted==submitsBefore && hw.lastClosed==id2 && !ap.asleep && ap.reply.size()==99);
        ap.accept(true);
        s.tick(4);
        assert(ap.groups==groupsBefore+1);
        ap.validate();
        const auto after2a=timer+500000000ull;
        while (timer<after2a && !r.available()) s.tick();
        s.observe();
        assert(r.available() && s.metrics.link.txBa==1 && s.metrics.link.rxBa==1 && s.metrics.link.txBudget==staBudget);

        // 2b. Late non-QoS GTK preempts Submitted on 149. Switch p1 -> p2 without leaking p1's late completions.
        const auto id3=r.requestVisit(visiting(p1,timer/1000),hw);
        assert(id3);
        for (unsigned i=0;i<10 && hw.submitted<submitsBefore+1;++i) s.tick();
        assert(hw.submitted==submitsBefore+1 && ap.asleep);
        hw.tuned=149;
        assert(r.readyVisit(id3,149,timer/1000,timer/1000+80000));
        timer+=2000000;
        s.tick();
        assert(direct(r,timer/1000,p1,id3)==Offer::Queued && hw.sent.size()==directLimit+1);
        const auto oldTicket=hw.sent.back();
        ap_rotate();
        ap.submit(s,ap.message(true),true);
        s.tick(3);
        assert(hw.recalls==2 && r.pull(p1,false,id3)==Pull::Stop && ap.reply.empty());
        assert(r.detach(p1) && hw.home(r));
        for (unsigned i=0;i<24 && ap.reply.empty();++i) s.tick();
        assert(hw.lastClosed==id3 && !ap.asleep && ap.reply.size()==99);
        ap.accept(true);
        s.tick(4);
        assert(ap.groups==groupsBefore+2);
        ap.validate();
        // Attach p2 immediately on return. Never attribute p1's completion to p2.
        VirtualVisit hw2;
        hw2.capacity=directLimit;
        hw2.tuned=hw2.supported=wideHome;
        assert(r.attach(p2,wideHome,hw2));
        assert(r.finish(oldTicket,TxResult::Confirmed) && !r.finish(oldTicket,TxResult::Confirmed));
        assert(hw2.receipts.empty());
        const uint8_t msg[2]={1,0};
        for (unsigned i=0;i<directLimit;++i) assert(r.send(p2,timer/1000,msg,2)==Offer::Queued);
        assert(r.send(p2,timer/1000,msg,2)==Offer::Busy);
        for (const auto &t:hw2.sent) assert(r.finish(t,TxResult::Confirmed));
        assert(hw2.receipts.size()==directLimit && r.detach(p2));
        verifyHeTraffic(s,rxSeq);

        // 2c. Step::Receive rejects encrypted QoS GTK on TID 0 via RX BA while away on 149. Keep PN unchanged.
        //     AP retries on return. Deliver through RX BA and rekey.
        const auto after2b=timer+500000000ull;
        while (timer<after2b && !r.available()) s.tick();
        assert(r.available());
        const Flow p3{30,{Interface::Direct,1,0}};
        assert(r.attach(p3,wideHome,hw));
        const auto id3c=r.requestVisit(visiting(p3,timer/1000),hw);
        assert(id3c);
        for (unsigned i=0;i<10 && hw.submitted<submitsBefore+2;++i) s.tick();
        assert(hw.submitted==submitsBefore+2);
        hw.tuned=149;
        assert(r.readyVisit(id3c,149,timer/1000,timer/1000+80000));
        timer+=2000000;
        s.tick();
        ap_rotate();
        uint8_t rawKey[1500];
        int keyEnc=0;
        const auto keyLen=ap_next(rawKey,&keyEnc);
        assert(keyLen>=99 && keyLen<=1500 && keyEnc);
        auto qosGtk=data(ap.address,ap.station.bytes,true,true,0);
        qosGtk[22]=uint8_t(rxSeq<<4);
        qosGtk[23]=uint8_t(rxSeq>>4);
        qosGtk.insert(qosGtk.end(),rawKey,rawKey+keyLen);
        const auto discardedBefore=s.metrics.link.rxDiscarded;
        s.injectAggregate(qosGtk,ap.counter+1);
        s.tick(2);
        s.observe();
        assert(ap.reply.empty() && s.metrics.link.rxDiscarded==discardedBefore+1);
        assert(r.cancelVisit(id3c));
        s.tick();
        assert(hw.home(r));
        for (unsigned i=0;i<16 && hw.lastClosed!=id3c;++i) s.tick();
        // AP retries QoS GTK with Retry and identical PN to verify rejection preserved the replay window.
        qosGtk[1]|=8;
        s.injectAggregate(qosGtk,++ap.counter);
        ++rxSeq;
        for (unsigned i=0;i<24 && ap.reply.empty();++i) s.tick();
        assert(ap.reply.size()==99);
        ap.accept(true);
        s.tick(4);
        assert(ap.groups==groupsBefore+3);
        ap.validate();
        assert(r.detach(p3));
        const auto after2c=timer+500000000ull;
        while (timer<after2c && !r.available()) s.tick();
        assert(r.available());

        // 2d. Short RX BA timeout of 50 TU (51.2 ms) precedes the 100 ms gap timeout.
        //     Establish short RX BA, buffer behind a gap and leave for 65 ms. On return drain before DELBA(39).
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,89,64,500,50));
        s.tick();
        s.observe();
        assert(s.metrics.link.rxBa==1);
        const auto shortBuf=echo(s.localMac,true);
        const auto inBeforeShort=s.bsd.delivered;
        const auto actionsBeforeShort=ap.actions.size();
        s.injectAggregate(numbered(ap.address,shortBuf,0,501,true),++ap.counter);
        s.tick();
        assert(s.bsd.delivered==inBeforeShort);
        const Flow p4{31,{Interface::Direct,1,0}};
        assert(r.attach(p4,wideHome,hw));
        const auto idShort=r.requestVisit(visiting(p4,timer/1000),hw);
        assert(idShort);
        for (unsigned i=0;i<10 && hw.submitted<submitsBefore+3;++i) s.tick();
        assert(hw.submitted==submitsBefore+3);
        hw.tuned=149;
        assert(r.readyVisit(idShort,149,timer/1000,timer/1000+80000));
        timer+=65000000; // Past BA timeout of 51.2 ms but short of 100 ms gap expiry.
        s.tick();
        assert(s.bsd.delivered==inBeforeShort && r.cancelVisit(idShort));
        s.tick();
        assert(hw.home(r));
        for (unsigned i=0;i<24 && hw.lastClosed!=idShort;++i) s.tick();
        s.tick(4);
        s.observe();
        assert(s.bsd.delivered==inBeforeShort+1 && s.bsd.last==shortBuf && !s.metrics.link.rxBa);
        assert(ap.actions.size()>actionsBeforeShort && ap.actions.back()[25]==2 && ap.actions.back()[28]==39);
        assert(r.detach(p4));
        const auto after2d=timer+500000000ull;
        while (timer<after2d && !r.available()) s.tick();
        assert(r.available());

        // 3. Returning at 20 MHz instead of 80 MHz triggers reset and restores HE80, BA and full credits.
        const auto bootsBefore=s.attempts;
        const Flow p5{32,{Interface::Direct,1,0}};
        assert(r.attach(p5,wideHome,hw));
        const auto id4=r.requestVisit(visiting(p5,timer/1000),hw);
        assert(id4);
        for (unsigned i=0;i<10 && hw.submitted<submitsBefore+4;++i) s.tick();
        assert(hw.submitted==submitsBefore+4);
        hw.tuned=149;
        assert(r.readyVisit(id4,149,timer/1000,timer/1000+80000));
        timer+=2000000;
        s.tick();
        const auto closedBefore=hw.closedCount;
        // Report 161 at 20 MHz despite negotiated 80 MHz {5,161,155,80}.
        assert(!r.returnedVisit(id4,ChannelSpec(161)));
        s.tick();
        assert(!s.io.runtime && !linkUp && !s.blocked && hw.closedCount==closedBefore+1);
        s.tick(2);
        assert(s.io.runtime && s.attempts==bootsBefore+1 && s.e.announced);
        setupHe80(s,200);
        rxSeq=200;
        verifyHeTraffic(s,rxSeq,true);

        // 4. Cancel sleep (WillNotSleep) preserving HE80, BA and full credits.
        //    Run three 25G332 wake cycles covering 49/55, scan 201, private/factory address switching, HE80/BA and DHCP.
        assert(!Endpoint::powerNotice(&s.e,nullptr,kIOMessageSystemWillNotSleep,nullptr,nullptr,0));
        s.tick();
        s.observe();
        assert(linkUp && s.metrics.link.phyMode==3 && s.metrics.link.widthMHz==80 &&
               s.metrics.link.txBa==1 && s.metrics.link.rxBa==1 && s.metrics.link.txBudget==staBudget);
        verifyHeTraffic(s,rxSeq);

        const uint8_t privateMac[6]={2,0x35,0x26,0x11,0x22,0x33};
        for (unsigned cycle=0;cycle<3;++cycle) {
            const auto fwBefore=s.e.menu.trace.firmwarePosts;
            const auto fwRecvBefore=s.e.menu.trace.firmwareReceived;
            const auto readyBefore=s.e.menu.trace.readyPosts;
            const auto replaysBefore=s.fwReplays;
            s.submitPacket(numberedEcho(s.localMac,uint16_t(300+cycle)));
            s.sleep();
            assert(!linkUp && !s.io.runtime && s.wclDeferred && !s.fwLoadedDeferred);
            // Clear pre-sleep cache. In 25G332 DEFER, 49 alone must not read permanent MAC before replay via 55(1).
            s.cached={};
            if (cycle==0) {
                // On cycle one fail delivery of 55(1) twice to trigger 100 ms publicationRetryAt backoff.
                // Use ordinary timer ticks. Verify no early repeat, automatic retry after 100 ms and exactly one replay.
                refuseNotice=true;
                assert(Endpoint::powerNotice(&s.e,nullptr,kIOMessageSystemWillPowerOn,nullptr,nullptr,0)==kIOReturnUnsupported);
                assert(!s.hardwareActive);
                assert(!Endpoint::powerNotice(&s.e,nullptr,kIOMessageSystemHasPoweredOn,nullptr,nullptr,0));
                s.tick();
                assert(s.io.runtime && !s.e.announced && s.wclDeferred && s.fwLoadedDeferred &&
                       !s.cached.valid() && s.fwReplays==replaysBefore);
                auto blockedReq=commandFor(ap.address,secret,24);
                s.request([&]{ assert(s.joinFromCache(blockedReq)==kIOReturnBadArgument); });
                erase(blockedReq.data(),blockedReq.size());
                // First retry is immediate. Fail again to start 100 ms publicationRetryAt.
                refuseNotice=true;
                s.tick();
                assert(!refuseNotice && !s.e.announced && s.wclDeferred && s.fwLoadedDeferred &&
                       !s.cached.valid() && s.fwReplays==replaysBefore);
                const auto backoffStart=timer;
                const auto postsAtBackoff=s.e.menu.trace.readyPosts;
                unsigned backoffTicks=0;
                for (unsigned i=0;i<30 && !s.e.announced;++i) {
                    s.tick();
                    if (timer-backoffStart<100000000ull) {
                        assert(!s.e.announced && s.wclDeferred && s.fwLoadedDeferred &&
                               s.e.menu.trace.readyPosts==postsAtBackoff && s.fwReplays==replaysBefore);
                        ++backoffTicks;
                    }
                }
                assert(backoffTicks>=2 && timer-backoffStart>=100000000ull && timer-backoffStart<200000000ull);
                assert(s.e.announced && !s.wclDeferred && !s.fwLoadedDeferred &&
                       s.fwReplays==replaysBefore+1 && s.cached.valid());
                s.e.capabilitiesRead();
                s.tick();
                assert(s.fwReplays==replaysBefore+1);
            } else if (cycle==1) {
                // On cycle two lose 55(1) in transit (missNextAvailability). Driver considers it published,
                // but system remains in DEFER until capabilitiesRead prompts 55(1), one replay and permanent MAC read.
                s.missNextAvailability=true;
                s.wake();
                assert(s.io.runtime && s.e.announced && s.wclDeferred && s.fwLoadedDeferred &&
                       !s.cached.valid() && s.fwReplays==replaysBefore);
                auto blockedReq=commandFor(ap.address,secret,24);
                s.request([&]{ assert(s.joinFromCache(blockedReq)==kIOReturnBadArgument); });
                erase(blockedReq.data(),blockedReq.size());
                s.e.capabilitiesRead();
                s.tick();
                assert(!s.wclDeferred && !s.fwLoadedDeferred &&
                       s.fwReplays==replaysBefore+1 && s.cached.valid());
            } else {
                // On cycle three check two 25G332 edge cases.
                // (a) In DEFER repeated 55(0) uses handleIgnore. Sequence 55(0)->49->55(0)->55(1) retains one replay.
                refuseNotice=true;
                assert(Endpoint::powerNotice(&s.e,nullptr,kIOMessageSystemWillPowerOn,nullptr,nullptr,0)==kIOReturnUnsupported);
                assert(!Endpoint::powerNotice(&s.e,nullptr,kIOMessageSystemHasPoweredOn,nullptr,nullptr,0));
                s.tick();
                assert(s.io.runtime && !s.e.announced && s.wclDeferred && s.fwLoadedDeferred &&
                       !s.cached.valid() && s.fwReplays==replaysBefore);
                const auto downBeforeDup=s.e.menu.trace.downPosts;
                s.e.switchPower(false);
                s.tick();
                // retryNotice on shutdown sends the second 55(0). handleIgnore must preserve fwLoadedDeferred.
                assert(!s.io.runtime && s.e.menu.trace.downPosts==downBeforeDup+1 &&
                       s.wclDeferred && s.fwLoadedDeferred && !s.cached.valid() && s.fwReplays==replaysBefore);
                s.missNextFirmware=true;
                s.e.switchPower(true);
                s.tick(2);
                assert(s.io.runtime && s.e.announced && !s.wclDeferred && !s.fwLoadedDeferred &&
                       s.fwReplays==replaysBefore+1 && s.cached.valid());
                // (b) Lose 49 on clean wake. After 55(1) exits DEFER, MAC Agent rejects join without cached permanent address.
                //     Next wake restores 49 and 55(1) replay. Reconnect using a normal 201 candidate and complete DHCP.
                s.sleep();
                s.cached={};
                s.missNextFirmware=true;
                s.wake();
                assert(!s.wclDeferred && !s.cached.valid() && s.fwReplays==replaysBefore+1 &&
                       s.e.menu.trace.firmwarePosts==fwBefore+3 &&
                       s.e.menu.trace.firmwareReceived==fwRecvBefore+1);
                auto req=commandFor(ap.address,secret,24);
                const auto authCount=ap.authRequests;
                s.request([&]{ assert(s.joinFromCache(req)==kIOReturnBadArgument); });
                erase(req.data(),req.size());
                assert(ap.authRequests==authCount && !linkUp);
                s.sleep();
                assert(s.wclDeferred);
                s.wake();
                assert(s.io.runtime && s.e.announced && !s.wclDeferred && !s.fwLoadedDeferred &&
                       s.cached.valid() && s.fwReplays==replaysBefore+2);
            }
            assert(s.e.menu.trace.firmwarePosts==fwBefore+(cycle==2 ? 4u : 1u) &&
                   s.e.menu.trace.firmwareReceived==fwRecvBefore+(cycle==2 ? 2u : 1u) &&
                   s.e.menu.trace.readyPosts>readyBefore);
            // Scan after wake. Obtain BSSID solely from received 201 candidates without peeking at ap.address.
            const auto bssBefore=s.beacons.size(), statusBefore=s.scanStatus.size();
            s.requestScan({161});
            const auto wakeScanLimit=timer+2000000000ull;
            while (timer<wakeScanLimit && s.scanStatus.size()==statusBefore) s.tick();
            assert(s.scanStatus.size()==statusBefore+1 && !s.scanStatus.back() && s.beacons.size()>bssBefore);
            uint8_t scannedBssid[6]{};
            bool matchedCandidate=false;
            for (size_t idx=bssBefore; idx<s.beacons.size(); ++idx) {
                const auto &row=s.beacons[idx];
                assert(row[0x27]==161);
                if (row[0x26]==4 && !memcmp(row.data()+6,"test",4)) {
                    memcpy(scannedBssid,row.data()+0x29,6);
                    matchedCandidate=true;
                    break;
                }
            }
            assert(matchedCandidate);
            if (cycle==1) {
                // Reject wrong BSSID on the same channel without authenticating to the real AP or linking up.
                const uint8_t wrongBssid[6]={0x02,0x99,0x88,0x77,0x66,0x55};
                auto badReq=commandFor(wrongBssid,secret,24);
                const auto authBeforeBad=ap.authRequests;
                const auto failBeforeBad=s.e.menu.trace.failures;
                s.request([&]{ assert(!s.joinFromCache(badReq)); });
                erase(badReq.data(),badReq.size());
                for (unsigned i=0;i<24 && s.e.menu.trace.failures==failBeforeBad;++i) s.tick();
                assert(!linkUp && s.e.menu.trace.failures==failBeforeBad+1 && ap.authRequests==authBeforeBad);
            }
            rxSeq=uint16_t(300+cycle*10);
            if (cycle==0) {
                setupHe80(s,rxSeq,0,false,privateMac,scannedBssid);
                assert(!memcmp(s.net.address,privateMac,6) && !memcmp(s.access.station.bytes,privateMac,6));
            } else {
                setupHe80(s,rxSeq,0,true,nullptr,scannedBssid);
                assert(s.access.station==s.cached && !memcmp(s.net.address,s.cached.bytes,6));
            }
            verifyHeTraffic(s,rxSeq,true);
        }

        // 5. Inject device loss at full TX depth. Recover without quarantine and restore encrypted HE80 traffic and DHCP.
        const auto beforeLoss=s.attempts;
        std::vector<Bytes> lostFlight;
        ap.capture=&lostFlight;
        s.holdData();
        for (unsigned i=0;i<staBudget+8;++i) s.submitPacket(numberedEcho(s.localMac,uint16_t(500+i)));
        for (unsigned i=0;i<10;++i) s.tick();
        assert(lostFlight.size()==staBudget);
        ap.capture=nullptr;
        s.loseDevice();
        timer+=1100000000;
        s.tick();
        assert(!s.io.runtime && !linkUp && !s.blocked);
        s.tick(2);
        assert(s.io.runtime && s.attempts==beforeLoss+1 && s.e.announced);
        rxSeq=400;
        setupHe80(s,rxSeq,0,true,nullptr);
        verifyHeTraffic(s,rxSeq,true);
        s.sleep();
    }
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("HE80+BA coexistence and recovery passed full-load drain, RX reordering across visits, short BA timeout flush, scan takeover, QoS GTK retry, three 25G332 wake cycles and recovery from device loss under load");
#endif
}

template<class Backend> void rotationWhileScanning() {
    rotationBeforeDeparture<Backend>();
    rotationDuringVisit<Backend>();
    encryptedQos<Backend>();
    rotationInFlight<Backend>({});
    if constexpr (Backend::canProtectScan) rotationInFlight<Backend>({180000,30000},true);
    rotationInFlight<Backend>({400000,30000});
    puts("Both regular and sliced scans reported cancellation once on rekey, then replied and resumed data only on return");
}

// Build decrypted WPA2 downlink from measured LAN UDP payloads. No delivery of unsent packets.
// Gaps and duplicate PNs cannot corrupt later valid frames. Check content and order only at BSD.
template<class Backend>
void datagramSizes(PersonalTask<Backend> &s) {
    std::vector<Bytes> expected,received;
    s.bsd.capture=&received;
    for (unsigned n:{96u,724u,1152u,1392u,1412u,1413u,1414u,1415u,1416u,1448u,1472u}) {
        auto packet=ipv4(s.localMac,true,false,17,n+8);
        auto *udp=packet.data()+34;
        put16(udp,50001);
        put16(udp+2,50002);
        put16(udp+4,uint16_t(n+8));
        for (unsigned i=0;i<n;++i) udp[8+i]=uint8_t(i^n);
        s.receive(packet);
        expected.push_back(packet);
        if (n==1413) {
            // Repeat a frame across a gap. Uplink still reaches AP in between. Skip two PNs on fresh downlink.
            auto retry=data(s.access.address,packet.data(),false,true);
            retry.resize(30);
            retry.insert(retry.end(),packet.begin()+12,packet.end());
            retry[1]|=8;
            for (unsigned i=0;i<3;++i) {
                timer+=(i==2 ? 512000000 : 2000000);
                s.injectFrame(retry,0,s.access.counter);
                s.tick();
                assert(received==expected && linkUp);
                if (i==1) {
                    timer+=512000000;
                    s.transmit(echo(s.localMac,false));
                }
            }
            s.access.counter+=2;
        } else if (n==1448) {
            timer+=1024000000;
            s.tick();
            s.receive(packet,true);
            assert(received==expected && linkUp);
        }
    }
    s.bsd.capture=nullptr;
    assert(received==expected && linkUp && s.e.menu.connected());
    puts("WPA2 passed 96 to 1472-byte UDP payloads, RX gaps and duplicates");
}

// A burst can exceed one frontend batch. Check content and order only at BSD.
template<class Backend>
void receiveBurst(PersonalTask<Backend> &s) {
    unsigned sequence=0;
    for (unsigned count:{48u,49u,63u,63u}) {
        std::vector<Bytes> sent,received;
        s.bsd.capture=&received;
        for (unsigned i=0;i<count;++i) {
            auto payload=echo(s.localMac,true);
            put16(payload.data()+40,++sequence);
            put16(payload.data()+36,0);
            put16(payload.data()+36,checkSum(payload.data()+34,1480));
            auto frame=data(s.access.address,payload.data(),false,true);
            frame[22]=uint8_t(sequence<<4);
            frame[23]=uint8_t(sequence>>4);
            frame.resize(30);
            frame.insert(frame.end(),payload.begin()+12,payload.end());
            s.injectBurst(frame,++s.access.counter);
            sent.push_back(payload);
        }
        s.tick(3);
        s.bsd.capture=nullptr;
        assert(received==sent && linkUp && s.e.menu.connected());
    }
    puts("WPA2 passed consecutive RX bursts of 48, 49 and 63 frames and ring wraparound");
}

// The same RX path can receive hardware plaintext or full ciphertext with IV and MIC.
// Inject one frame at a time to catch false acceptance followed by a masking drop.
template<class Backend>
void encryptedBroadcast(PersonalTask<Backend> &s) {
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    s.exercise();
    datagramSizes(s);
    receiveBurst(s);
    const auto ask=gatewayArp();
    auto check=[&](const Bytes *expected) {
        const auto before=s.bsd.delivered;
        s.tick();
        assert(s.bsd.delivered==before+unsigned(expected!=nullptr));
        if (expected) assert(s.bsd.last==*expected);
    };
    auto raw=[&](const Bytes &v,const Bytes *expected=nullptr) {
        s.injectCiphertext(v,ap.channel);
        check(expected);
    };
    const uint64_t pn=0x010203040506ULL;
    const auto good=ap.seal(ask,pn);
    const unsigned old=good[27]>>6; // Use the AP's actual CCMP header.
    for (size_t n=24;n<good.size();++n) raw(Bytes(good.begin(),good.begin()+n));
    for (size_t i:{size_t(4),size_t(10),size_t(16),size_t(22),size_t(24),size_t(26),
                   size_t(27),size_t(32),good.size()-1}) {
        auto bad=good;
        bad[i]^=1;
        raw(bad);
    }
    auto other=good;
    other[27]^=0x40;
    raw(other);
    assert(ap.channel!=157);
    s.injectCiphertext(good,157);
    check(nullptr);
    // Deliver an authenticated broadcast under data pressure. Prioritize the ARP reply.
    delayedReturns(s,[&](const Bytes &request) { raw(good,&request); });

    // Receive in software then hardware with identical PN. Repeat in reverse. Deliver once in either order.
    auto plain=data(ap.address,group,false,true);
    plain.insert(plain.end(),ask.begin()+14,ask.end());
    s.injectFrame(plain,old,pn);
    check(nullptr);
    raw(good);
    s.injectFrame(plain,old,pn+1);
    check(&ask);
    raw(ap.seal(ask,pn+1));
    for (unsigned i=1;i<=3;++i) {
        auto qos=ap.seal(ask,pn,i,i==3);
        qos[1]|=0x38; // Retry, power management and More Data may change during transmission.
        qos[22]^=0x10;
        auto wrong=qos;
        wrong[24]^=4;
        raw(wrong);
        wrong=qos;
        wrong[24]|=128;
        raw(wrong);
        raw(qos,&ask);
        raw(qos);
    }
    auto retired=ap.seal(ask,pn+2);
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    ap.accept(true);
    s.tick();
    ap.validate();
    const auto fresh=ap.seal(ask,1);
    const unsigned next=fresh[27]>>6;
    assert(next!=old);
    raw(retired);
    s.injectFrame(plain,old,pn+2);
    check(nullptr);
    // A new index cannot validate old ciphertext. Failure must preserve the new GTK replay window.
    retired[27]=fresh[27];
    raw(retired);
    raw(fresh,&ask);
    s.injectFrame(plain,next,1);
    check(nullptr);
    auto large=ipv4(s.net.cached.bytes,true,true,17,1480);
    raw(ap.seal(large,2,1,true),&large);
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("WPA2 passed encrypted broadcast and ARP replies with delayed ACKs, 80 ordered packets, QoS, tamper rejection, cross-path replay protection and rekey");
}

template<class Backend,class Exchange> void nativeWpa(Exchange exchange) {
    Desktop<Backend> s;
    auto &ap=s.access;
    uint8_t secret[32], pmk[32];
    wa_random(secret);
    for (auto &x : secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,32,name,4,pmk));
    for (unsigned attempt=0;attempt<2;++attempt) {
        auto req=commandFor(ap.address,secret,32);
        if (!attempt) req[0x50]^=1;
        s.associate(req);
        erase(req.data(),req.size());
        s.run(12);
        assert(s.ui.pending() && !s.link && s.ui.aid==32);
        ap.start(pmk);
        s.announce();
        ap.submit(s,ap.message(false));
        ap.accept(false);
        s.step();
        assert(!s.link && !ap.pairs && !ap.groups);
        if (!attempt) {
            s.step(13000000); s.step();
            assert(s.rejected==1 && !s.link && !s.ui.pending() && s.machine->idle());
        }
    }
    ap.submit(s,ap.message(false));
    assert(!s.link);
    ap.accept(false);
    s.step();
    assert(s.link && s.ui.trace.authorized && s.ui.trace.connects==1);
    ap.validate();
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    ap.accept(true);
    s.step();
    ap.validate();
    assert(s.link && ap.groups==2 && s.ui.trace.connects==1);
    exchange(s,ap.slot,ap.counter);
    s.stop();
    assert(!s.ui.trace.authorized && !s.ui.latest.length && !s.link);
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("Native WCL and hostap passed wrong-password retry, full handshake, GTK update and disconnect on sleep");
}

template<class Backend>
void switchAddresses(PersonalTask<Backend> &s,const uint8_t *secret,const uint8_t *pmk) {
    auto &ap=s.access;
    // Toggle private addressing on one 5 GHz WPA2 network. AP derives keys from each STA address.
    // Require real DHCP, ARP and bidirectional IP when joining from the permanent address cache too.
    ap.address=wlan::ap;
    ap.channel=161;

    auto req=commandFor(ap.address,secret,24);
    const uint8_t temporary[]={2,1,2,3,4,5};
    const auto ups=s.e.snapshot.linkUps, downs=s.e.snapshot.linkDowns;
    const auto boots=s.e.menu.trace.firmwarePosts;
    for (unsigned step=0;step<3;++step) {
        s.request([&] {
            if (step==1) assert(!s.joinFromCache(req));
            else assert(!s.requestJoin(req,temporary));
        });
        s.tick();
        s.handshake(pmk);
        const auto *expected=step==1 ? s.cached.bytes : temporary;
        assert(!memcmp(ap.station.bytes,expected,6));
        assert(!memcmp(s.localMac,expected,6) && !memcmp(s.net.address,expected,6));
        assert(!memcmp(s.infra.mac,expected,6) && !memcmp(s.bsd.mac,expected,6));
        assert(s.e.menu.trace.channel==161 && s.e.menu.trace.firmwarePosts==boots);
        assert(s.e.snapshot.linkUps==ups+step+1 && s.e.snapshot.linkDowns==downs+step);
        s.exercise();
        if (!step) burstRecovery(s);
        s.request([&]{ assert(s.hardwareQuery()==s.cached); });
    }
    erase(req.data(),req.size());
    s.sleep();
    puts("WPA2 passed handshake and connectivity with a fixed private address, after restoring the factory address and after reenabling the private address");
}

template<class Backend,class Record>
void personalLifecycle(PersonalTask<Backend> &s,Record record) {
    auto snapshot=[&](const char *name) {
        s.e.schedule();
        s.tick();
        record(name);
    };
    uint8_t secret[32],pmk[32];
    wa_random(secret);
    for (auto &x:secret) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(secret,24,name,4,pmk));
    auto &ap=s.access;
    auto &link=s.io;
    secret[0]^=1;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk,true);
    snapshot("wrong");
    secret[0]^=1;
    s.beginJoin(ap.address,secret);
    s.handshake(pmk);
    s.exercise();
    snapshot("personal");
    const auto old=link.active;
    ap_rotate();
    ap.submit(s,ap.message(true),true);
    ap.accept(true);
    s.tick();
    ap.validate();
    s.groupPn=0;
    snapshot("rotation");
    // Count enqueue and firmware TX separately. Late, duplicate or failed completions cannot establish current uplink.
    const auto beforeTx=link.engine.traffic.tx4;
    s.holdNext();
    s.transmit(echo(s.localMac,false));
    assert(link.engine.traffic.tx4==beforeTx);
    s.receipt(false);
    s.duplicateReceipt(true);
    s.tick();
    assert(link.engine.traffic.tx4==beforeTx);
    s.receive(arp(s.localMac,true));
    s.transmit(echo(s.localMac,false));
    s.receive(echo(s.localMac,true));
    assert(old==link.active && ap.groups==2 && ap.pairs==1 && link.engine.traffic.tx4==beforeTx+1);
    snapshot("renewed");

    // Switch networks while AP one still has queued data. AP two shares SSID but differs in channel, address and password.
    s.transmit(requestDhcp(s.net,3));
    assert(link.engine.lease.pending);
    const auto lateAck=gatewayReply(ap);
    const auto sent=ap.outbound;
    s.queuePacket(echo(s.localMac,false));
    s.queuePacket(arp(s.localMac,false));
    secret[4]^=1;
    assert(!wa_pmk(secret,24,name,4,pmk));
    s.beginJoin(router,secret);
    s.tick();
    assert(!link.active && !link.engine.lease.pending && link.stats.purged==2 && !linkUp);
    ap.address=router;
    ap.channel=6;
    s.handshake(pmk);
    assert(link.active!=old && link.engine.traffic.switched && !link.engine.traffic.dhcpAck);
    assert(ap.outbound==sent && s.attempts==1);
    s.duplicateReceipt(true); // Old token reappears after reassociation.
    s.receive(lateAck);
    assert(!link.engine.traffic.tx4);
    assert(!link.engine.traffic.dhcpAck);
    snapshot("switched");
    s.transmit(requestDhcp(s.net,3));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last.size()>284 && s.bsd.last[284]==5 && !memcmp(s.bsd.last.data()+58,lease,4));
    assert(s.reportIp(s.ipRound,IpResult::Dhcp));
    s.transmit(echo(s.localMac,false));
    s.receive(gatewayReply(ap));
    snapshot("addressed");
    s.sleep();
    s.wake();
    s.beginJoin(router,secret);
    s.handshake(pmk);
    s.exercise();
    assert(s.attempts==2 && ap.pairs==3 && ap.groups==4);
    snapshot("resumed");
    s.sleep();
    s.wake();
    switchAddresses(s,secret,pmk);
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("One device task passed wrong password, offline hostap handshake, address acquisition, rekey, same-SSID band switch, wake reconnect and 5 GHz private address toggling");
}
}
