#pragma once
#include "discovery.hpp"
#include "network_task.hpp"
#include "handset.hpp"

// The manager knows submitted schedules, received messages and announcements heard by neighbors.
// Never supply expected channel, window number or completion time to the driver.
namespace discovery_tests {
struct Observer : Manager {
    struct Window {
        uint32_t number,state,start,channel,flags;
        MacAddress parent{},root{};
    };
    std::vector<Window> windows;
    std::vector<Bytes> heard;
    std::vector<uint32_t> ends;
    std::vector<uint64_t> received41,received43;
    bool open=false,refuse=false;
    // Legacy same-tree tests use the simulator's sync epoch. Never derive peer time from 41.
    phone::Clock localTree{};
    unsigned lost=0, expectedChannel=6, incompleteSync=0;
    Endpoint *respond=nullptr;
    bool stopOnRx=false;
    static uint32_t read(const uint8_t *p) {
        uint32_t u;
        memcpy(&u,p,4);
        return u;
    }
    // Project each next boundary from the last local 41 and the peer's TLV 4 on 25G332.
    // Preserve low-word 32-bit wrap, half-cycle handling and strict <6554. This reading alone cannot revoke a peer.
    struct SyncReport {
        uint32_t us=0,issued=0,transmitted=0,down=0,period=0,counter=0,presence=0;
        int32_t difference(const Window &w) const {
            assert(presence);
            const auto next=uint16_t((counter/presence+1)*presence);
            const uint32_t left=w.start-3500+(next-w.number)*period*1024;
            const uint32_t right=us-issued+transmitted+down*1024;
            const auto delta=int32_t((left<right ? right-left : left-right)%1048576);
            return delta>524288 ? delta-1048576 : delta;
        }
        static bool synced(int32_t d) { return d>-6554 && d<6554; }
        static SyncReport parse(const Bytes &af,const ActionMetadata &meta) {
            const auto word=[](const uint8_t *b) { return unsigned(b[0])+(unsigned(b[1])<<8); };
            for (size_t pos=40;pos+3<=af.size();) {
                const auto *t=af.data()+pos;
                const auto size=word(t+1)+3;
                assert(size<=af.size()-pos);
                if (*t==4) {
                    assert(size>=42 && t[30]);
                    return {read(reinterpret_cast<const uint8_t *>(&meta)+48),
                            read(af.data()+32),read(af.data()+36),word(t+4),word(t+8),word(t+32),t[30]};
                }
                pos+=size;
            }
            assert(false);
            return {};
        }
    };
    static bool event(void *context,unsigned id,void *payload,size_t n) {
        auto &a=*static_cast<Observer *>(context);
        const auto *p=static_cast<const uint8_t *>(payload);
        if (id==41) {
            assert(!a.open && n==36 && read(p+24)==1);
            auto number=read(p);
            assert(number<=65535);
            const auto step=((a.sequence[1]>>24)&0xff)+1;
            const auto count=(a.sequence[1]>>8)&0xff;
            const auto slot=(number%(count*step))/step;
            const auto channel=read(p+28);
            assert(channel && channel==a.sequence[4+3*slot] && (read(p+32)&0x2018)==(channel<=14 ? 8 : 16));
            if (a.refuse) { a.refuse=false; ++a.lost; return false; }
            a.open=true;
            a.received41.push_back(mach_absolute_time()/1000);
            a.windows.push_back({number,read(p+4),__builtin_bswap32(read(p+20)),channel,read(p+32)});
            memcpy(a.windows.back().parent.bytes,p+8,6);
            memcpy(a.windows.back().root.bytes,p+14,6);
        } else {
            assert(id==43 && n==40 && a.open);
            a.open=false;
            a.received43.push_back(mach_absolute_time()/1000);
            a.ends.push_back(__builtin_bswap32(read(p+4)));
        }
        return true;
    }
    static bool action(void *context,const uint8_t *p,size_t n,const ActionMetadata &meta) {
        auto &a=*static_cast<Observer *>(context);
        const auto *bytes=reinterpret_cast<const uint8_t *>(&meta);
        const auto ch=read(bytes+16);
        const auto level=int32_t(read(bytes+44));
        assert(sizeof meta==72 && n>=16 && !memcmp(bytes,p+10,6) && read(bytes+12)==1 &&
               read(bytes+20)==(ch<=14 ? 8 : 16));
        assert(ch==a.expectedChannel && level<0 && n>=74 && p[0]==0xd0 && p[24]==127 && !memcmp(p+10,a.other.bytes,6));
        // After AF delivery, actionFrameReport still validates sync fields before updating the sequence.
        bool valid=false;
        for (size_t i=40;i+3<=n;) {
            const auto bytes=3+size_t(p[i+1])+size_t(p[i+2])*256;
            if (bytes>n-i) break;
            if (p[i]==4) {
                valid=bytes>=42 && p[i+30]!=0;
                break;
            }
            i+=bytes;
        }
        if (!valid) { ++a.incompleteSync; return true; }
        a.heard.emplace_back(p,p+n);
        if (a.respond) {
            // The system can update extended parameters or stop discovery before RX returns.
            uint32_t limits[]={1,1,1,1,1};
            if (a.stopOnRx) {
                a.enable[2]=0;
                assert(!a.respond->directRequest(true,117,a.enable));
            } else assert(!a.respond->directRequest(true,118,limits));
            a.respond=nullptr;
        }
        return true;
    }
    template<class S> void syncTemplate(S &s,const uint8_t *payload,size_t size) {
        uint8_t buffer[528]{};
        const uint8_t *content=buffer+16;
        memcpy(buffer+8,&content,8);
        assert(size<=512);
        const uint32_t length=uint32_t(size);
        memcpy(buffer+4,&length,4);
        memcpy(buffer+16,payload,size);
        TemplateView view{};
        assert(view.borrow(151,buffer,nullptr,0));
        assert(!s.e.directRequest(true,151,buffer,&view));
    }
    template<class S> void syncTemplate(S &s) { syncTemplate(s,psf,sizeof psf); }
    void automatic(Endpoint &e,uint32_t mask,uint32_t offset=10000) {
        uint8_t request[56]{};
        memset(request+4,255,6);
        memcpy(request+22,reinterpret_cast<uint8_t *>(bssid)+4,6);
        memcpy(request+12,&offset,4);
        memcpy(request+16,&mask,4);
        request[20]=6;
        request[40]=mask ? sizeof mi : 0;
        const uint8_t *content=mask ? mi : nullptr;
        memcpy(request+48,&content,8);
        TemplateView miView{};
        assert(miView.borrow(225,request,content,request[40]));
        assert(!e.directRequest(true,225,request,&miView));
    }
    template<class S> void install(S &s,bool connected=false,uint8_t primary=6,uint8_t home=161) {
        s.e.direct.sink={this,event,action};
        if (connected) {
            expectedChannel=home;
            for (unsigned i=0;i<16;++i) slot(i,i==0 ? home : i==2 ? 149 : 0);
        }
        s.request([&] {
            assert(s.e.directAddress(mine));
            uint32_t id[]={1,7},master[]={1,primary},threshold[]={1,80,70,65,75},extensions[]={1,1,2,3,1},presence[]={1,4};
            const auto set=[&](unsigned op,void *p) { assert(!s.e.directRequest(true,op,p)); };
            set(125,bssid); set(122,id); set(132,master); set(135,threshold); set(116,params);
            set(129,sequence); set(136,presence); set(118,extensions); set(134,sync);
            syncTemplate(s);
            automatic(s.e,1);
        });
    }
    template<class S> void activate(S &s,bool enabled=true) {
        if (enabled && !localTree.epoch) localTree={timer/1000,0};
        if (!enabled) localTree={};
        enable[2]=enabled;
        s.request([&]{ assert(!s.e.directRequest(true,117,enable)); });
    }
    template<class S> void once(S &s) {
        s.request([&] {
            uint8_t request[56]{};
            memset(request+4,255,6);
            memcpy(request+22,reinterpret_cast<const uint8_t *>(bssid)+4,6);
            request[40]=sizeof mi;
            mi[31]=9;
            const uint8_t *content=mi;
            memcpy(request+48,&content,8);
            TemplateView view{};
            assert(view.borrow(149,request,mi,sizeof mi));
            assert(!s.e.directRequest(true,149,request,&view));
            mi[31]=7;
        });
    }
    template<class S> void elect(S &s,uint8_t hops,uint32_t savedFw=0) {
        assert(!heard.empty() && heard.back().size()>=74);
        const auto &packet=heard.back();
        uint8_t advert[44]{},election[56]{};
        memcpy(advert,packet.data()+72,2);
        memcpy(advert+2,packet.data()+44,2);
        uint32_t issued=0,transmitted=0;
        memcpy(&issued,packet.data()+32,4);
        memcpy(&transmitted,packet.data()+36,4);
        const uint16_t delta=issued && transmitted && issued>transmitted ? uint16_t(issued-transmitted) : 0;
        memcpy(advert+4,&delta,2);
        memcpy(advert+6,packet.data()+50,2);
        advert[10]=16;
        memcpy(advert+12,packet.data()+48,2);
        const auto cpu=__builtin_bswap32(savedFw);
        memcpy(advert+20,&cpu,4);
        memcpy(advert+32,packet.data()+64,6);
        memcpy(advert+38,packet.data()+10,6);
        memcpy(sync+2,packet.data()+10,6);
        sync[4]=1;
        election[8]=1;
        election[20]=hops;
        memcpy(election+22,packet.data()+64,6);
        s.request([&] {
            assert(!s.e.directRequest(true,229,advert));
            assert(!s.e.directRequest(true,134,sync) && sync[1]==1);
            assert(!s.e.directRequest(true,155,election));
        });
        memset(advert,0,sizeof advert);
        memset(election,0,sizeof election);
    }
    Bytes neighbour(uint16_t number=16) const {
        // Peer PSF with independent counter, 4 TU into this EAW.
        Bytes v(160,0);
        v[0]=0xd0;
        memset(v.data()+4,255,6);
        memcpy(v.data()+10,other.bytes,6);
        memcpy(v.data()+16,reinterpret_cast<const uint8_t *>(bssid)+4,6);
        uint8_t signature[]={127,0,23,242,8,16,0};
        memcpy(v.data()+24,signature,sizeof signature);
        const auto channel=uint8_t(expectedChannel);
        const uint8_t opClass=channel<=14 ? 81 : channel<=48 ? 115 : 124;
        v[40]=4; v[41]=73; v[43]=channel; v[44]=60; v[46]=channel; v[48]=16;
        v[50]=110; v[53]=24; v[54]=16; v[56]=16;
        memset(v.data()+60,3,4);
        memcpy(v.data()+64,other.bytes,6);
        v[70]=4; v[72]=uint8_t(number); v[73]=uint8_t(number>>8);
        // Type 3 global encoding. Both sync parameters and TLV 18 contain a 16-slot table.
        v[116]=18; v[117]=41;
        for (const auto at:{76u,119u}) {
            const uint8_t prefix[]={15,3,0,3,255,255};
            memcpy(v.data()+at,prefix,6);
            for (unsigned i=0;i<16;++i) {
                v[at+6+2*i]=channel;
                v[at+7+2*i]=opClass;
            }
        }
        return v;
    }
};

template<class Backend> void nativeCapabilities() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    Bytes payload;
    s.request([&]{
        // 25G332 single-radio mode. Use only local IEs from the primary interface, independent of negotiation and descriptors.
        uint8_t ht[32]{},vht[20]{};
        assert(!s.e.localPhy(154,ht,sizeof ht) && !s.e.localPhy(214,vht,sizeof vht));
        assert(ht[4]==45 && ht[5]==26 && vht[4]==191 && vht[5]==12);
        // getHtCapabilityIE measures through the last nonzero IE byte, then clears HT Greenfield.
        unsigned used=28;
        while (used && !ht[3+used]) --used;
        assert(used && used<=26);
        ht[6]&=0xef;
        payload.insert(payload.end(),{7,uint8_t(used+2),0,0,0});
        payload.insert(payload.end(),ht+6,ht+6+used);
        payload.insert(payload.end(),{17,14,0});
        payload.insert(payload.end(),vht+4,vht+18);
        a.syncTemplate(s,payload.data(),payload.size());
    });
    a.activate(s);
    for (unsigned i=0;i<10 && s.access.broadcasts.empty();++i) s.tick();
    assert(!s.access.broadcasts.empty());
    const auto &frame=s.access.broadcasts.front().bytes;
    assert(frame.size()>=40+payload.size() && frame[30]==0);
    assert(!memcmp(frame.data()+frame.size()-payload.size(),payload.data(),payload.size()));
    // A short HT and VHT announcement includes duplicate HT. Do not count the two elements as separate frames.
    auto peer=a.neighbour();
    peer.insert(peer.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
    auto both=peer;
    both[22]=0x10;
    both.insert(both.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0,17,14,0,191,12,
                            0x32,0,0x80,3,0xfa,0xff,0,0,0xfa,0xff,0,0});
    auto plain=a.neighbour();
    plain[22]=0x20;
    plain.insert(plain.end(),{17,2,0,191,12});
    s.injectAt(peer,6);
    s.injectAt(both,6);
    s.injectAt(plain,6);
    s.tick();
    assert(a.heard==std::vector<Bytes>({peer,both,plain}));
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto &probe=s.owner.discovery;
    assert(probe.size()==165 && probe[0]==8);
    assert(probe[138]==1 && probe[139]==1 && probe[140]==s.access.broadcasts.size()-1);
    assert(probe[141]==2 && probe[142]==1 && probe[143]==1);
#endif
    s.sleep();
}

template<class Backend> void paddedInput() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(4);
    assert(a.open);
    // Test the system model first. Verify on air that a short field cannot anchor sync.
    auto shortSync=a.neighbour();
    shortSync[41]=31;
    shortSync.erase(shortSync.begin()+74,shortSync.begin()+116);
    Observer system;
    assert(Observer::action(&system,shortSync.data(),shortSync.size(),{shortSync.data(),6,-40,0}));
    assert(system.incompleteSync==1 && system.heard.empty());
    s.injectAt(shortSync,6);
    s.tick();
    assert(!a.incompleteSync && a.heard.empty());
    // Deliver both trailing service zeroes intact without padding.
    for (unsigned i=0;i<=8;++i) {
        auto expected=a.neighbour();
        expected[22]=uint8_t(16*i);
        expected[30]=i%2 ? 0 : 3;
        expected.insert(expected.end(),{199,3,0,0x42,0,0});
        auto frame=expected;
        frame.resize(expected.size()+i,0);
        s.injectAt(frame,6);
        s.tick();
        assert(a.heard.size()==i+1 && a.heard.back()==expected);
    }
    auto damaged=a.neighbour();
    damaged.insert(damaged.end(),{0,0,0,0,1});
    s.injectAt(damaged,6);
    auto truncated=a.neighbour();
    truncated.insert(truncated.end(),{17,9,0,0,0,0});
    s.injectAt(truncated,6);
    s.tick();
    assert(a.heard.size()==9);
    s.e.observe();
#ifdef WA_EVENT_PROBE
    const auto &probe=s.owner.discovery;
    assert(probe.size()==165 && probe[0]==8 && probe[65]==8 && !probe[66] && !probe[67]);
#else
    assert(s.owner.discovery.empty());
#endif
    a.activate(s,false);
    s.tick(4);
    s.sleep();
}

template<class Backend> void syncTransition() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(5);
    assert(a.open && !s.access.broadcasts.empty());
    // 25G332 setAwdlSyncState replaces PSF, stops sync, switches mode, sets election parameters and restarts.
    // Neither a one-shot nor an old automatic broadcast belongs to the new sync session.
    for (unsigned mode:{2u,0u}) {
        const auto sent=s.access.broadcasts.size();
        const auto ended=a.ends.size();
        a.once(s);
        s.request([&] {
            a.psf[5]++;
            a.syncTemplate(s);
            uint32_t enabled[3]{};
            assert(!s.e.directRequest(true,117,enabled));
            a.sync[1]=mode;
            memcpy(a.sync+2,a.other.bytes,6);
            assert(!s.e.directRequest(true,134,a.sync));
            uint32_t election[14]={1};
            assert(!s.e.directRequest(true,155,election));
            enabled[2]=1;
            assert(!s.e.directRequest(true,117,enabled));
        });
        s.tick(16);
        assert(a.open && a.ends.size()==ended+1 && a.windows.back().state==2);
        assert(a.windows.back().parent==a.other);
        assert(s.access.broadcasts.size()==sent+1);
        const auto &packet=s.access.broadcasts.back().bytes;
        assert(packet.size()==160+sizeof a.psf && !packet[30]);
        assert(!memcmp(packet.data()+160,a.psf,sizeof a.psf));
    }
    s.e.observe();
#ifdef WA_EVENT_PROBE
    const auto &probe=s.owner.discovery;
    assert(probe.size()==165 && probe[0]==8 && !probe[65] && probe[66]==1 && probe[67]==2);
#else
    assert(s.owner.discovery.empty());
#endif
    a.activate(s,false);
    s.tick(4);
    assert(!a.open);
    s.sleep();
}

template<class Backend> void gapsOnInfra() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    a.install(s,true);
    a.activate(s);
    for (unsigned i=0;!a.open;++i) { assert(i<100); s.tick(); }
    assert(a.windows.size()==1);
    // 25G332 Idle omits current channel 161. No 149 window without tuning.
    a.slot(0,149);
    s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    for (unsigned i=0;a.open;++i) { assert(i<100); s.tick(); }
    const auto start=timer;
    for (unsigned i=0;timer-start<1100000000;++i) {
        assert(i<1200);
        s.tick();
    }
    assert(a.windows.size()==1 && a.ends.size()==1 && !a.open && linkUp);
    for (unsigned i=0;i<16;++i) a.slot(i,161);
    s.request([&]{ assert(!s.e.directRequest(true,129,a.sequence)); });
    for (unsigned i=0;!a.open;++i) { assert(i<100); s.tick(); }
    assert(a.windows.size()==2 && a.windows[1].channel==161);
    s.e.observe();
#ifdef WA_EVENT_PROBE
    const auto &record=s.owner.discovery;
    assert(record[75]==1 && record[76]>=1100000 && !record[77]);
#endif
    a.activate(s,false);
    s.tick(5);
    s.sleep();
}

template<class Backend> void windows() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.broadcasts;
    a.install(s);
    s.tick(3);
    assert(air.empty() && a.windows.empty());
    // After a valid table, request a 17th slot. Check readback, later 41s and actual announcements.
    s.request([&] {
        uint32_t request[100],previous[100]{};
        memcpy(request,a.sequence,sizeof request);
        reinterpret_cast<uint8_t *>(request)[5]=17;
        assert(s.e.directRequest(true,129,request)==kIOReturnBadArgument);
        assert(!s.e.directRequest(false,129,previous) && !memcmp(previous,a.sequence,sizeof previous));
    });
    const auto epoch=timer;
    a.activate(s);
    const auto until=[&](unsigned us) {
        for (unsigned i=0;timer<epoch+uint64_t(us)*1000;++i) {
            assert(i<200);
            s.tick();
        }
    };
    until(6000);
    assert(a.open && a.windows.size()==1 && !a.windows[0].number && a.windows[0].channel==6);
    assert(a.windows[0].state==2 && air.size()==1);
    assert(a.windows[0].parent==a.mine && a.windows[0].root==a.mine);
    const auto &psf=air.front();
    assert(psf.channel==6 && psf.bytes.size()==166 && psf.bytes[30]==0);
    assert(!memcmp(psf.bytes.data()+10,a.mine.bytes,6) && !memcmp(psf.bytes.data()+160,a.psf,sizeof a.psf));
    assert(psf.bytes[43]==6 && psf.bytes[60]==1 && psf.bytes[61]==2 && psf.bytes[62]==3);
    auto p=a.neighbour();
    s.injectAt(p,149);
    s.tick();
    assert(a.heard.empty());
    auto bad=p;
    bad[41]=230;
    s.injectAt(bad,6);
    s.injectAt(p,6);
    s.tick();
    assert(a.heard.size()==1 && a.heard[0]==p);
    until(18000);
    assert(air.size()==2 && air[1].bytes[30]==3 && air[1].bytes.size()==160+sizeof a.mi);
    assert(!memcmp(air[1].bytes.data()+160,a.mi,sizeof a.mi));
    assert(uint32_t(Observer::read(air[1].bytes.data()+32)-epoch/1000)>=10000);
    // Add a broadcast in the ready window. Rewriting the returned template cannot change in-flight content.
    a.once(s);
    until(38000);
    assert(a.open && a.windows.size()==1 && a.ends.empty());
    assert(air.size()==3 && air[2].channel==6 && air[2].bytes[30]==3 && air[2].bytes[191]==9);
    until(95000);
    assert(!a.open && a.ends.size()==1 && a.ends[0]-a.windows[0].start>=55000);
    until(155000);
    assert(a.open && a.windows.size()==2 && a.windows[1].number==8 && a.windows[1].channel==149);
    assert(air.size()==4 && air.back().channel==149 && air.back().bytes[30]==0);
    a.activate(s,false);
    s.tick(8);
    assert(!a.open && a.ends.size()==2 && air.size()==4 && !linkUp);
    // A later scan cannot inherit cancelled residence. The next enable cannot reuse an old template.
    s.requestScan({161});
    s.tick(20);
    assert(s.scanResults>0 && !s.scanStatus.empty());
    a.activate(s);
    s.tick(10);
    assert(air.size()==4);
    assert(!s.access.dozeFrames && !s.access.wakeFrames);
    s.sleep();
    s.wake();
    s.tick(8);
    assert(air.size()==4);
}

template<class Backend> void interruptions() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &air=s.access.broadcasts;
    a.install(s);
    a.refuse=true;
    a.activate(s);
    const auto origin=timer;
    s.tick(5);
    assert(a.lost==1 && a.windows.empty() && !a.open);
    // When the worker misses 149 entirely, never replay START or send END for rejected START.
    timer=origin+UINT64_C(532000000);
    s.tick(4);
    assert(a.open && a.windows.size()==1 && a.windows[0].number==32 && a.ends.empty());
    for (const auto &v:air) assert(v.channel==6);
    const auto sent=air.size();
    s.requestScan({161});
    for (unsigned i=0;s.scanStatus.empty();++i) { assert(i<100); s.tick(); }
    assert(!s.scanStatus.back() && s.scanResults && a.ends.size()==1 && air.size()==sent);
    a.activate(s,false);
    s.tick(4);
    s.sleep();
    s.wake();
    s.tick(4);
    assert(air.size()==sent);
}

template<class Backend> void callbacks() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(4);
    assert(a.open);
    auto v=a.neighbour();
    for (bool stop:{false,true}) {
        a.respond=&s.e;
        a.stopOnRx=stop;
        s.injectAt(v,6);
        v[22]+=16;
        s.injectAt(v,6);
        s.tick(3);
        assert(!a.respond && a.heard.size()==(stop ? 3 : 2));
    }
    assert(!a.open && a.ends.size()==1);
    // Sleep between template arrival and enable. Enabling a new generation must not send the old announcement.
    a.install(s);
    s.tick(4);
    const auto sent=s.access.broadcasts.size();
    s.sleep();
    s.wake();
    a.activate(s);
    s.tick(9);
    assert(s.access.broadcasts.size()==sent);
    s.sleep();
}

template<class Backend> void stationAddressChange() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(4);
    assert(a.open && !s.access.broadcasts.empty());
    const auto sent=s.access.broadcasts.size();
    // Revoke the standalone discovery address before STA use. Never assign two hardware identities the same address.
    s.request([&] { assert(!s.e.changeAddress(a.mine.bytes,6)); });
    for (unsigned i=0;memcmp(s.net.address,a.mine.bytes,6);++i) { assert(i<50); s.tick(); }
    s.tick(12);
    assert(!a.open && a.ends.size()==1 && s.access.broadcasts.size()==sent);
    s.requestScan({161});
    s.tick(24);
    assert(s.scanResults && !s.scanStatus.empty() && !s.scanStatus.back());
    s.sleep();
}

template<class Backend> void refusedIdentity() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    a.install(s,true);
    s.refuseIdentity(0xeefd1008u);
    a.activate(s);
    s.tick(3);
    a.once(s);
    s.tick(4);
    // Template-only updates cannot resubmit a rejected identity. Preserve Wi-Fi and later explicit enable.
    assert(linkUp && a.windows.empty() && s.access.broadcasts.empty());
    s.exercise();
    a.activate(s,false);
    s.tick(3);
    a.install(s,true);
    a.activate(s);
    s.tick(3);
    assert(a.open && !s.access.broadcasts.empty() && linkUp);
    s.sleep();
}

template<class Backend> void lateCompletion() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    s.holdNext();
    a.activate(s);
    s.tick(4);
    assert(a.open && s.access.broadcasts.size()==1);
    a.activate(s,false);
    s.tick(2);
    assert(!a.open && a.ends.size()==1);
    s.requestScan({161});
    s.tick(2);
    assert(s.scanStatus.empty() && !s.scanResults);
    s.receipt(true);
    for (unsigned i=0;s.scanStatus.empty();++i) { assert(i<100); s.tick(); }
    assert(!s.scanStatus.back() && s.scanResults && s.access.broadcasts.size()==1);
    s.sleep();
}

template<class Backend> void followMaster() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(4);
    assert(a.open && a.windows.size()==1);
    auto p=a.neighbour(32);
    s.injectAt(p,6);
    s.tick();
    assert(a.heard.size()==1 && a.windows.size()==1);
    // Follow the newly heard peer's window number even when staying on channel.
    s.request([&] {
        a.sync[1]=3;
        memcpy(a.sync+2,a.other.bytes,6);
        assert(!s.e.directRequest(true,134,a.sync));
    });
    s.tick(6);
    assert(a.ends.size()==1 && a.open && a.windows.size()==2);
    assert(a.windows.back().number==32 && a.windows.back().state==3);
    assert(a.windows.back().parent==a.other);
    a.activate(s,false);
    s.tick(6);
    assert(!a.open && a.ends.size()==2);
    s.sleep();
}

// 25G332 election stays out of mode 3. Apple learns direct parent and clock only from delivered announcements.
template<class Backend> void electedParent() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    a.install(s);
    a.activate(s);
    s.tick(4);
    assert(a.windows.size()==1 && a.windows.front().parent==a.mine);
    const MacAddress root{{2,0,5,6,7,8}};
    auto frame=a.neighbour(32);
    memcpy(frame.data()+64,root.bytes,6);
    s.injectAt(frame,6);
    s.tick();
    assert(a.heard.size()==1);
    a.elect(s,2);
    s.tick(6);
    assert(a.ends.size()==1 && a.open && a.windows.size()==2);
    const auto &w=a.windows.back();
    assert(w.number==32 && w.state==3 && w.parent==a.other && w.root==root);
    s.e.observe();
#ifdef WA_EVENT_PROBE
    const auto &probe=s.owner.discovery;
    assert(probe[69]==1 && probe[70]==1 && !probe[71] && !probe[72] && probe[77]==1);
    assert(probe[73]<65536 && probe[74]<65536);
#endif
    a.once(s);
    s.tick(4);
    const auto &out=s.access.broadcasts.back().bytes;
    // TLV 4 master is the two-hop root. Keep parent and root distinct in 41.
    assert(out.size()>=74 && out[30]==3 && !memcmp(out.data()+64,root.bytes,6));
    assert((out[72]&0xfc)==32 && !out[73]);
    // Self-election needs no new 229. Drop old parent and two-hop root without resetting time to zero.
    memcpy(a.sync+2,a.mine.bytes,6);
    uint8_t election[56]{};
    election[8]=1;
    memcpy(election+22,a.mine.bytes,6);
    s.request([&] {
        assert(!s.e.directRequest(true,134,a.sync));
        assert(!s.e.directRequest(true,155,election));
    });
    s.tick(6);
    assert(a.open && a.windows.back().number==32);
    for (unsigned i=0;a.windows.size()<3;++i) { assert(i<200); s.tick(); }
    assert(a.open && a.windows.back().number==40 && a.windows.back().channel==149 &&
           a.windows.back().state==2);
    assert(a.windows.back().parent==a.mine && a.windows.back().root==a.mine);
    a.once(s);
    s.tick(4);
    const auto &selfOut=s.access.broadcasts.back().bytes;
    assert(selfOut.size()>=74 && selfOut[30]==3 && !memcmp(selfOut.data()+64,a.mine.bytes,6));
    assert((selfOut[72]&0xfc)==40 && !selfOut[73]);
    a.activate(s,false);
    s.tick(5);
    s.sleep();
}

template<class Backend> void sameChannel() {
    Observer a;
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    a.install(s,true);
    const auto start=timer;
    a.activate(s);
    for (unsigned i=0;timer<start+220000000;++i) {
        assert(i<200);
        s.tick();
    }
    assert(a.windows.size()==1 && a.windows[0].channel==161 && a.ends.size()==1);
    assert(s.access.broadcasts.size()==2);
    for (const auto &f:s.access.broadcasts) assert(f.channel==161);
    assert(!s.access.dozeFrames && !s.access.wakeFrames && linkUp);
    a.activate(s,false);
    s.tick();
    s.exercise();
    s.sleep();
}
}
