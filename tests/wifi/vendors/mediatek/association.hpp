#pragma once
#include "air.hpp"
#include "tests/wifi/contract/receiver.hpp"
#include "targets/mediatek/machine.hpp"

namespace {
// MT7922-specific TX/RX descriptors, commands and firmware behavior.
struct AccessPoint : Air, WirelessAp {
    uint8_t programmed[6]{};
#ifdef WA_AWDL
    uint32_t rejectIdentity=0,rejectContext=0;
    std::function<bool(const uint8_t *,unsigned)> holdSwitch;
    ChannelSpec listeningOn() const {
        if (inScan || !lastChannel) return {};
        return {uint8_t(lastChannel<=14 ? 2 : 5),lastChannel,lastCenter,uint8_t(20u<<lastBw)};
    }
    bool peerReceived(const uint8_t *p,unsigned n) override {
        return !handset || handset(listeningOn(),p,n);
    }
    bool holdRemoval=false;
    unsigned removeCommands=0;
    bool secondary=false;
    unsigned standaloneTunes=0;
    uint8_t secondMac[6]{};
#endif
    bool deviceOn=false, interfaceOn=false, plainMiss=false, plainGroup1=false;
    uint8_t *inject(Card &card, const Bytes &v, unsigned key = 0, uint64_t pn = 0,
                mt76_cipher_type mode = MT_CIPHER_AES_CCMP, unsigned lane = 2,
                uint8_t actual = 0, int8_t level = -46,bool aggregate=false,const uint32_t *tick=nullptr) {
        if (pn && v.size()>=24 && (v[4]&1) && (!multicast || memcmp(v.data()+10,bssid,6))) return nullptr;
        // Direct sample 1b505632f1c3 preserves the 802.11 header with group mask 0x38, SEC_MODE=0,
        // RXD2 bit 25 set and bit 13 clear. Select it using only the firmware's second identity and received frame.
#ifdef WA_AWDL
        const uint8_t awdl[]={0,0x25,0,0xff,0x94,0x73};
        const bool direct=secondary && !pn && v.size()>=24 && (v[0]==8 || v[0]==0x88) &&
                          !(v[1]&0x43) && !memcmp(v.data()+16,awdl,6);
#else
        constexpr bool direct=false;
#endif
        // MT7922 capture with PTK installed shows plaintext AP unicast management/control with Group 1, SEC_MODE=4 and CM.
        const bool keyedPlain = !direct && !pn && unicastCipher && v.size()>=20 && !(v[4]&1) && !(v[1]&0x40);
        const bool group1 = direct || pn || plainGroup1 || keyedPlain;
        const auto offset = (group1 ? 48 : 32)+((direct || aggregate || tick) ? 8 : 0);
        auto *p = card.radio.record(card,lane,unsigned(offset+v.size()));
        p[3] = 2 << 3;
        p[4] = key ? 19 : 1;
        p[5] = group1 ? 0x28 : 0x20;
        p[6] = pn ? uint8_t(unsigned(mode) | (key<<5)) :
               keyedPlain ? uint8_t(unicastCipher | 0x80 | (plainGroup1 ? 0x60 : 0)) :
               (plainGroup1 ? 0x60 : 0);
        p[7] = pn ? 0x80 : 0;
        if (!pn && plainMiss) { p[6]|=0x80; p[7]|=1; }
        p[13] = actual ? actual : channel;
        if (direct) {
            p[5]|=0x10;
            p[11]|=2;
        }
        if (aggregate) {
            p[5]|=0x10;
            // Derive P-RXV from firmware BSS/RLM/STA commands only. Peer TX streams equal local RX streams.
            if (heBss) {
                const uint8_t nsts=peerTxStreams>1 ? 1 : 0;
                p[offset-8]=uint8_t(11u | (nsts<<7));
                p[offset-7]=uint8_t(rlmBw<<4);
                p[offset-5]=8; // HE_SU
            } else if (vhtBss) {
                const uint8_t nsts=peerTxStreams>1 ? 1 : 0;
                p[offset-8]=uint8_t(9u | (nsts<<7));
                p[offset-7]=uint8_t(rlmBw<<4);
                p[offset-5]=4; // VHT
            } else if (htBss && (rlmBw || peerTxStreams>1)) {
                p[offset-8]=peerTxStreams>1 ? 15 : 5;
                p[offset-7]=uint8_t(rlmBw<<4);
                p[offset-5]=2; // HT
            } else {
                p[offset-8]=5;
                p[offset-5]=2; // HT20 1SS
            }
        }
        if (pn) memcpy(p+24,&pn,6);
        else if (group1) memset(p+24,0x5a,16);
        if (tick) {
            p[5]|=0x10;
            memcpy(p+offset-16,tick,4);
        }
        p[offset-4] = uint8_t((level+110)*2);
        memcpy(p+offset,v.data(),v.size());
        return p;
    }
    void announce(Card &card) { inject(card,advertisement()); }
    void command(Card &card, const uint8_t *p, unsigned n) override {
#ifdef WA_AWDL
        // Device time from MCU channel command receipt to completion event.
        if (holdSwitch && n>64 && p[43]==1 && p[36]==0xed && p[41]==8 && associatedBss &&
            rlmChannel && p[64]!=rlmChannel && holdSwitch(p,n)) return;
        if (p[43]==7 && (p[34]==2 || p[34]==3) && p[48]==1) {
            assert(secondary && !inScan);
            if (p[34]==3 && n>=76 && !p[64]) {
                ++removeCommands;
                if (holdRemoval) {
                    // Real firmware can reject a synchronous UNI command. Preserve firmware tables on rejection.
                    assert(fault==Fault::None && p[49]<18 && directSta[p[49]].stage);
                    fault=Fault::Rejected;
                    Peer::command(card,p,n);
                    fault=Fault::None;
                    return;
                }
            }
            // After successful creation, reject association. The driver must remove the partial entry before retrying.
            if (rejectContext && p[34]==3 && n>=76 && p[64]==2 && shortWord(p+74)==1) {
                assert(fault==Fault::None && p[49]<18 && directSta[p[49]].stage==1);
                rejection=rejectContext;
                rejectContext=0;
                fault=Fault::Rejected;
                Peer::command(card,p,n);
                fault=Fault::None;
                rejection=1;
                return;
            }
            Peer::command(card,p,n);
            if (fault==Fault::None) directCommand(p+48,n-48,p[34],secondMac);
            return;
        }
        if (p[43]==7 && p[34]==1 && n==64 && p[48]==1 && rejectIdentity) {
            assert(fault==Fault::None);
            rejection=rejectIdentity;
            rejectIdentity=0;
            fault=Fault::Rejected;
            Peer::command(card,p,n);
            fault=Fault::None;
            rejection=1;
            return;
        }
#endif
        Air::command(card,p,n);
#ifdef WA_AWDL
        // Verify order from PM frames seen by the AP and firmware switch commands. Scans use the managed path.
        if (fault==Fault::None && visiting) assert(asleep && secondary);
        if (fault==Fault::None && p[43]==1 && p[36]==0xed && p[41]==8 && secondary && !associatedBss)
            ++standaloneTunes;
#endif
        if (fault==Fault::None && p[43]==7 && p[34]==1) {
            assert(n==64 && p[54]==12 && !p[57]);
#ifdef WA_AWDL
            if (p[48]==1) {
                assert(p[49]==0 && p[56]==!secondary && !memcmp(p+50,"\0\0\0\0",4));
                assert(deviceOn && interfaceOn && memcmp(p+58,programmed,6));
                if (secondary) assert(!memcmp(secondMac,p+58,6));
                assert(!secondBss);
                secondary=p[56];
                memcpy(secondMac,p+58,6);
                return;
            }
            if (p[56] && secondary) assert(memcmp(secondMac,p+58,6));
#endif
            if (!p[56]) assert(!interfaceOn && deviceOn && !memcmp(p+58,programmed,6));
            deviceOn=p[56];
            memcpy(programmed,p+58,6);
        }
        if (fault==Fault::None && p[43]==7 && p[34]==2 && n==84) {
            assert(deviceOn && p[54]==32);
            interfaceOn=p[56];
        }
        if (p[43]==0 && p[36]==3) {
#ifdef WA_AWDL
            assert(!secondBss);
#endif
            ++searches;
            // Deliver broadcasts only for channels in CE scan commands. Never fill gaps from the system request.
            const auto *body=p+64;
            assert(body[159]<=32 && body[826]<=32);
            const unsigned extra=body[224]|body[225]<<8;
            assert(extra<=600 && (body[2] || !extra));
            const bool random=body[6]&1;
            assert(body[6]==(random ? 0x21 : 0x20));
            if (random) assert(body[2] && (body[1116]&3)==2);
            else for (unsigned k=0;k<6;++k) assert(!body[1116+k]);
            uint8_t listening[197]{};
            for (unsigned i=0;i<scanCount;++i) {
                const auto *entry=i<body[159] ? body+160+2*i : body+830+2*(i-body[159]);
                const auto ch=entry[1];
                assert(ch && ch<sizeof listening && entry[0]==(ch<=14 ? 1 : 2));
                listening[ch]=body[2] ? 2 : 1;
                if (body[2] && ch==channel) probeRequest(body+226,extra);
                if (body[2]) hearProbe(ch,random ? body+1116 : deviceOn ? programmed : wlan::local);
                if (observed) observed->visit(ch,body[2]);
            }
            advertisements([&](const Bytes &frame,uint8_t ch,int8_t level) {
                if (ch<sizeof listening && listening[ch] && (frame[0]!=0x50 || listening[ch]==2))
                    inject(card,frame,0,0,MT_CIPHER_AES_CCMP,2,ch,level);
            });
        }
    }
    void air(Card &card, const uint8_t *p, unsigned n) override {
#ifdef WA_AWDL
        if ((submitted[1]&(1u<<24)) &&
            ((n>=40 && ((p[0]==0xd0 && p[24]==127) || (p[0]==8 && !p[1]))) ||
             (n>=42 && p[0]==0x88 && !p[1]) ||
             (n>=30 && p[0]==0xd0 && p[24]==3))) {
            assert(secondary && !memcmp(p+10,secondMac,6) && lastChannel && !inScan);
            if (*p==0xd0 && p[24]==127 && (p[4]&1)) overhear(listeningOn(),p,n);
            else direct(lastChannel,p,n);
            return;
        }
#endif
        assert(n>=24 && deviceOn && interfaceOn && !memcmp(p+10,programmed,6));
        lastAggregate=!(submitted[3]&(1u<<28));
        if (report!=NoSample && (submitted[5] & (1u<<10))) {
            assert((submitted[5]&255)>=3 && (p[0]==8 || p[0]==0x88));
            auto *r=card.radio.record(card,4,40);
            r[8]=0x4c; // Unicast OFDM at 54 Mbps
            r[9]=0x80;
            r[18]=1;
            r[23]=uint8_t(submitted[5]);
            if (report==Ht20Long) {
                assert(associatedBss && htBss);
                r[8]=0x87; // HT MCS 7, 1SS, 20 MHz
                card.bar[0x3811c]=0;
            } else if (report==Vht80Short) {
                assert(associatedBss && vhtBss && rlmBw==2);
                r[8]=9; r[9]=0x85; r[11]=0x40;
                card.bar[0x3811c]=1u<<14;
            } else if (report==He80Mid) {
                assert(associatedBss && heBss && rlmBw==2);
                r[8]=11; r[9]=0x86; r[11]=0x40; // HE SU, MCS 11, 2SS, 80 MHz
                card.bar[0x3811c]=1u<<28; // 1.6 us GI
            }
        }
        auto reply=receive(lastChannel,p,n);
        if (!reply.empty()) inject(card,reply,0,0,MT_CIPHER_AES_CCMP,2,lastChannel);
    }
};

struct Station : Receiver {
    Fixture f;
    Control control;
    Counters counts{};
    AccessPoint &access;
    RadioState radio{china};
    mt7922::Machine machine;
    Join join{};
    uint64_t now = 100;
    const uint8_t *localMac;
    Bytes network;
    bool closed = false;
    Station(AccessPoint &ap, Authenticator &keys)
        : access(ap), machine(f,f,radio,control,counts,*this,keys) {
        f.dataPages = rom::Rings::dataPages;
        f.card.peer = &ap;
        assert(control.apply(Step::Init,1) && machine.start(Origin::Cold));
        assert(radio.description().valid());
        memcpy(radio.address,machine.device.address.bytes,sizeof radio.address);
        join.length = 4;
        memcpy(join.name,"test",4);
        join.protection = ap.secured ? Protection::Personal : Protection::Open;
        localMac = radio.address;
        network.resize(60);
        memcpy(network.data(),router,6);
        memcpy(network.data()+6,localMac,6);
        network[12]=8; network[13]=6;
    }
    void step(unsigned delay=10000) {
        now += delay;
        assert(machine.session.update(now));
    }
    void connect(uint64_t id) {
        assert(machine.session.idle() && machine.session.join(id,join,now));
        for (unsigned i=0; i<12 && !machine.session.station().home().primary && machine.session.joining(); ++i) step();
    }
    void injectFrame(const Bytes &v,unsigned key=0,uint64_t pn=0) { access.inject(f.card,v,key,pn); }
    void announce() { access.announce(f.card); step(); }
    void scan(uint64_t id) {
        ScanPlan s{};
        s.method = ScanMethod::Active;
        assert(s.select(china) && machine.session.available());
        request = id;
        assert(machine.session.scan(id,s,now));
    }
    void close(Cause why) {
        assert(!closed);
        closed = true;
        assert(machine.shutdown(why) && f.released);
    }
    ~Station() { if (!closed) close(Cause::Offline); }
};
}
