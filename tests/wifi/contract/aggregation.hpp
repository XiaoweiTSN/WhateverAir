#pragma once
#include "reorder.hpp"
#include "bridge/station_setup.hpp"

namespace {
inline void back16(Bytes &p,unsigned v) {
    p.push_back(uint8_t(v));
    p.push_back(uint8_t(v>>8));
}
inline Bytes blockAction(const uint8_t *ap,const uint8_t *local,unsigned action,unsigned tid,
                         uint8_t dialog,unsigned width,unsigned value,unsigned timeout=0) {
    auto p=frame(ap,local,0xd0);
    p.insert(p.end(),{3,uint8_t(action)});
    if (action==2) {
        back16(p,(tid<<12)|(value ? 0x800 : 0));
        back16(p,37);
        return p;
    }
    p.push_back(dialog);
    if (action==1) back16(p,value);
    back16(p,(width<<6)|(tid<<2)|2);
    back16(p,timeout);
    if (!action) back16(p,value<<4);
    return p;
}

// WCL makes two decisions for 493. Gate requests on reported capabilities and verify both ends on air.
template<class Backend> void limitedAggregation() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    const bool offered=s.wcl.caps[14]&8;
    auto set=[&](unsigned limit,unsigned stopTx,IOReturn status=kIOReturnSuccess) {
        const uint32_t payload[]={limit,stopTx};
        s.request([&] { assert(s.e.configureLink(493,payload,sizeof payload)==status); });
    };
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    assert(offered);
#else
    assert(!offered);
#endif
    if (!offered) {
        set(1,0,kIOReturnUnsupported);
        s.sleep();
        return;
    }
    set(1,0,kIOReturnNotReady);
    ap.channel=1;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=ht20(1);
    s.connect();
    unsigned seen=0;
    auto next=[&](unsigned action) {
        s.tick(4);
        assert(ap.actions.size()>seen);
        auto f=ap.actions[seen++];
        assert(f.size()==(action==2 ? 30u : 33u) && f[24]==3 && f[25]==action);
        return f;
    };
    std::vector<Bytes> frames;
    ap.capture=&frames;
    auto send=[&] {
        size_t before=frames.size();
        s.queuePacket(echo(s.localMac,false));
        s.tick(3);
        assert(frames.size()==before+1 && frames.back()[0]==0x88 && !frames.back()[24]);
    };
    auto offer=[&](unsigned width) {
        send();
        auto f=next(0);
        assert(f[26] && (unsigned(f[27]|f[28]<<8)>>6)==width);
        return f[26];
    };
    auto answer=[&](uint8_t dialog) {
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,dialog,64,0));
        s.tick(3);
    };
    auto ask=[&](uint8_t dialog,unsigned width) {
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,dialog,64,23));
        auto f=next(1);
        assert(f[26]==dialog && !f[27] && !f[28] && (unsigned(f[29]|f[30]<<8)>>6)==width);
    };
    auto del=[&](bool tx) {
        const auto f=next(2);
        assert(!f[26] && f[27]==(tx ? 8 : 0) && f[28]==37 && !f[29]);
    };
    auto noMore=[&] { s.tick(5); assert(linkUp && ap.actions.size()==seen); };
    answer(offer(64));
    ask(8,64);
    assert(s.agreementWidth(true,0)==64 && s.agreementWidth(false,0)==64);
    send();
    assert(ap.lastAggregate);
    // Preserve in-flight packets. Tear down RX first, then TX after completion. Keep address maintenance working.
    s.holdNext();
    s.queuePacket(echo(s.localMac,false));
    s.tick(3);
    assert(ap.lastAggregate);
    set(1,0);
    del(false);
    assert(s.agreementWidth(true,0)==64 && !s.agreementWidth(false,0));
    s.transmit(arp(s.localMac,false));
    noMore();
    s.receipt(true);
    del(true);
    ask(9,8);
    answer(offer(8));
    assert(s.agreementWidth(true,0)==8 && s.agreementWidth(false,0)==8);
    set(1,0);
    set(2,0,kIOReturnBadArgument);
    set(0,2,kIOReturnBadArgument);
    noMore();
    send();
    assert(ap.lastAggregate);
    set(1,1);
    del(true);
    assert(!s.agreementWidth(true,0) && s.agreementWidth(false,0)==8);
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v.size()==97 && v[16]==2 && !v[17] && v[18]==1 && v[19]==8 && v[20]==1);
#endif
    for (unsigned i=0;i<3;++i) {
        send();
        assert(!ap.lastAggregate);
    }
    noMore();
    set(0,1);
    del(false);
    ask(10,64);
    noMore();
    set(0,0);
    s.tick(2);
    auto stale=offer(64);
    // A late AP response must not revive revoked TX BA.
    set(0,1);
    del(true);
    answer(stale);
    send();
    assert(!ap.lastAggregate);
    noMore();
    set(1,1);
    del(false);
    s.sleep();
    s.wake();
    s.connect();
    answer(offer(64));
    ask(11,64);
    assert(s.agreementWidth(true,0)==64 && s.agreementWidth(false,0)==64);
    s.sleep();
    s.wake();
    s.connect();
    // One ACK can trigger a pending request while another is outstanding. Cancel it without tearing down hardware.
    s.holdNext();
    send();
    send();
    noMore();
    set(0,1);
    s.tick(3);
    s.receipt(true);
    noMore();
    assert(!s.agreementWidth(true,0));
    s.sleep();
}

// Infer resumed aggregation solely from sequence numbers, actions and subsequent data seen by the AP.
// Final successful baProbe responses in e59eee792037 and caecf6bd5683 took 1181 and 1256 us with window 64.
// Failures, missing responses and opposite-direction action failures are injected, absent from the captures.
template<class Backend> void stationRetry() {
#if defined(WA_TX_BA) && defined(WA_HT20)
    enum Case { Failed, Silent, Denied37, Denied38, LateFailure, ReplyFailure };
    std::fflush(stdout);
    unsigned missing=0;
    for (auto scenario:{Failed,Silent,Denied37,Denied38,LateFailure,ReplyFailure}) {
#ifndef WA_RX_BA
        if (scenario==ReplyFailure) continue;
#endif
        auto host=networkHost<Backend>();
        auto &s=*host;
        auto &ap=s.access;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
        s.connect();
        std::vector<Bytes> frames;
        ap.capture=&frames;
        auto packet=[&](unsigned id) {
            const auto v=numberedEcho(s.localMac,uint16_t(id));
            const auto before=frames.size();
            s.queuePacket(v);
            s.tick(4);
            assert(frames.size()==before+1);
            const auto &f=frames.back();
            const unsigned offset=f[0]==0x88 ? 32 : 30;
            assert(f.size()==v.size()+offset-12 && !memcmp(f.data()+offset,v.data()+12,v.size()-12));
        };
        auto response=[&](uint8_t dialog,unsigned code,unsigned us=1181) {
            timer+=us*1000ull;
            s.injectFrame(blockAction(ap.address,s.localMac,1,0,dialog,64,code));
            s.tick(2);
        };
        auto advance=[&](unsigned us) {
            timer+=us*1000ull;
            s.announce();
            s.tick(2);
        };
        const bool hold=scenario==Failed || scenario==LateFailure;
        if (hold) s.holdNext();
        packet(1);
        if (hold) {
            assert(ap.actions.empty());
            s.receipt(true);
            s.holdNext();
            s.tick(3);
        }
        assert(ap.actions.size()==1 && ap.actions[0][25]==0 && ap.actions[0][26]);
        const auto old=ap.actions[0][26];
        if (scenario==ReplyFailure || scenario==LateFailure) {
            if (scenario==ReplyFailure) {
                s.holdNext();
                s.injectFrame(blockAction(ap.address,s.localMac,0,0,141,64,100));
                s.tick(3);
                assert(ap.actions.size()==2 && ap.actions[1][25]==1 && ap.actions[1][26]==141);
                s.receipt(false);
                s.tick(2);
            }
            response(old,0);
            if (scenario==LateFailure) { s.receipt(false); s.tick(2); }
            packet(2);
            assert(ap.lastAggregate && frames.back()[0]==0x88 && s.agreementWidth(true,0)==64);
        } else {
            unsigned next=2;
            if (scenario==Failed) {
                s.receipt(false);
                s.tick(2);
            } else if (scenario==Silent) {
                packet(next++);
                assert(frames.back()[0]==8 && !ap.lastAggregate);
                advance(1001000);
            } else {
                response(old,scenario==Denied37 ? 37 : 38);
                for (;next<6;++next) {
                    packet(next);
                    assert(frames.back()[0]==0x88 && !ap.lastAggregate && ap.actions.size()==1);
                }
                advance(3001000);
            }
            assert(ap.actions.size()==1 && !s.agreementWidth(true,0));
            packet(next++);
            const auto &f=frames.back();
            if (ap.actions.size()!=2 || f[0]!=0x88) {
                ++missing;
                std::fprintf(stderr,"FAIL P1-B/%s  Missing new request after data ACK, actions %zu, frame type %02x\n",
                    scenario==Failed ? "failed" : scenario==Silent ? "silent" :
                    scenario==Denied37 ? "37" : "38",ap.actions.size(),f[0]);
            } else {
                const auto &req=ap.actions[1];
                const auto fresh=req[26];
                const auto ssn=unsigned(req[31]>>4)|(unsigned(req[32])<<4);
                const auto prev=unsigned(f[22]>>4)|(unsigned(f[23])<<4);
                assert(!req[25] && fresh && fresh!=old && ssn==prev+1);
                response(old,37);
                assert(!s.agreementWidth(true,0));
                response(fresh,0,1256);
                response(old,38);
                packet(next);
                const auto &v=frames.back();
                assert(v[0]==0x88 && ap.lastAggregate && s.agreementWidth(true,0)==64);
                assert((unsigned(v[22]>>4)|(unsigned(v[23])<<4))==ssn && ap.actions.size()==2);
            }
        }
        assert(linkUp && ap.joins==1);
        ap.capture=nullptr;
        s.sleep();
    }
    assert(!missing);
    puts("STA traffic passed request failure, timeout, status 37/38, late and reverse ACK isolation, and fresh SSN checks");
#endif
}

// Default builds skip startTx and reserveRx. The AP accepts only after receiving a request on air.
template<class Backend> void automaticBlockAck() {
#ifdef WA_BA_PROBE
    // A 2.4 GHz candidate can send different HT information in its beacon and association response.
    for (unsigned kind=1;kind<=10;++kind) {
        auto bytes=ht20(1);
        switch (kind) {
        case 2: bytes.erase(bytes.begin(),bytes.begin()+28); break;
        case 3: bytes.resize(28); break;
        case 4: bytes.pop_back(); break;
        case 5: bytes[2]=8; break;
        case 6: bytes[5]=0; break;
        case 7: bytes[30]=6; break;
        case 8: bytes[37]=1; break;
        case 9: bytes.push_back(45); bytes.push_back(0); break;
        case 10: bytes.push_back(61); bytes.push_back(0); break;
        }
        assert(wa_wifi_ht_evidence(bytes.data(),bytes.size(),1)==kind);
        assert(wa_wifi_ht(bytes.data(),bytes.size(),1).active()==(kind==1));
    }
#endif
#ifdef WA_SCHEDULE
    const bool full=!strcmp(WA_SCHEDULE,"ht20") || !strcmp(WA_SCHEDULE,"vht80") || !strcmp(WA_SCHEDULE,"he80") ||
                    !strcmp(WA_SCHEDULE,"discovery");
    const bool tx=full || !strcmp(WA_SCHEDULE,"ht20-tx");
    const bool ht=tx || !strcmp(WA_SCHEDULE,"ht20-single");
#else
    const bool full=false,tx=false,ht=false;
#endif
    enum Condition { Accept, Decline, Silent, NoHt, NoQos };
    for (auto condition:{Accept,Decline,Silent,NoHt,NoQos}) {
        auto host=networkHost<Backend>();
        auto &s=*host;
        auto &ap=s.access;
        if (condition==Accept) ap.channel=1;
        ap.advertisedQos=wmmParams();
        ap.advertisedHt=ht20(ap.channel);
        if (condition!=NoHt) ap.acceptedHt=ap.advertisedHt;
        if (condition!=NoQos) ap.acceptedQos=ap.advertisedQos;
        const bool qos=ht && condition!=NoQos, active=qos && condition!=NoHt;
        s.connect();
        assert(ap.requestedHt==ht && ap.requestedQos==ht && ap.actions.empty());
        s.transmit(arp(s.localMac,false));
        assert(ap.actions.empty());
        std::vector<Bytes> sent;
        ap.capture=&sent;
        s.holdNext();
        s.queuePacket(numberedEcho(s.localMac,1));
        s.tick(4);
        assert(sent.size()==1 && sent[0][0]==(qos ? 0x88 : 8) && !ap.lastAggregate && ap.actions.empty());
        s.receipt(true);
        s.tick(3);
        const bool requesting=tx && active;
        assert(ap.actions.size()==unsigned(requesting));
        bool accepted=requesting && condition==Accept;
        if (requesting) {
            const auto req=ap.actions.front();
            assert(req.size()==33 && req[25]==0 && req[26] && req[27]==2 && req[28]==16 &&
                   !req[29] && !req[30] && req[31]==16 && !req[32]);
            // The second packet must beat the one-second timeout. The AP checks the TID sequence only from received frames.
            const auto single=numberedEcho(s.localMac,23);
            s.queuePacket(single);
            s.tick(3);
            assert(sent.size()==2 && sent[1][0]==8 && !ap.lastAggregate);
            assert(sent[1].size()==single.size()+18 && !memcmp(sent[1].data()+30,single.data()+12,single.size()-12));
            s.transmit(arp(s.localMac,false)); // Waiting for ADDBA on this TID must not starve address maintenance.
            assert(sent.size()==3 && sent.back()[0]==8);
            if (condition==Silent) {
                timer+=1001000000;
                s.announce();
                s.tick(3);
            }
            s.injectFrame(blockAction(ap.address,s.localMac,1,0,req[26],16,condition==Decline ? 37 : 0));
            s.tick(2);
        }
        s.queuePacket(numberedEcho(s.localMac,2));
        s.tick(4);
        assert(sent.size()==(requesting ? 4u : 2u) && sent.back()[0]==(qos ? 0x88 : 8));
        if (requesting) assert(sent.back()[22]==16 && !sent.back()[23]);
        const bool retried=requesting && condition==Silent;
        const auto requests=unsigned(requesting)+unsigned(retried);
        assert(ap.lastAggregate==accepted && ap.actions.size()==requests);
        if (retried) {
            const auto &retry=ap.actions.back();
            assert(!retry[25] && retry[26]!=ap.actions.front()[26] && retry[31]==32 && !retry[32]);
            s.injectFrame(blockAction(ap.address,s.localMac,1,0,retry[26],16,0));
            s.tick(2);
            accepted=true;
        }
        if (active) {
            s.injectFrame(blockAction(ap.address,s.localMac,0,0,43,32,4095));
            s.tick(2);
            assert(ap.actions.size()==requests+unsigned(full));
            if (full) {
                const auto &response=ap.actions.back();
                assert(response.size()==33 && response[25]==1 && response[26]==43 &&
                       !response[27] && !response[28] && response[29]==2 && response[30]==8);
                auto a=echo(s.localMac,true), b=a;
                b.back()^=1;
                const auto count=s.bsd.delivered;
                s.injectFrame(numbered(ap.address,b,0,0,false));
                s.tick();
                assert(s.bsd.delivered==count);
                s.injectFrame(numbered(ap.address,a,0,4095,false));
                s.tick();
                assert(s.bsd.delivered==count+2 && s.bsd.last==b);
            }
        }
        const auto actions=ap.actions.size();
        s.queuePacket(numberedEcho(s.localMac,3));
        s.tick(4);
        assert(ap.lastAggregate==accepted && ap.actions.size()==actions);
#ifdef WA_HT20
        s.observe();
        const auto &link=s.metrics.link;
        assert(link.wmm==qos && link.htMcs==(active ? 255u : 0u));
        assert(link.txBa==accepted && link.rxBa==(full && active));
        assert(link.txRequest==requests && link.txGranted==accepted);
        assert(link.txRefused==(requesting && condition==Decline) &&
               link.txExpired==(requesting && condition==Silent));
        assert(link.rxRequest==(full && active) && link.rxGranted==(full && active) && !link.rxRefused);
        assert(link.txQos==(qos ? 3u : 0u) && link.txEligible==(retried ? 1u : accepted ? 2u : 0u));
        assert(link.rxWindow==(full && active ? 2u : 0u) && link.rxQos==link.rxWindow);
        assert(!link.rxDetails && !link.rxAmpdu && !link.rxHt20);
#ifdef WA_BA_PROBE
        const auto &probe=s.io.engine.diagnostics.ba;
        s.e.observe();
        const auto &published=s.owner.negotiation;
        assert(published[0]==1 && published[1]==255 && published[2]==1 &&
               published[3]==(condition==NoHt ? 2u : 1u) && published[25]==s.e.snapshot.generation);
        assert(probe.offered==255 && probe.beacon==1 && probe.association==(condition==NoHt ? 2u : 1u));
        assert(probe.txMask==requesting && probe.txOk==requests && !probe.txFail);
        assert(probe.singles==requesting && probe.requests==active && probe.responses==requests);
        assert(probe.unmatched==(requesting && condition==Silent));
        if (requesting && condition==Decline) assert(probe.lastCode==37);
        if (active) {
            auto invalid=blockAction(ap.address,s.localMac,1,0,7,16,0);
            invalid[4]^=2;
            s.injectFrame(invalid);
            s.tick(2);
            assert(probe.rejected==1 && probe.lastRejectSize==33 && probe.lastMismatch==1);
            assert(probe.actions==requests+2 && probe.responses==requests);
            assert(ap.actions.size()==actions);
        }
#endif
#endif
        ap.capture=nullptr;
        s.sleep();
#ifdef WA_HT20
        assert(!link.txBa && !link.rxBa && !link.txRequest && !link.wmm && !link.htMcs);
#ifdef WA_BA_PROBE
        assert(!probe.offered && !probe.actions && !probe.singles && !probe.txMask && !probe.association);
#endif
#endif
        if (condition!=Accept) continue;
        s.wake();
        s.connect();
        s.queuePacket(numberedEcho(s.localMac,4));
        s.tick(3);
        assert(ap.requestedHt==ht && ap.actions.size()==actions+unsigned(tx));
        if (tx) assert(ap.actions.back()[26]!=ap.actions.front()[26]);
        s.sleep();
    }
    puts("Startup passed automatic BA, rejection, silence, late response, fallback, address maintenance and wake recovery");
}

// Freeze only the negotiated sequence. Address maintenance, single data frames and other ACs can use home.
template<class Backend> void scanDuringNegotiation() {
#ifdef WA_TX_BA
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    s.connect();
    timer+=250000000;
    std::vector<Bytes> frames;
    ap.capture=&frames;
    s.queuePacket(numberedEcho(s.localMac,1));
    s.tick(3);
    assert(frames.size()==1 && ap.actions.size()==1 && ap.actions[0][25]==0);
    const auto scans=ap.searches;
    s.requestScan({1,161});
    s.queuePacket(numberedEcho(s.localMac,2));
    s.queuePacket(arp(s.localMac,false));
    s.tick(3);
    assert(frames.size()==3 && frames[1][0]==8 && frames[2][0]==8 && ap.searches==scans);
    assert(frames[1][31]==6 && frames[2][31]==0);
    s.receive(gatewayReply(frames[1]));
    assert(s.bsd.last==arp(s.localMac,true));
    Frame other{};
    const auto payload=numberedEcho(s.localMac,3);
    other.len=payload.size();
    memcpy(other.buf,payload.data(),payload.size());
    other.trafficClass=2;
    s.bsd.submit(other);
    s.tick(2);
    assert(frames.size()==4 && frames.back()[0]==0x88 && frames.back()[24]==5);
    s.bsd.submit(other);
    s.tick(3);
    assert(frames.size()==5 && frames.back()[0]==8 && !ap.lastAggregate);
    assert(ap.searches==scans && s.scanStatus.empty());
    timer+=1001000000;
    s.announce();
    for (unsigned i=0;i<100 && s.scanStatus.empty();++i) s.tick();
    assert(s.scanStatus.size()==1 && !s.scanStatus[0] && ap.searches>scans && linkUp);
    s.queuePacket(numberedEcho(s.localMac,4));
    s.tick(4);
    assert(frames.size()==6 && frames.back()[0]==0x88 && !frames.back()[24] && !ap.lastAggregate);
    ap.capture=nullptr;
    s.sleep();
    puts("Scans queued during BA negotiation allow ARP and other classes through, then complete and restore queues on negotiation timeout");
#endif
}

// The first scan slice often starts tens of ms after link readiness. A concurrent AP BA request must also finish.
template<class Backend> void blockAckBeforeDeparture() {
#ifdef WA_SCHEDULE
    const char *sched=WA_SCHEDULE;
    if (strcmp(sched,"ht20") && strcmp(sched,"vht80") && strcmp(sched,"he80") &&
        strcmp(sched,"discovery")) return;
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    s.connect();
    const auto searches=ap.searches;
    timer+=30000000;
    s.requestScan({1,161});
    s.tick(2);
    assert(s.scanStatus.empty() && ap.searches==searches);
    s.injectFrame(blockAction(ap.address,s.localMac,0,0,42,16,10));
    s.tick(2);
    assert(ap.actions.size()==1 && ap.actions[0][25]==1 && ap.actions[0][26]==42 && !ap.actions[0][27]);
    assert(s.scanStatus.empty() && ap.searches==searches && linkUp);
    s.queuePacket(numberedEcho(s.localMac,1));
    s.tick(2);
    assert(ap.actions.size()==1 && ap.last[0]==0x88 && !ap.lastAggregate);
    for (unsigned i=0;i<100 && (s.scanStatus.empty() || ap.actions.size()<2);++i) s.tick();
    assert(s.scanStatus.size()==1 && !s.scanStatus.back() && ap.searches>searches && linkUp);
    assert(ap.actions.size()==2 && ap.actions.back()[25]==0);
    s.sleep();
    puts("STA answered the AP's BA request before the first scan slice, sent its own on return and delivered the full scan");
#endif
}

// Only the owner selected at startup negotiates each exchange. TX and RX delegation are independent.
template<class Backend> void agreementOwners() {
    using B=BlockAckPolicy;
    static_assert(sizeof(StationSetup<StationMode::Ht,B::Device,B::Device>)==
                  sizeof(StationSetup<StationMode::Ht>));
    static_assert(sizeof(StationSetup<StationMode::Ht>)<sizeof(RxStream));
    constexpr B::Owner choices[]={B::Disabled,B::Host,B::Device};
    for (auto send:choices) for (auto receive:choices) {
        const B role{send,receive};
        auto memory=std::make_unique<RxStream>();
        Desktop<Backend> d(Backend::defaults(),role);
        auto &hw=*d.machine;
        auto &ap=d.access;
        auto changed=d.radio.description();
        changed.blockAck.rx=role.rx==B::Device ? B::Disabled : B::Device;
        assert(!d.radio.identify(changed));
        changed.blockAck={role.tx==B::Device ? B::Disabled : B::Device,role.rx};
        assert(!d.radio.identify(changed));
        changed.blockAck={B::Owner(3),role.rx};
        assert(!changed.valid());
        hw.mode=StationMode::Ht20;
        ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        d.associate(commandFor(ap.address));
        d.run(12);
        d.announce();
        const Flow q{d.link,{Interface::Station,0,3}};
        const bool tx=role.tx==B::Host,rx=role.rx==B::Host;
        assert(hw.reserveRx(q,8,*memory)==rx);
        assert(hw.openRx(q,77,ap.channel,0,8,*memory)==(role.rx==B::Device));
        auto p=echo(d.localMac,false);
        assert(hw.send(q,d.now,p.data(),unsigned(p.size()))==Offer::Queued);
        d.step();
        assert(ap.actions.size()==unsigned(tx));
        if (!tx) assert(!hw.startTx(q,8));
        else assert(!ap.actions[0][25] && (ap.actions[0][27]&63)==14);
        auto inject=[&](unsigned action,unsigned token,unsigned value) {
            d.injectFrame(blockAction(ap.address,d.localMac,action,3,token,8,value));
            d.step(50);
        };
        inject(1,tx ? ap.actions[0][26] : 7,0);
        inject(0,21,101);
        assert(ap.actions.size()==unsigned(tx)+unsigned(rx));
        if (rx) assert(ap.actions.back()[25]==1 && ap.actions.back()[26]==21 && !ap.actions.back()[27]);
        assert(memory->bound()==(role.rx!=B::Disabled));
        inject(2,0,1);
        assert(memory->bound()==(role.rx==B::Device));
        assert(hw.closeRx(q,77)==(role.rx==B::Device));
        inject(2,0,0);
        d.step(1000001);
        assert(ap.actions.size()==unsigned(tx)+unsigned(rx) && !memory->bound());
    }
    puts("All nine TX/RX BA ownership pairs passed. Managed windows were released only by the original generation");
}

// Infer state from simulated AP requests, responses, data and simulated hardware aggregation permission.
template<class Backend> void negotiateBlockAck() {
    auto memory=std::make_unique<RxStream>();
    Desktop<Backend> d(Backend::defaults(),{BlockAckPolicy::Host,BlockAckPolicy::Host});
    auto &hw=*d.machine;
    auto &ap=d.access;
    hw.mode=StationMode::Ht20;
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    d.associate(commandFor(ap.address));
    d.run(12);
    d.announce();
    auto flow=[&](uint8_t tid) { return Flow{d.link,{Interface::Station,0,tid}}; };
    auto send=[&](uint8_t tid,bool enabled) {
        // Hold a successful completion. Both explicit and automatic negotiation must await the TID's data returns.
        if (tid==3 && !enabled) d.radio.holdNext();
        auto p=echo(d.localMac,false);
        assert(hw.pull(flow(tid),false)==Pull::All);
        assert(hw.send(flow(tid),d.now,p.data(),unsigned(p.size()))==Offer::Queued);
        d.step();
        assert(ap.last[0]==0x88 && ap.last[24]==tid && ap.lastAggregate==enabled);
    };
    const auto q=flow(3);
    auto action=[&](unsigned code,uint8_t token,unsigned width,unsigned value,unsigned timeout=0) {
        return blockAction(ap.address,d.localMac,code,3,token,width,value,timeout);
    };
    auto inject=[&](const Bytes &p) {
        d.injectFrame(p);
        d.step(50);
    };
    send(3,false);
    assert(!hw.startTx(q,65) && !hw.startTx(flow(9),8));
    auto request=[&](unsigned sn) {
        auto before=ap.actions.size();
        assert(hw.startTx(q,32) && !hw.startTx(q,8));
        d.step();
        assert(ap.actions.size()==before);
        d.radio.receipt(true);
        d.step();
        assert(ap.actions.size()==before+1);
        const auto &v=ap.actions.back();
        assert(v.size()==33 && !v[25] && v[26] && v[27]==14 && v[28]==8 &&
               !v[29] && !v[30] && v[31]==uint8_t(sn<<4) && v[32]==sn>>4);
        assert(hw.pull(q,false)==Pull::All && !hw.available());
        return v[26];
    };
    auto token=request(1);
    d.radio.holdNext();
    send(0,false); // Other TIDs on the same AC may transmit and negotiate independently.
    d.radio.receipt(true);
    d.step();
    assert(ap.actions.size()==2 && !ap.actions.back()[25] && !(ap.actions.back()[27]&0x3c));
    inject(blockAction(ap.address,d.localMac,1,0,ap.actions.back()[26],16,37));
    inject(action(1,token+1,16,0));
    auto wrong=action(1,token,16,0);
    wrong[10]^=2;
    inject(wrong);
    d.radio.injectAt(action(1,token,16,0),149);
    d.step();
    wrong=action(1,token,16,0);
    wrong.pop_back();
    inject(wrong);
    wrong=action(1,token,16,0);
    wrong.push_back(159); // Reject a one-byte trailing fragment.
    inject(wrong);
    wrong=action(1,token,16,0);
    wrong.insert(wrong.end(),{159,2,0}); // Reject a truncated ADDBA Extension IE.
    inject(wrong);
    assert(hw.pull(q,false)==Pull::All);
    auto plain=echo(d.localMac,false);
    assert(hw.send(q,d.now,plain.data(),unsigned(plain.size()))==Offer::Queued);
    d.step();
    assert(ap.last[0]==8 && !ap.lastAggregate); // Invalid responses must not enable aggregation.
    inject(action(1,token,16,37));
    send(3,false);
    auto stale=token;
    token=request(2);
    assert(stale!=token);
    inject(action(1,stale,16,0));
    assert(hw.pull(q,false)==Pull::All);
    assert(hw.send(q,d.now,plain.data(),unsigned(plain.size()))==Offer::Queued);
    d.step();
    assert(ap.last[0]==8 && !ap.lastAggregate);
    d.step(1000001);
    inject(action(1,token,16,0));
    send(3,false);
    token=request(3);
    // A Wi-Fi 6 AP may append an ADDBA Extension IE (tag 159) to its response.
    auto extended=action(1,token,16,0);
    extended.insert(extended.end(),{159,1,0});
    inject(extended);
    inject(action(1,token,16,0));
    send(3,true);
    send(0,false);
    assert(!hw.startTx(q,8));
    auto response=[&](unsigned status,unsigned width,unsigned dialog=21) {
        const auto &v=ap.actions.back();
        assert(v.size()==33 && v[25]==1 && v[26]==dialog && v[27]==status && !v[28] &&
               (unsigned(v[29]|v[30]<<8)>>6)==width && (v[29]&63)==14);
    };
    inject(action(0,21,16,101));
    response(37,0); // Explicitly reject when no reorder buffer is available.
    assert(hw.reserveRx(q,8,*memory) && !hw.reserveRx(flow(0),8,*memory));
    // Managed callbacks cannot borrow TIDs or buffers assigned to host negotiation.
    auto external=std::make_unique<RxStream>();
    assert(!hw.openRx(flow(0),77,ap.channel,1,8,*memory));
    assert(!hw.openRx(q,78,ap.channel,1,8,*external));
    auto invalid=action(0,21,16,101);
    invalid[27]&=~2;
    inject(invalid);
    response(38,0);
    // Ignore protected ADDBA requests and truncated +HTC without replying.
    const auto beforeInvalid=ap.actions.size();
    auto badReq=action(0,21,16,101);
    badReq[1]|=0x40;
    inject(badReq);
    badReq=action(0,21,16,101);
    badReq[1]|=0x80;
    badReq.resize(27);
    inject(badReq);
    assert(ap.actions.size()==beforeInvalid);
    // Accept valid +HTC (4-byte HT Control) followed by an ADDBA Extension IE.
    auto htcReq=action(0,21,16,101);
    htcReq[1]|=0x80;
    htcReq.insert(htcReq.begin()+24,{0,0,0,0});
    htcReq.insert(htcReq.end(),{159,1,0});
    inject(htcReq);
    response(0,8);
    auto count=d.incoming;
    auto down=echo(d.localMac,true);
    inject(numbered(ap.address,down,3,102,false));
    assert(d.incoming==count);
    inject(action(0,21,16,101)); // Duplicate ADDBA must preserve buffered 102.
    response(0,8);
    inject(numbered(ap.address,down,3,101,false));
    assert(d.incoming==count+2);
    // 104 awaits 103. After peer revocation, restarting at 103 must not release stale 104.
    inject(numbered(ap.address,down,3,104,false));
    assert(d.incoming==count+2);
    inject(action(2,0,0,1)); // The AP initiated. Tear down local RX only.
    assert(!memory->bound());
    send(3,true);
    inject(action(0,22,8,103));
    response(0,8,22);
    inject(numbered(ap.address,down,3,103,false));
    assert(d.incoming==count+3);
    inject(numbered(ap.address,down,3,104,false));
    assert(d.incoming==count+4);
    d.radio.holdNext();
    send(3,true);
    inject(action(2,0,0,0));
    assert(hw.pull(q,false)==Pull::Priority && !hw.available());
    send(0,false);
    d.radio.receipt(false);
    d.step();
    d.radio.duplicateReceipt(true);
    d.step();
    send(3,false);
    assert(memory->bound());
    token=request(7);
    inject(action(1,token,16,0,10));
    d.step(11000);
    assert(ap.actions.back()[25]==2 && ap.actions.back()[27]==0x38 && ap.actions.back()[28]==39);
    send(3,false);
    // A new QoS frame is still in hardware. An older single-frame completion cannot lift its teardown guard.
    token=request(8);
    d.radio.holdNext();
    assert(hw.send(q,d.now,plain.data(),unsigned(plain.size()))==Offer::Queued);
    d.step();
    assert(ap.last[0]==8 && !ap.lastAggregate);
    inject(action(1,token,16,0));
    d.radio.holdData();
    send(3,true);
    assert(ap.last[22]==128 && !ap.last[23]);
    d.radio.receipt(true);
    d.step();
    inject(action(2,0,0,0));
    assert(hw.pull(q,false)==Pull::Priority && !hw.available());
    d.radio.completeOne();
    d.step();
    assert(hw.pull(q,false)==Pull::All && hw.available());
    // Exercise RX BA idle expiry with frontend backpressure on the first or a later frame across 4095 -> 0.
    // Tear down once and send DELBA(39) once. Drain Retiring losslessly unless disconnected.
    auto taggedDown=[&](uint8_t tag) {
        auto p=echo(d.localMac,true);
        p.back()^=tag;
        return p;
    };
    for (unsigned freeSlots:{0u,1u}) {
        inject(action(0,23+freeSlots,8,4094,10));
        response(0,8,23+freeSlots);
        assert(memory->bound());
        const auto p4095=taggedDown(uint8_t(0x11+freeSlots*0x10));
        const auto p0=taggedDown(uint8_t(0x12+freeSlots*0x10));
        const auto p1=taggedDown(uint8_t(0x13+freeSlots*0x10));
        inject(numbered(ap.address,p4095,3,4095,false));
        inject(numbered(ap.address,p0,3,0,false));
        inject(numbered(ap.address,p1,3,1,false));
        assert(d.worker.incoming.size()==0);
        // Fill the frontend's 48-slot RX ring except freeSlots. An unpublished link makes receiveReady() false when full.
        const auto filler=echo(d.localMac,true);
        while (d.worker.incoming.available())
            assert(d.worker.incoming.put(d.link,filler.data(),unsigned(filler.size())));
        for (unsigned k=0;k<freeSlots;++k) d.worker.incoming.pop();
        d.worker.published=0;
        const auto delbaBefore=ap.actions.size();
        const auto deliveredBefore=d.incoming;
        d.now+=11000;
        assert(hw.update(d.now));
        // Send DELBA(39) once on expiry. Keep RxStream and block scanning until delivery completes.
        assert(ap.actions.size()==delbaBefore+1 && ap.actions.back()[25]==2 && ap.actions.back()[28]==39);
        assert(memory->bound() && !hw.available() && !d.worker.incoming.available());
        // Sustained backpressure must neither lose frames nor repeat DELBA(39) or hardware teardown.
        d.now+=1000;
        assert(hw.update(d.now));
        assert(ap.actions.size()==delbaBefore+1 && memory->bound());
        // Free one slot at a time and deliver 4095 -> 0 -> 1 without loss.
        std::vector<Bytes> drained;
        const auto popOne=[&] {
            const auto *pkt=d.worker.incoming.peek();
            assert(pkt);
            drained.emplace_back(pkt->bytes,pkt->bytes+pkt->size);
            d.worker.incoming.pop();
        };
        for (unsigned step=0;step<3-freeSlots;++step) {
            popOne();
            d.now+=1000;
            assert(hw.update(d.now));
            assert(ap.actions.size()==delbaBefore+1);
            assert(memory->bound()==(step+1<3-freeSlots));
        }
        assert(!memory->bound());
        while (d.worker.incoming.size()) popOne();
        assert(drained.size()==48-freeSlots+3);
        assert(drained[drained.size()-3]==p4095 && drained[drained.size()-2]==p0 && drained[drained.size()-1]==p1);
        d.worker.published=d.link;
        d.now+=1000;
        assert(hw.update(d.now));
        assert(!memory->bound() && hw.available() && ap.actions.size()==delbaBefore+1);
        assert(d.incoming==deliveredBefore);
    }
    // Disconnect during Retiring discards pending frames and frees slots without stale delivery or extra DELBA(39).
    {
        inject(action(0,25,8,4094,10));
        response(0,8,25);
        const auto pDrop=taggedDown(0x55);
        inject(numbered(ap.address,pDrop,3,4095,false));
        const auto filler=echo(d.localMac,true);
        while (d.worker.incoming.available())
            assert(d.worker.incoming.put(d.link,filler.data(),unsigned(filler.size())));
        d.worker.published=0;
        const auto delbaBefore=ap.actions.size();
        d.now+=11000;
        assert(hw.update(d.now));
        assert(ap.actions.size()==delbaBefore+1 && memory->bound());
        d.stop();
        assert(!memory->bound() && ap.actions.size()==delbaBefore+1);
        while (d.worker.incoming.size()) {
            const auto *pkt=d.worker.incoming.peek();
            assert(pkt && (pkt->size!=pDrop.size() || memcmp(pkt->bytes,pDrop.data(),pDrop.size())!=0));
            d.worker.incoming.pop();
        }
    }
    puts("BA passed requests, rejection, late replies, independent directions on one TID, buffer retention on duplicates, liveness under timeout backpressure and directional teardown");
}
}
