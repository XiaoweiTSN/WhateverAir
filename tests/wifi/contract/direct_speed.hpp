#pragma once
#include "skywalk_data.hpp"
#include "bridge/block_ack.hpp"

namespace discovery_tests {
namespace direct_speed {

inline Bytes directBaAction(const MacAddress &from,const MacAddress &to,const uint8_t *bssid,
                            unsigned action,unsigned tid,uint8_t dialog,unsigned width,
                            unsigned value,unsigned timeout=0,bool remoteBssid=false) {
    Bytes p(24,0);
    p[0]=0xd0;
    memcpy(p.data()+4,to.bytes,6);
    memcpy(p.data()+10,from.bytes,6);
    memcpy(p.data()+16,remoteBssid ? from.bytes : bssid,6);
    p.insert(p.end(),{3,uint8_t(action)});
    if (action==2) {
        p.push_back(uint8_t(((tid<<12)|(value ? 0x800u : 0u))&0xff));
        p.push_back(uint8_t(((tid<<12)|(value ? 0x800u : 0u))>>8));
        p.push_back(37);
        p.push_back(0);
        return p;
    }
    p.push_back(dialog);
    if (action==1) {
        p.push_back(uint8_t(value));
        p.push_back(uint8_t(value>>8));
    }
    const unsigned param=(width<<6)|(tid<<2)|2u;
    p.push_back(uint8_t(param));
    p.push_back(uint8_t(param>>8));
    p.push_back(uint8_t(timeout));
    p.push_back(uint8_t(timeout>>8));
    if (!action) {
        const unsigned ssn=value<<4;
        p.push_back(uint8_t(ssn));
        p.push_back(uint8_t(ssn>>8));
    }
    return p;
}

inline Bytes compressedBar(const MacAddress &from,const MacAddress &to,unsigned tid,unsigned ssn) {
    Bytes p(20,0);
    p[0]=0x84;
    memcpy(p.data()+4,to.bytes,6);
    memcpy(p.data()+10,from.bytes,6);
    p[16]=4;
    p[17]=uint8_t(tid<<4);
    p[18]=uint8_t((ssn<<4)&0xf0);
    p[19]=uint8_t(ssn>>4);
    return p;
}

inline Bytes qosData(const DataManager &h,const Bytes &eth,unsigned seq,unsigned tid=0,bool retry=false) {
    auto f=h.airData(eth,true);
    f[1]=retry ? 8 : 0;
    f[22]=uint8_t((seq<<4)&0xf0);
    f[23]=uint8_t((seq>>4)&0xff);
    f[24]=uint8_t(tid&7);
    f[25]=0;
    return f;
}

inline Bytes peerWideAnnouncement(const DataManager &h,const uint8_t (&channels)[16],
                                  const uint8_t (&classes)[16],bool withHt,bool withVht,bool ht40=true) {
    auto v=phone::mi(h.other,h.mine,reinterpret_cast<const uint8_t *>(h.bssid)+4,
                     uint8_t(h.expectedChannel),channels,classes,withHt,withVht,ht40);
    h.localTree.stamp(v,timer/1000);
    return v;
}

inline void wideSlots(Observer &o,const uint8_t (&channels)[16],const uint32_t (&flags)[16]) {
    for (unsigned i=0;i<16;++i) {
        o.sequence[4+3*i]=channels[i];
        o.sequence[5+3*i]=flags[i];
    }
}

// 25G332 validates candidates via GET 207. Ordinary entries specify only the band. Check width via 41 and air.
template<class S> void socialSlots(S &s,Observer &o,const uint8_t (&channels)[16]) {
    SystemChannels info{};
    uint8_t vht[20]{};
    s.request([&]{
        describe(info,s.e.map());
        assert(!s.e.localPhy(214,vht,sizeof vht) && vht[4]==191);
    });
    for (unsigned i=0;i<16;++i) {
        const auto ch=channels[i];
        unsigned j=0;
        while (j<info.count && info.primary[j]!=ch) ++j;
        assert(j<info.count && !info.passive[j] && !info.dfs[j]);
        if (ch>14) assert(info.wide80[j]);
        o.slot(i,ch);
    }
}

// AWDL NoDS BA accepts A3==bssid and Apple's A3==remote. Reject third-party A3.
inline void baAddressChecks() {
    const MacAddress local{{2,1,2,3,4,5}},remote{{2,9,8,7,6,5}};
    const uint8_t bssid[6]={0,0x25,0,0xff,0x94,0x73};
    const uint8_t stranger[6]={2,0x55,0x44,0x33,0x22,0x11};
    const auto fBss=directBaAction(remote,local,bssid,0,0,7,64,42,0,false);
    const auto fRem=directBaAction(remote,local,bssid,0,0,7,64,42,0,true);
    auto fBad=fBss;
    memcpy(fBad.data()+16,stranger,6);
    BaMessage m{};
    assert(wa_wifi_read_ba_peer(local.bytes,remote.bytes,bssid,fBss.data(),fBss.size(),&m));
    assert(m.op==BaMessage::Request && m.dialog==7 && m.width==64 && m.head==42);
    m={};
    assert(wa_wifi_read_ba_peer(local.bytes,remote.bytes,bssid,fRem.data(),fRem.size(),&m));
    assert(m.op==BaMessage::Request && m.dialog==7 && m.width==64 && m.head==42);
    assert(!wa_wifi_read_ba_peer(local.bytes,remote.bytes,bssid,fBad.data(),fBad.size(),&m));
    // Outgoing AWDL actions always use the fixed AWDL BSSID for A3.
    uint8_t out[40]{};
    const auto n=wa_wifi_write_ba_peer(local.bytes,remote.bytes,bssid,&m,123,out,sizeof out);
    assert(n==33 && out[0]==0xd0 && !memcmp(out+4,remote.bytes,6) &&
           !memcmp(out+10,local.bytes,6) && !memcmp(out+16,bssid,6));
}

// Negotiate 80/40/20 MHz, exclude VHT on 2.4 GHz, narrow for HT-only, retain capabilities on op 6 and fall back to legacy.
template<class Backend> void directWideNegotiation() {
#if defined(WA_VHT80) || defined(WA_HE80)
    {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.access.channel=161;
    s.access.advertisedQos=s.access.acceptedQos=wmmParams();
    s.access.advertisedHt=s.access.acceptedHt=vht80(161,155);
    s.connect();
    Skywalk h(s.e);
    h.setup(s,true,false);
    const uint8_t chPlan[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
    const uint8_t clsPlan[16]={128,128,128,128,128,128,128,128,81,128,128,128,128,128,128,128};
    socialSlots(s,h,chPlan);
    // Reuse schedule channels. Check table-wide limit, coexistence flag and explicit override precedence independently.
    {
        DiscoverySettings settings{};
        DiscoveryPlan snapshot{};
        Manager m;
        const auto check=[&](unsigned header,unsigned flags,uint8_t expected) {
            m.sequence[1]=0x03011000u|header;
            m.slot(0,161);
            m.sequence[5]=flags;
            s.request([&]{ assert(settings.set(129,m.sequence,sizeof m.sequence,s.e.map(),1000)); });
            assert(settings.publish(snapshot) && snapshot.air.slots[0].opClass==expected);
        };
        check(0,0x10,128);
        check(0x21,0x410,124);
        check(0x12,0x10,127);
        check(3,0x10012,124);
        check(3,0x10014,127);
        check(1,0x10410,128);
    }
    s.request([&]{
        assert(!s.e.directRequest(true,129,h.sequence));
        h.automatic(s.e,0);
    });
    // Inject TLV 18 (OpClass 128/81), TLV 7 (HT 2SS 40) and TLV 17 (VHT 2SS).
    h.expectedChannel=161;
    s.injectAt(peerWideAnnouncement(h,chPlan,clsPlan,true,true),161);
    s.tick(3);
    assert(h.current.ht[0]==45 && h.current.vht[0]==191);
    // Trigger a local broadcast and verify TLV 18 classes 128/81 for actual 80/20 MHz geometry.
    const auto bcastBefore=s.access.broadcasts.size();
    h.once(s);
    for (unsigned i=0;s.access.broadcasts.size()==bcastBefore;++i) { assert(i<400); s.tick(); }
    {
        const auto &out=s.access.broadcasts.back().bytes;
        assert(out.size()>=160 && out[116]==18 && out[125]==149 && out[126]==128 &&
               out[125+6*2]==161 && out[126+6*2]==128 && out[125+8*2]==6 && out[126+8*2]==81);
        assert(out[52]==0 && out[53]==0x18 && out[74]==0 && out[75]==0);
        assert(out[82]==0x1d && out[83]==151 && out[94]==0x1e && out[95]==159 &&
               out[98]==0x2b && out[99]==6);
    }

    // 1. On 149/80 expect bit 0x400 in 41 START, VHT80 2SS in preparePeer and QoS 0x88 on air.
    Skywalk::Packet p1{h.ethernet(true)};
    Skywalk::Packet *ptr=&p1;
    s.request([&]{ assert(h.offer(&ptr,1)==1); });
    for (unsigned i=0;!p1.disposed;++i) { assert(i<600); s.tick(); }
    assert(h.cached && !s.access.directFrames.empty());
    assert(s.access.directFrames.back().bytes[0]==0x88);
    // Wait for off-channel TX on 149/80 and compare 41 width flags to negotiated backend PHY.
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) {
        assert(i<900);
        s.tick();
    }
    const auto w149=h.windows.back();
    assert(w149.channel==149 && (w149.flags&0x400u)!=0);
    // Send a frame on 149/80 and verify VHT80 2SS with center 155.
    Skywalk::Packet p149{h.ethernet(true)};
    ptr=&p149;
    s.request([&]{ assert(h.offer(&ptr,1)==1); });
    for (unsigned i=0;!p149.disposed;++i) { assert(i<200); s.tick(); }
    const auto phy149=s.directPeerPhy();
    assert(phy149.mode==PhyMode::Vht && phy149.operating().primary==149 &&
           phy149.operating().widthMHz==80 && phy149.operating().center==155 &&
           phy149.streams==2);

    // 2. Keep only shared 2.4 GHz slots. The same VHT peer must switch to HT20.
    appleSlots(s,h,{0,0,0,0,0,0,0,0,6});
    for (unsigned i=0;!h.open || h.windows.back().channel!=6;++i) {
        assert(i<900);
        s.tick();
    }
    assert((h.windows.back().flags&0x406u)==2u);
    Skywalk::Packet p6{h.ethernet(true)};
    ptr=&p6;
    s.request([&]{ assert(h.offer(&ptr,1)==1); });
    for (unsigned i=0;!p6.disposed;++i) { assert(i<200); s.tick(); }
    const auto phy6=s.directPeerPhy();
    assert(phy6.mode==PhyMode::Ht && phy6.operating().primary==6 && phy6.operating().widthMHz==20);

    // 3. All-zero capability bytes in SET 143 op 6 must preserve existing HT/VHT capabilities.
    assert(h.requestPeer(s,6));
    s.tick(6);
    assert(s.directPeerPhy().active());
    s.sleep();
    }

    // 4. Verify HT40 narrowing in an 80 MHz window and legacy non-QoS 0x08 without ADDBA.
    {
    auto host2=networkHost<Backend>();
    auto &s2=*host2;
    DataManager d;
    d.expectedChannel=149;
    const uint8_t all149[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    const uint8_t cls128[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
    const uint32_t flg80[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                              0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
    wideSlots(d,all149,flg80);
    d.install(s2,false);
    s2.e.direct.sink.event=DataManager::eventData;
    s2.e.direct.sink.input=DataManager::input;
    s2.e.direct.sink.running=DataManager::running;
    s2.e.direct.sink.complete=DataManager::finish;
    s2.e.direct.sink.expects=DataManager::expects;
    d.activate(s2);
    for (unsigned i=0;i<40 && (!d.online || !d.open);++i) s2.tick();
    assert(d.online && d.open && d.windows.back().channel==149 && (d.windows.back().flags&0x400u)!=0);
    // HT40-only announcement on 149/80 must narrow to HT40 with VHT disabled.
    s2.injectAt(peerWideAnnouncement(d,all149,cls128,true,false,true),149);
    s2.tick(2);
    assert(d.heard.size()==1 && d.requestPeer(s2,0,149) && d.offer(s2,1));
    for (unsigned i=0;d.done.empty();++i) { assert(i<120); s2.tick(); }
    assert(s2.directPeerPhy().mode==PhyMode::Ht && s2.directPeerPhy().operating().widthMHz==40);
    assert(s2.access.directFrames.back().bytes[0]==0x88);
    s2.sleep();
    }

    // Legacy peer without TLV 7 or 143 HT uses non-QoS 0x08 and never sends ADDBA.
    {
    auto host3=networkHost<Backend>();
    auto &s3=*host3;
    DataManager leg;
    leg.start(s3,false);
    assert(leg.requestPeer(s3,0,6));
    for (unsigned i=0;!leg.cached;++i) { assert(i<40); s3.tick(); }
    for (unsigned k=1;k<=4;++k) {
        assert(leg.offer(s3,k));
        for (unsigned i=0;leg.done.size()<k;++i) { assert(i<40); s3.tick(); }
    }
    assert(!s3.directPeerPhy().active() && s3.access.directActions.empty());
    for (const auto &f:s3.access.directFrames) assert(f.bytes[0]==0x08);
    s3.sleep();
    }
#endif
}

// Direct TX BA starts ADDBA after two ACKs. Waiting preserves SSN using non-QoS.
// ADDBA response activates directAgreement. Resume QoS at SSN, tear down on DELBA and back off on rejection.
template<class Backend> void directTxBlockAck() {
#if defined(WA_TX_BA) && defined(WA_HT20)
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,true);
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    auto sendOne=[&](uint8_t tag) {
        Skywalk::Packet pkt{h.ethernet(true)};
        pkt.bytes[21]=tag;
        Skywalk::Packet *p=&pkt;
        s.request([&]{ assert(h.offer(&p,1)==1); });
        for (unsigned i=0;!pkt.disposed;++i) { assert(i<200); s.tick(); }
        assert(pkt.completed && pkt.success);
    };

    // After QoS ACKs for SN 0 and 1, send ADDBA immediately with SSN 2 and width 64.
    sendOne(1);
    assert(s.access.directFrames.size()==1 && s.access.directFrames[0].bytes[0]==0x88);
    assert(s.access.directActions.empty());
    sendOne(2);
    s.tick(2);
    assert(s.access.directFrames.size()==2 && s.access.directFrames[1].bytes[0]==0x88);
    assert(s.access.directActions.size()==1);
    const auto req=s.access.directActions[0].bytes;
    assert(req.size()==33 && req[0]==0xd0 && req[24]==3 && req[25]==0);
    const uint8_t dialog=req[26];
    const uint16_t param=uint16_t(req[27]|(uint16_t(req[28])<<8));
    const uint16_t ssn=uint16_t((req[31]|(uint16_t(req[32])<<8))>>4);
    assert(((param>>2)&15u)==0 && (param>>6)==64 && ssn==2);

    // Keep sending non-QoS 0x08 while Waiting so qosSequence stays at SSN 2.
    sendOne(3);
    assert(s.access.directFrames.size()==3 && s.access.directFrames[2].bytes[0]==0x08);
    assert(s.directBaSize(true,0)==0);

    // Install and activate TX BA on an ADDBA response with Apple's A3==remote.
    s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,dialog,64,0,0,true),6);
    s.tick(3);
    assert(s.directBaSize(true,0)==64);

    // Active TX must resume QoS 0x88 with the 802.11 sequence number matching SSN == 2.
    sendOne(4);
    const auto &f4=s.access.directFrames.back().bytes;
    const uint16_t seq4=uint16_t((f4[22]>>4)|(uint16_t(f4[23])<<4));
    assert(f4[0]==0x88 && seq4==2);

    // Recipient DELBA (initiator=0) tears down hardware TX BA. Unaggregated QoS remains available.
    s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,0,0,false),6);
    s.tick(4);
    assert(s.directBaSize(true,0)==0);
    sendOne(5);
    assert(s.access.directFrames.back().bytes[0]==0x88);

    // After normal DELBA, fresh ACKs allow negotiation. Only explicit rejection causes backoff.
    const auto actionsBefore=s.access.directActions.size();
    sendOne(6);
    s.tick(2);
    if (!phone::check(s.access.directActions.size()==actionsBefore+1,
                      "P1-A/normal","Two fresh ACKs should restart negotiation after normal DELBA")) { s.sleep(); return; }
    sendOne(7);
    assert(s.access.directActions.size()==actionsBefore+1);
    const uint8_t d2=s.access.directActions.back().bytes[26];
    s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,d2,64,37,0,false),6);
    s.tick(3);
    assert(s.directBaSize(true,0)==0);
    // Three more frames during the 3 s backoff must not trigger another ADDBA.
    sendOne(8);
    sendOne(9);
    sendOne(10);
    s.tick(2);
    assert(s.access.directActions.size()==actionsBefore+1);
    // After 3 s, two ACKs restart successful ADDBA negotiation.
    timer+=3200000000ull;
    s.tick(2);
    sendOne(11);
    sendOne(12);
    s.tick(2);
    assert(s.access.directActions.size()==actionsBefore+2);
    const uint8_t d3=s.access.directActions.back().bytes[26];
    s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,d3,64,0,0,false),6);
    s.tick(3);
    assert(s.directBaSize(true,0)==64);
    s.sleep();
#endif
}

// ADDBA and first QoS arrive together. The system receives the first frame before host reordering starts.
template<class Backend> void rxDuringAddba() {
#if defined(WA_RX_BA) && defined(WA_HT20)
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,true);
    const auto *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    Skywalk::Packet warm{h.ethernet(true)};
    auto *p=&warm;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    for (unsigned i=0;!warm.disposed;++i) { assert(i<200); s.tick(); }
    const auto feed=[&](unsigned seq,bool retry=false) {
        auto frame=h.ethernet(false);
        frame[21]=uint8_t(seq);
        s.injectAt(qosData(h,frame,seq,0,retry),6);
    };
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,9,64,1686),6);
    feed(1686);
    s.tick(4);
    assert(s.directBaSize(false,0)==64 && h.delivered.size()==1);
    for (unsigned sn=1687;sn<=1705;++sn) feed(sn);
    s.tick(4);
    assert(h.delivered.size()==20);
    feed(1686,true);
    s.tick(2);
    assert(h.delivered.size()==20);
    for (unsigned i=0;i<20;++i) assert(h.delivered[i][21]==uint8_t(1686+i));

    // The new window spans 4095 -> 0. Deliver 4095 and 1 once each. Earlier frames, other TIDs,
    // other senders and multicast sharing SN 0 must not fill the unicast gap.
    auto payload=h.ethernet(false);
    s.injectAt(qosData(h,payload,0,1),6);
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,1,10,8,4095),6);
    s.injectAt(qosData(h,payload,4095,1),6);
    s.injectAt(qosData(h,payload,1,1),6);
    s.injectAt(qosData(h,payload,0,2),6);
    s.injectAt(qosData(h,h.ethernet(false,true),0,1),6);
    auto neighbor=qosData(h,payload,0,1);
    neighbor[15]^=0x40;
    s.injectAt(neighbor,6);
    s.tick(4);
    // The independent Apple cache contains only h.other. The system rejects other senders.
    assert(s.directBaSize(false,1)==8 && h.delivered.size()==25 && h.rejected==1);
    payload[21]=2;
    s.injectAt(qosData(h,payload,2,1),6);
    s.injectAt(qosData(h,payload,1,1,true),6);
    s.tick(2);
    assert(h.delivered.size()==25 && h.rejected==1);
    payload[21]=0;
    s.injectAt(qosData(h,payload,0,1),6);
    s.tick(2);
    assert(h.delivered.size()==27 && h.delivered[25]==payload && h.delivered[26][21]==2);
#ifdef WA_EVENT_PROBE
    const auto &trace=s.e.port->radio.proximity.data.step.log;
    assert(trace.rxOpens==2 && trace.rxOpen[0].ssn==1686 && trace.rxOpen[0].adopted==1);
    const auto &cross=trace.rxOpen[1];
    assert(cross.channel==6 && cross.ssn==4095 && cross.width==8 && cross.tid==1 &&
           cross.dialog==10 && cross.request<=cross.installed && cross.adopted==5);
#endif
    s.sleep();
#endif
}

// Direct RX BA covers ADDBA, reordering, deduplication, 200 ms gap expiry without early flush at 130 ms,
// compressed BAR, four lanes, fifth TID refusal (37), rate-limited DELBA on stray BAR and originator DELBA.
template<class Backend> void directRxBlockAck() {
#if defined(WA_RX_BA) && defined(WA_HT20)
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,true);
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    // First establish unicast and prepare an HT peer.
    Skywalk::Packet warm{h.ethernet(true)};
    Skywalk::Packet *p=&warm;
    s.request([&]{ assert(h.offer(&p,1)==1); });
    for (unsigned i=0;!warm.disposed;++i) { assert(i<200); s.tick(); }
    assert(h.cached);

    // 1. Reply to TID 0 ADDBA (SSN=10, width=64, Apple A3==remote) with status=0 and A-MSDU=0.
    const auto act0=s.access.directActions.size();
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,11,64,10,0,true),6);
    s.tick(4);
    assert(s.directBaSize(false,0)==64 && s.access.directActions.size()==act0+1);
    const auto resp=s.access.directActions.back().bytes;
    assert(resp.size()==33 && resp[24]==3 && resp[25]==1 && resp[26]==11 && !resp[27] && !resp[28]);
    assert((resp[29]&1u)==0 && (unsigned(resp[29]|(resp[30]<<8))>>6)==64);

    // 2. Inject 12, 11, duplicate 12, then 10. Deliver 10 -> 11 -> 12 exactly once.
    auto makeRxEth=[&](uint8_t tag) {
        auto e=h.ethernet(false);
        e[21]=tag;
        return e;
    };
    const auto e10=makeRxEth(10),e11=makeRxEth(11),e12=makeRxEth(12);
    s.injectAt(qosData(h,e12,12,0),6);
    s.injectAt(qosData(h,e11,11,0),6);
    s.injectAt(qosData(h,e12,12,0,true),6);
    s.tick(2);
    assert(h.delivered.empty());
    s.injectAt(qosData(h,e10,10,0),6);
    s.tick(3);
    assert(h.delivered.size()==3 && h.delivered[0][21]==10 &&
           h.delivered[1][21]==11 && h.delivered[2][21]==12);

    // 3. AWDL gap timer is 200 ms. Hold 14 without 13 at 130 ms and flush after 205 ms.
    const auto e14=makeRxEth(14);
    s.injectAt(qosData(h,e14,14,0),6);
    s.tick(2);
    assert(h.delivered.size()==3);
    timer+=130000000ull;
    s.tick(2);
    assert(h.delivered.size()==3); // At 130 ms across two EAW slots, a 100 ms timer would flush too early.
    timer+=80000000ull;
    s.tick(2);
    assert(h.delivered.size()==4 && h.delivered[3][21]==14);

    // 4. Hold 20 while 15..19 are missing. A compressed BAR (SSN=20) releases 20 immediately.
    const auto e20=makeRxEth(20);
    s.injectAt(qosData(h,e20,20,0),6);
    s.tick(2);
    assert(h.delivered.size()==4);
    s.injectAt(compressedBar(h.other,h.mine,0,20),6);
    s.tick(2);
    assert(h.delivered.size()==5 && h.delivered[4][21]==20);

    // 5. Fill DirectReorder with TIDs 0..3. Reject the fifth (TID 4) with status 37.
    for (unsigned tid=1;tid<=3;++tid) {
        const auto n=s.access.directActions.size();
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,tid,uint8_t(20+tid),64,0,0,false),6);
        s.tick(3);
        assert(s.directBaSize(false,tid)==64 && s.access.directActions.size()==n+1);
        assert(!s.access.directActions.back().bytes[27]);
    }
    const auto before5=s.access.directActions.size();
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,4,25,64,0,0,false),6);
    s.tick(3);
    assert(s.directBaSize(false,4)==0 && s.access.directActions.size()==before5+1);
    assert(s.access.directActions.back().bytes[27]==37);

    // 6. A BAR on inactive TID 5 triggers recipient DELBA. Suppress repeats within 500 ms.
    const auto beforeBar=s.access.directActions.size();
    s.injectAt(compressedBar(h.other,h.mine,5,1),6);
    s.tick(3);
    assert(s.access.directActions.size()==beforeBar+1);
    const auto &rec=s.access.directActions.back().bytes;
    assert(rec.size()==30 && rec[24]==3 && rec[25]==2 && (rec[27]>>4)==5 && !(rec[27]&8));
    s.injectAt(compressedBar(h.other,h.mine,5,2),6);
    s.tick(3);
    assert(s.access.directActions.size()==beforeBar+1);

    // 7. Peer originator DELBA (initiator=1, TID 0) releases RX BA and its slot.
    s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),6);
    s.tick(3);
    assert(s.directBaSize(false,0)==0);
    // TID 4 now has room for an RX agreement.
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,4,26,64,0,0,false),6);
    s.tick(3);
    assert(s.directBaSize(false,4)==64);

    // 8. Removal (op 2) discards pending reordered packets before the next lifetime and releases hardware RX BA.
    const auto beforeRevoke=h.delivered.size();
    const auto e50=makeRxEth(50);
    s.injectAt(qosData(h,e50,5,4),6); // Missing 0..4, held for reordering.
    s.tick(2);
    assert(h.delivered.size()==beforeRevoke);
    assert(h.requestPeer(s,2));
    for (unsigned i=0;h.cached;++i) { assert(i<60); s.tick(); }
    assert(h.delivered.size()==beforeRevoke);
    for (unsigned tid=0;tid<8;++tid) assert(s.directBaSize(false,tid)==0);
    s.sleep();
#endif
}

// On preparePeer contextReset=true, drain RX reordering losslessly and notify the peer with DELBA.
// Avoid a redundant directAgreement(false) on reset hardware. Rebuild TX BA in the new context.
template<class Backend> inline void directContextResetSoftware() {
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_HT20)
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,true);
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    auto sendOne=[&](uint8_t tag) {
        Skywalk::Packet pkt{h.ethernet(true)};
        pkt.bytes[21]=tag;
        Skywalk::Packet *p=&pkt;
        s.request([&]{ assert(h.offer(&p,1)==1); });
        for (unsigned i=0;!pkt.disposed;++i) { assert(i<200); s.tick(); }
    };
    sendOne(1);
    sendOne(2);
    s.tick(2);
    assert(s.access.directActions.size()==1);
    const uint8_t dialog=s.access.directActions.back().bytes[26];
    s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,dialog,64,0,0,false),6);
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,9,64,30,0,false),6);
    s.tick(4);
    assert(s.directBaSize(true,0)==64 && s.directBaSize(false,0)==64);

    // Buffer out-of-order RX 31 without 30.
    auto e31=h.ethernet(false);
    e31[21]=31;
    const auto injectedAt=timer;
    s.injectAt(qosData(h,e31,31,0),6);
    s.tick(2);
    assert(h.delivered.empty());

    // On 6 announce the peer's same-tree all-149 schedule. Set local 129 to 149 to trigger preparePeer and contextReset.
    const auto removesBefore=s.directBaRemoves;
    const auto actionsBefore=s.access.directActions.size();
    const uint8_t all149[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    h.advertise(s,true,all149,h.mine);
    s.injectContextReset=true;
    for (unsigned i=0;i<16;++i) h.slot(i,149);
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    h.expectedChannel=149;
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<200); s.tick(); }
    s.tick(6);
    assert(!s.injectContextReset && timer-injectedAt<180000000ull);
    // 1. contextReset delivered SN 31 well before the 200 ms timeout.
    assert(h.delivered.size()==1 && h.delivered[0][21]==31);
    // 2. Never repeat directAgreement(false) on reset hardware.
    assert(s.directBaRemoves==removesBefore && s.directBaSize(true,0)==0 && s.directBaSize(false,0)==0);
    // 3. TX and RX DELBAs signal both directions to rebuild.
    unsigned delbaTx=0,delbaRx=0;
    for (size_t i=actionsBefore;i<s.access.directActions.size();++i) {
        const auto &a=s.access.directActions[i].bytes;
        if (a.size()==30 && a[24]==3 && a[25]==2) {
            if (a[27]&8) ++delbaTx;
            else ++delbaRx;
        }
    }
    assert(delbaTx==1 && delbaRx==1);
    // 4. Two ACKs on the new channel restart and activate TX BA.
    const auto afterReset=s.access.directActions.size();
    sendOne(40);
    sendOne(41);
    s.tick(2);
    assert(s.access.directActions.size()==afterReset+1 && s.access.directActions.back().bytes[25]==0);
    const uint8_t dNew=s.access.directActions.back().bytes[26];
    s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,dNew,64,0,0,false),149);
    s.tick(3);
    assert(s.directBaSize(true,0)==64);
    s.sleep();
#endif
}

// Review #3/#4 covers stale capabilities and control frames on address reuse and lossless DELBA or ADDBA replacement.
template<class Backend> inline void directIsolationAndLossless() {
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_VHT80)
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk h(s.e);
    h.setup(s,false,true);
    const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    const uint8_t all149[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
    const uint8_t cls128[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
    const uint32_t flg80[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                              0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
    wideSlots(h,all149,flg80);
    s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); });
    h.expectedChannel=149;
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<200); s.tick(); }

    // 1. Establish VHT80 from an announcement. Remove and recreate the same address without 143 IEs.
    // A PSF lacking capabilities in the new lifetime must not resurrect pre-since VHT80.
    // Calibrate backend RX via injectTimed hardware ticks so late frames carry realistic timestamps.
    s.injectTimed(peerWideAnnouncement(h,all149,cls128,true,true),149);
    s.tick(3);
    assert(h.requestPeer(s,0));
    for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
    assert(s.directPeerPhy().mode==PhyMode::Vht);
    const uint64_t beforeRevokeUs=timer/1000-1000;
    assert(h.requestPeer(s,2));
    for (unsigned i=0;h.cached;++i) { assert(i<80); s.tick(); }
    memset(h.current.ht,0,sizeof h.current.ht);
    memset(h.current.vht,0,sizeof h.current.vht);
    // New lifetime at the same address with no 143 IEs.
    assert(h.requestPeer(s,0));
    for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
    // Inject a new PSF (kind=0) without TLV 7/17.
    auto psf=peerWideAnnouncement(h,all149,cls128,false,false);
    psf[30]=0;
    s.injectTimed(psf,149);
    s.tick(3);
    assert(!s.directPeerPhy().active());

    // 2. Reject a pre-since ADDBA request even if a valid HT/VHT announcement follows.
    s.injectTimed(peerWideAnnouncement(h,all149,cls128,true,true),149);
    s.tick(3);
    assert(s.directPeerPhy().mode==PhyMode::Vht);
    const auto actBeforeStale=s.access.directActions.size();
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,4,64,10,0,false),149,beforeRevokeUs);
    s.tick(4);
    assert(s.directBaSize(false,0)==0 && s.access.directActions.size()==actBeforeStale);

    // 3. Establish RX BA at SSN 10. Inject DELBA, BAR and QoS data (#2) predating the agreement.
    //    None may tear down, advance reordering, fill gaps in the new generation or refresh activity.
    const uint64_t beforeBaUs=timer/1000-1000;
    s.tick(2);
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,5,64,10,0,false),149);
    s.tick(4);
    assert(s.directBaSize(false,0)==64);
    auto e11=h.ethernet(false);
    e11[21]=111;
    s.injectTimed(qosData(h,e11,11,0),149);
    s.tick(2);
    assert(h.delivered.empty());
    s.injectTimed(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),149,beforeBaUs);
    s.injectTimed(compressedBar(h.other,h.mine,0,12),149,beforeBaUs);
    auto e10Old=h.ethernet(false);
    e10Old[21]=201;
    s.injectTimed(qosData(h,e10Old,10,0),149,beforeRevokeUs);
    s.tick(4);
    // Stale SN 10 must leave buffered SN 11 (111) waiting for the genuine new SN 10.
    assert(s.directBaSize(false,0)==64);
    for (const auto &pkt:h.delivered) assert(pkt[21]!=111);
    const size_t beforeNew10=h.delivered.size();
    const uint64_t sn10AtUs=timer/1000;
    auto e10New=h.ethernet(false);
    e10New[21]=202;
    s.injectTimed(qosData(h,e10New,10,0),149,sn10AtUs);
    s.tick(2);
    assert(h.delivered.size()==beforeNew10+2 &&
           h.delivered[beforeNew10][21]==202 && h.delivered[beforeNew10+1][21]==111);

    // 3b. Review 3 #2. Identical ADDBA retries must preserve this generation's rxBaFence.
    //     a) Deduplicate a retry of delivered SN 10 whose T1 falls between the original frame and ADDBA retry T2.
    //     b) With 13 pending, a valid 12 dequeued after ADDBA retry (T1 < T2) must release 13 immediately.
    auto e13Gap=h.ethernet(false);
    e13Gap[21]=113;
    s.injectTimed(qosData(h,e13Gap,13,0),149);
    s.tick(2);
    const size_t beforeDupAddba=h.delivered.size();
    const uint64_t retryBetweenUs=timer/1000;
    timer+=2000000ull; // T2 > retryBetweenUs > sn10AtUs
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,5,64,10,0,false),149);
    s.tick(2);
    // Retry SN 10 between its original timestamp and ADDBA retry. delivered must stay unchanged.
    s.injectTimed(qosData(h,e10New,10,0,true),149,retryBetweenUs);
    s.tick(2);
    assert(h.delivered.size()==beforeDupAddba);
    // SN 12 predating ADDBA retry T2 is valid and immediately releases [12, 13] in order.
    auto e12=h.ethernet(false);
    e12[21]=112;
    s.injectTimed(qosData(h,e12,12,0),149,retryBetweenUs+100);
    s.tick(2);
    assert(h.delivered.size()==beforeDupAddba+2 &&
           h.delivered[beforeDupAddba][21]==112 && h.delivered[beforeDupAddba+1][21]==113);

    // 4. Valid peer DELBA must drain pending SN 15 before reset.
    //    After DELBA clears r={}, an older calibrated ADDBA in the same lifetime cannot recreate it (review 2 #1a).
    //    Even Idle must reject ADDBA(T1) after calibrated DELBA(T2) when T1 < T2 (review 3 #1).
    auto e15=h.ethernet(false);
    e15[21]=115;
    s.injectTimed(qosData(h,e15,15,0),149);
    s.tick(2);
    const size_t beforeDelba=h.delivered.size();
    const uint64_t midBeforeDelbaUs=timer/1000;
    timer+=2000000ull; // Add 2 ms to place DELBA(T2) strictly after late retry T1.
    s.injectTimed(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),149);
    s.tick(4);
    assert(s.directBaSize(false,0)==0 && h.delivered.size()==beforeDelba+1 &&
           h.delivered.back()[21]==115);
    const size_t actAfterDelba=s.access.directActions.size();
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,5,64,10,0,false),149,midBeforeDelbaUs);
    s.tick(4);
    assert(s.directBaSize(false,0)==0 && s.access.directActions.size()==actAfterDelba);
    // Idle receives calibrated DELBA(T2) and earlier ADDBA(T1 < T2) in one tick. Advance the fence and reject setup.
    const uint64_t idleT1Us=timer/1000+1000;
    const uint64_t idleT2Us=idleT1Us+2000;
    timer=idleT2Us*1000ull;
    const size_t actBeforeIdleDelba=s.access.directActions.size();
    s.injectTimed(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),149,idleT2Us);
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,8,64,10,0,false),149,idleT1Us);
    s.tick(4);
    assert(s.directBaSize(false,0)==0 && s.access.directActions.size()==actBeforeIdleDelba);

    // 5. Switch dialogs within one lifetime from calibrated 6 to Arrival 7 (review 2 #1b).
    //    Drain SN 21 before replacement. Even though dialog 7 has only an arrival timestamp,
    //    calibrated DELBA/BAR/QoS predating dialog 6's T0 cannot tear down, advance or fill gaps.
    //    Accept valid calibrated QoS after T0 even if received just before dequeue.
    const uint64_t beforeDialog6Us=timer/1000;
    timer+=2000000ull; // T0 > beforeDialog6Us > q.since
    const uint64_t dialog6AtUs=timer/1000;
    s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,6,64,20,0,false),149,dialog6AtUs);
    s.tick(4);
    assert(s.directBaSize(false,0)==64);
    auto e21=h.ethernet(false);
    e21[21]=121;
    s.injectTimed(qosData(h,e21,21,0),149);
    s.tick(2);
    const size_t beforeReplace=h.delivered.size();
    // Use injectAt (Arrival) and 60 TU (61.44 ms) expiry for dialog 7, retaining the calibrated dialog6AtUs floor.
    const uint64_t dialog7StartUs=timer/1000;
    s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,7,64,30,60,false),149);
    s.tick(2);
    assert(s.directBaSize(false,0)==64 && h.delivered.size()==beforeReplace+1 &&
           h.delivered.back()[21]==121);
    // Accept new SN 31 timestamped between dialog6AtUs and dialog7StartUs despite Arrival.
    auto e31=h.ethernet(false);
    e31[21]=131;
    s.injectTimed(qosData(h,e31,31,0),149,dialog6AtUs+500);
    s.tick(1);
    const size_t beforeOld30=h.delivered.size();
    // At +40 ms inject DELBA, BAR and SN 30 predating dialog6AtUs. No teardown, release of 131 or timeout extension.
    const uint64_t staleAtUs=dialog7StartUs+40000;
    if (timer/1000<staleAtUs) timer=staleAtUs*1000ull;
    s.injectTimed(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),149,beforeDialog6Us);
    s.injectTimed(compressedBar(h.other,h.mine,0,32),149,beforeDialog6Us);
    auto e30Old=h.ethernet(false);
    e30Old[21]=203;
    s.injectTimed(qosData(h,e30Old,30,0),149,beforeDialog6Us);
    s.tick(1);
    assert(s.directBaSize(false,0)==64);
    for (size_t k=beforeOld30;k<h.delivered.size();++k) assert(h.delivered[k][21]!=131);
    // At +70 ms (past 61.44 ms, only 30 ms after stale frames), expire on schedule and deliver 131.
    while (timer/1000<dialog7StartUs+70000) s.tick();
    s.tick(2);
    assert(s.directBaSize(false,0)==0);
    bool saw131=false;
    for (size_t k=beforeOld30;k<h.delivered.size();++k) if (h.delivered[k][21]==131) saw131=true;
    assert(saw131);
    s.sleep();
#endif
}

// Review #4 queue saturation while Retiring, #5 ownership and +HTC, #6 peer fairness and expiry, #7 per-peer width.
template<class Backend,class RxDisabled,class RxDevice> inline void directReviewBoundarySoftware() {
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_VHT80)
    // Late QoS may arrive passively but cannot fill new gaps. Remember new sequence numbers delivered
    // during synchronous setup reentry. Observe only on-air input and payloads delivered to the system.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const auto *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
        s.tick(2);
        const auto t=timer/1000;
        auto frame=h.ethernet(false);
        s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,44,64,10),6,t);
        frame[21]=99;
        s.injectTimed(qosData(h,frame,10),6,t-500);
        frame[21]=11;
        s.duringDirectAgreement=qosData(h,frame,11);
        s.tick(3);
        assert(s.directBaSize(false,0)==64 && s.duringDirectAgreement.empty());
        assert(h.delivered.size()==2 && h.delivered[0][21]==99 && h.delivered[1][21]==11);
        frame[21]=12;
        s.injectTimed(qosData(h,frame,12),6);
        s.tick(2);
        assert(h.delivered.size()==2);
        frame[21]=10;
        s.injectTimed(qosData(h,frame,10),6);
        s.tick(2);
        assert(h.delivered.size()==4 && h.delivered[2]==frame && h.delivered[3][21]==12);
        s.sleep();
    }
    // A. Disabled or Device RX must never trigger host recovery DELBA on BAR from a configured HT peer (#5).
    auto checkNoHostRxBar=[&](auto hostPtr) {
        auto &s=*hostPtr;
        Skywalk h(s.e);
        h.setup(s,false,true);
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
        assert(s.directPeerPhy().active());
        const auto actBefore=s.access.directActions.size();
        s.injectAt(compressedBar(h.other,h.mine,0,5),6);
        s.tick(6);
        assert(s.access.directActions.size()==actBefore && s.directBaSize(false,0)==0);
        s.sleep();
    };
    checkNoHostRxBar(networkHost<RxDisabled>());
    checkNoHostRxBar(networkHost<RxDevice>());

    // B. +HTC action compatibility (#5) and matching broadcast/UMI widths with a 161/20 home link (#7).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        s.access.channel=161;
        s.access.advertisedQos=s.access.acceptedQos=wmmParams();
        auto ap20=ht20(161);
        ap20[2]&=~2u;
        ap20[31]=0;
        s.access.advertisedHt=s.access.acceptedHt=ap20;
        s.connect();
        Skywalk h(s.e);
        h.setup(s,true,false);
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        const uint8_t chPlan[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
        const uint8_t clsPlan[16]={128,128,128,128,128,128,128,128,81,128,128,128,128,128,128,128};
        const uint32_t flgPlan[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                    8,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
        wideSlots(h,chPlan,flgPlan);
        s.request([&]{
            assert(!s.e.directRequest(true,129,h.sequence));
            h.automatic(s.e,0);
        });
        h.expectedChannel=161;
        s.injectAt(peerWideAnnouncement(h,chPlan,clsPlan,true,true),161);
        s.tick(3);
        // Broadcast TLV 18 must narrow 161/20 to OpClass 124 and advertise 149/80 as 128.
        const auto bBefore=s.access.broadcasts.size();
        h.once(s);
        for (unsigned i=0;s.access.broadcasts.size()==bBefore;++i) { assert(i<400); s.tick(); }
        {
            const auto &b=s.access.broadcasts.back().bytes;
            assert(b.size()>=160 && b[116]==18 && b[125]==149 && b[126]==128 &&
                   b[125+6*2]==161 && b[126+6*2]==124 && b[125+8*2]==6 && b[126+8*2]==81);
        }
        // UMI must use the same per-slot geometry (161->124, 149->128).
        const auto dBefore=s.access.directFrames.size();
        assert(h.unicast(s));
        for (unsigned i=0;s.access.directFrames.size()==dBefore;++i) { assert(i<400); s.tick(); }
        {
            const auto &u=s.access.directFrames.back().bytes;
            assert(u.size()>=160 && u[0]==0xd0 && u[116]==18 && u[125]==149 && u[126]==128 &&
                   u[125+6*2]==161 && u[126+6*2]==124 && u[125+8*2]==6 && u[126+8*2]==81);
        }
        // After setup accept ADDBA with +HTC (Order 0x80 and four HTC bytes) and establish RX BA.
        Skywalk::Packet p1{h.ethernet(true)};
        Skywalk::Packet *ptr=&p1;
        s.request([&]{ assert(h.offer(&ptr,1)==1); });
        for (unsigned i=0;!p1.disposed;++i) { assert(i<400); s.tick(); }
        auto htcReq=directBaAction(h.other,h.mine,bssid,0,0,11,64,5,0,false);
        htcReq[1]|=0x80;
        htcReq.insert(htcReq.begin()+24,{0,0,0,0});
        s.injectAt(htcReq,uint8_t(h.windows.back().channel));
        s.tick(4);
        assert(s.directBaSize(false,0)==64);
        s.sleep();
    }

    // C. While unassociated, switching 149/20 -> 149/80 invalidates the old 20 MHz residence (#7).
    //    Within one 149/80 residence negotiate VHT80 and VHT20 per peerClass (#7).
    //    Check baOut fairness with an absent head peer and expired Request cleanup (#6).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        struct MultiPeer : DataManager {
            MacAddress peerB{{2,0x33,0x44,0x55,0x66,0x77}};
            static bool expectsAny(void *ctx,MacAddress target) {
                auto &m=*static_cast<MultiPeer *>(ctx);
                return target==m.other || target==m.peerB;
            }
            static bool eventAny(void *ctx,unsigned id,void *raw,size_t n) {
                auto &m=*static_cast<MultiPeer *>(ctx);
                if (id==51 || id==69) return true;
                return Observer::event(static_cast<Observer *>(&m),id,raw,n);
            }
            static bool actionAny(void *ctx,const uint8_t *p,size_t n,const wa::tahoe::ActionMetadata &) {
                auto &m=*static_cast<MultiPeer *>(ctx);
                assert(n>=74 && p[0]==0xd0 && p[24]==127 &&
                       (!memcmp(p+10,m.other.bytes,6) || !memcmp(p+10,m.peerB.bytes,6)));
                m.heard.emplace_back(p,p+n);
                return true;
            }
        } d;
        d.expectedChannel=149;
        uint8_t chMixed[16]{};
        uint32_t flgMixed[16]{};
        for (unsigned i=0;i<16;++i) {
            chMixed[i]=149;
            flgMixed[i]=(i==0) ? 0x10012u : 0x10410u;
        }
        wideSlots(d,chMixed,flgMixed);
        d.install(s,false);
        s.e.direct.sink.action=MultiPeer::actionAny;
        s.e.direct.sink.context=&d;
        s.e.direct.sink.event=MultiPeer::eventAny;
        s.e.direct.sink.input=DataManager::input;
        s.e.direct.sink.running=DataManager::running;
        s.e.direct.sink.complete=DataManager::finish;
        s.e.direct.sink.expects=MultiPeer::expectsAny;
        d.activate(s);
        bool saw20=false,saw80=false;
        for (unsigned i=0;i<300 && !(saw20 && saw80);++i) {
            s.tick();
            if (d.open && !d.windows.empty()) {
                if ((d.windows.back().flags&0x400u)!=0) saw80=true;
                else saw20=true;
            }
        }
        assert(saw20 && saw80);

        // Register A (OpClass 128, 80 MHz) and B (124, 20 MHz) on an all-149/80 schedule.
        const uint8_t all149[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
        const uint8_t clsA[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
        const uint8_t clsB[16]={124,124,124,124,124,124,124,124,124,124,124,124,124,124,124,124};
        const uint32_t flg80[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                  0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
        wideSlots(d,all149,flg80);
        s.request([&]{ assert(!s.e.directRequest(true,129,d.sequence)); });
        for (unsigned i=0;!d.open || (d.windows.back().flags&0x400u)==0;++i) { assert(i<200); s.tick(); }
        const MacAddress peerA=d.other;
        const MacAddress peerB=d.peerB;
        const auto addPeer=[&](const MacAddress &mac,const uint8_t (&cls)[16]) {
            const auto saved=d.other;
            d.other=mac;
            s.injectAt(peerWideAnnouncement(d,all149,cls,true,true),149);
            uint8_t req[464]{1};
            memcpy(req+8,mac.bytes,6);
            memcpy(req+14,d.echo,2);
            req[68]=1; req[69]=16; req[70]=3; req[71]=3;
            for (unsigned j=0;j<16;++j) {
                req[76+12*j]=1;
                req[80+12*j]=149;
                req[84+12*j]=16;
            }
            s.request([&]{ assert(!s.e.directRequest(true,143,req)); });
            d.other=saved;
        };
        addPeer(peerA,clsA);
        addPeer(peerB,clsB);
        s.tick(6);
        assert(s.directPeerPhy(0).mode==PhyMode::Vht && s.directPeerPhy(0).operating().widthMHz==80);
        assert(s.directPeerPhy(1).mode==PhyMode::Vht && s.directPeerPhy(1).operating().widthMHz==20);

        // #6. A's blocked or off-channel ADDBA request at queue head must allow B's immediate response.
        // Drop A's expired request on return to 149 after >1.5 s.
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(d.bssid)+4;
        auto sendTo=[&](const MacAddress &dst,unsigned token) {
            const auto saved=d.other;
            d.other=dst;
            assert(d.offer(s,token));
            d.other=saved;
        };
        sendTo(peerA,1);
        sendTo(peerA,2);
        // Move A from 149 to 6 to block its request, already queued in baOut after two ACKs.
        s.holdDirect();
        s.tick(2);
        s.releaseDirect(true);
        // Force Busy for A by pausing peerA and moving it off 149, then request ADDBA from B.
        const uint8_t all6[16]={6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6};
        const uint8_t cls6[16]={81,81,81,81,81,81,81,81,81,81,81,81,81,81,81,81};
        s.pausedPeer=peerA;
        s.tick(1);
        const auto actionsAtBusy=s.access.directActions.size();
        s.pausedPeer={};
        {
            const auto saved=d.other;
            d.other=peerA;
            s.injectAt(peerWideAnnouncement(d,all6,cls6,true,true),149);
            d.other=saved;
        }
        s.injectAt(directBaAction(peerB,d.mine,bssid,0,0,19,64,7,0,false),149);
        s.tick(4);
        // Send B's response (destination peerB, action=1, dialog=19) despite A.
        bool sentRespB=false;
        for (size_t i=actionsAtBusy;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && !memcmp(f.data()+4,peerB.bytes,6) && f[25]==1 && f[26]==19)
                sentRespB=true;
        }
        assert(sentRespB && s.directBaSize(false,0,1)==64);
        // Advance beyond 1.6 s. Discard A's expired request without TX on return to 149.
        const auto actBeforeReturnA=s.access.directActions.size();
        const auto expireStart=timer;
        while (timer-expireStart<1700000000ull) s.tick();
        {
            const auto saved=d.other;
            d.other=peerA;
            s.injectAt(peerWideAnnouncement(d,all149,clsA,true,true),149);
            d.other=saved;
        }
        s.tick(6);
        for (size_t i=actBeforeReturnA;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            assert(memcmp(f.data()+4,peerA.bytes,6)!=0 || f[25]!=0);
        }
        // B can still send data while A's replies fill the control queue. Freeze SSN only when requesting BA.
        s.pausedPeer=peerA;
        const auto fullAt=s.access.directActions.size();
        for (uint8_t dialog=1;dialog<=8;++dialog) {
            auto req=directBaAction(peerA,d.mine,bssid,0,1,dialog,64,10,0,false);
            req[27]&=~2u;
            s.injectAt(req,149);
        }
        s.tick(3);
        const auto done=d.done.size();
        for (unsigned tag=3;tag<=5;++tag) {
            sendTo(peerB,tag);
            s.tick(4);
            assert(d.done.size()==done+tag-2 && s.access.directActions.size()==fullAt);
        }
        s.pausedPeer={};
        s.tick(24);
        unsigned started=0;
        for (size_t i=fullAt;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()==33 && !memcmp(f.data()+4,peerB.bytes,6) && !f[25]) {
                assert(((f[31]|(uint16_t(f[32])<<8))>>4)==3);
                ++started;
            }
        }
        assert(started==1);
        s.sleep();
    }

    // E. Review #3. Discard pending success for removed or replaced TIDs. Keep stale DELBA from tearing down new BA.
    //    Merge eight blocked duplicates in baOut while preserving valid failure responses and other TIDs.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
        s.pausedPeer=h.other;
        const size_t act0=s.access.directActions.size();
        // 1. Merge dialog 5 repeated eight times into one slot. Add valid TID 1 and invalid TID 2 requests.
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,5,64,10,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,0)==64);
        for (unsigned dup=0;dup<8;++dup)
            s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,5,64,10,0,false),6);
        s.tick(2);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,1,7,64,20,0,false),6);
        auto nonImm=directBaAction(h.other,h.mine,bssid,0,2,8,64,30,0,false);
        nonImm[27]&=~2u; // immediate=0 -> status=38
        s.injectAt(nonImm,6);
        s.tick(2);
        // Stay Busy while injecting originator DELBA for TID 0.
        s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,0)==0 && s.directBaSize(false,1)==64);
        // On resume suppress TID 0 success, but send TID 1 status 0 and TID 2 status 38.
        s.pausedPeer={};
        s.tick(6);
        bool sawTid0Resp=false,sawTid1Ok=false,sawTid2Fail=false;
        for (size_t i=act0;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1) {
                const uint16_t code=uint16_t(f[27]|(uint16_t(f[28])<<8));
                const unsigned tid=(f[29]>>2)&15u;
                if (tid==0 && f[26]==5 && code==0) sawTid0Resp=true;
                if (tid==1 && f[26]==7 && code==0) sawTid1Ok=true;
                if (tid==2 && f[26]==8 && code==38) sawTid2Fail=true;
            }
        }
        assert(!sawTid0Resp && sawTid1Ok && sawTid2Fail);

        // 2. Request(dialog 9) and DELBA in one batch must produce no success.
        const size_t act1=s.access.directActions.size();
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,9,64,10,0,false),6);
        s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),6);
        s.tick(4);
        assert(s.directBaSize(false,0)==0);
        for (size_t i=act1;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            assert(!(f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==9));
        }

        // 3. Replace dialog 10 with 11 while paused. Only 11 can send success.
        const size_t act2=s.access.directActions.size();
        s.pausedPeer=h.other;
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,10,64,10,0,false),6);
        s.tick(2);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,11,64,20,0,false),6);
        s.tick(2);
        s.pausedPeer={};
        s.tick(6);
        bool sawD10=false,sawD11=false;
        for (size_t i=act2;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1) {
                if (f[26]==10) sawD10=true;
                if (f[26]==11) sawD11=true;
            }
        }
        assert(!sawD10 && sawD11 && s.directBaSize(false,0)==64);

        // 4. Establish dialog 12 with stale DELBA queued. Discard it to protect the new agreement.
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,12,64,40,10,false),6);
        s.tick(4);
        assert(s.directBaSize(false,0)==64);
        s.pausedPeer=h.other;
        for (unsigned i=0;i<15;++i) s.tick(); // After 10.24 ms queue timeout DELBA for TID 0.
        assert(s.directBaSize(false,0)==0);
        const size_t act3=s.access.directActions.size();
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,13,64,50,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,0)==64);
        s.pausedPeer={};
        s.tick(6);
        bool sawD13=false,sawStaleDelba=false;
        for (size_t i=act3;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==13) sawD13=true;
            if (f.size()==30 && f[24]==3 && f[25]==2 && (f[27]>>4)==0) sawStaleDelba=true;
        }
        assert(sawD13 && !sawStaleDelba && s.directBaSize(false,0)==64);

        // 5. Review 2 #2. During Busy, conflicting parameters for the same dialog cannot replace pending success.
        //    After success has gone out, return 37 on another conflict and keep the active agreement.
        s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),6);
        s.tick(4);
        assert(s.directBaSize(false,0)==0);
        const size_t act4=s.access.directActions.size();
        s.pausedPeer=h.other;
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,15,64,10,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,0)==64);
        // Same TID 0/dialog 15 with width 32 and SSN 11, then delayed BA (38). Neither may replace or accompany success.
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,15,32,11,0,false),6);
        auto nonImm15=directBaAction(h.other,h.mine,bssid,0,0,15,64,10,0,false);
        nonImm15[27]&=~2u;
        s.injectAt(nonImm15,6);
        s.tick(2);
        s.pausedPeer={};
        s.tick(6);
        bool sawD15Ok=false,sawD15Fail=false;
        for (size_t i=act4;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==15) {
                const uint16_t code=uint16_t(f[27]|(uint16_t(f[28])<<8));
                if (!code && ((f[29]>>6)|(uint16_t(f[30])<<2))==64) sawD15Ok=true;
                if (code!=0) sawD15Fail=true;
            }
        }
        assert(sawD15Ok && !sawD15Fail && s.directBaSize(false,0)==64);
        // After sending success, reject the conflict with 37 and retain the local window of 64.
        const size_t act5=s.access.directActions.size();
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,15,32,11,0,false),6);
        s.tick(4);
        bool sawLater37=false;
        for (size_t i=act5;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==15 &&
                uint16_t(f[27]|(uint16_t(f[28])<<8))==37) sawLater37=true;
        }
        assert(sawLater37 && s.directBaSize(false,0)==64);

        // 6. Review 3 #3. While Busy, queue 37 when four slots are full, then release one and retry TID 4/dialog 25.
        //    On resume send only the success response, replacing the queued 37.
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,2,22,64,0,0,false),6);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,3,23,64,0,0,false),6);
        s.tick(6);
        assert(s.directBaSize(false,0)==64 && s.directBaSize(false,1)==64 &&
               s.directBaSize(false,2)==64 && s.directBaSize(false,3)==64);
        const size_t act6=s.access.directActions.size();
        s.pausedPeer=h.other;
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,4,25,64,0,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,4)==0);
        // While Busy release TID 0 and repeat TID 4/dialog 25 unchanged.
        s.injectAt(directBaAction(h.other,h.mine,bssid,2,0,0,0,1,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,0)==0);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,4,25,64,0,0,false),6);
        s.tick(2);
        assert(s.directBaSize(false,4)==64);
        s.pausedPeer={};
        s.tick(6);
        unsigned d25Ok=0,d25Fail=0;
        for (size_t i=act6;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==25 && ((f[29]>>2)&15u)==4) {
                const uint16_t code=uint16_t(f[27]|(uint16_t(f[28])<<8));
                if (!code) ++d25Ok; else ++d25Fail;
            }
        }
        assert(d25Ok==1 && d25Fail==0 && s.directBaSize(false,4)==64);
        s.sleep();
    }

    // RX continues during synchronous setup. A BAR on another TID must leave room for the last granted RX BA response.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const auto *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
        s.pausedPeer=h.other;
        const auto first=s.access.directActions.size();
        for (uint8_t dialog=1;dialog<=7;++dialog) {
            auto req=directBaAction(h.other,h.mine,bssid,0,1,dialog,64,10,0,false);
            req[27]&=~2u;
            s.injectAt(req,6);
        }
        s.tick(2);
        s.duringDirectAgreement=compressedBar(h.other,h.mine,5,1);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,8,64,10,0,false),6);
        s.tick(2);
        assert(s.duringDirectAgreement.empty() && s.directBaSize(false,0)==64);
        s.pausedPeer={};
        s.tick(20);
        unsigned rejected=0,accepted=0;
        for (size_t i=first;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            if (f.size()<33 || f[24]!=3 || f[25]!=1) continue;
            if (f[26]<8 && f[27]==38 && !f[28]) ++rejected;
            if (f[26]==8 && !f[27] && !f[28]) ++accepted;
        }
        assert(rejected==7 && accepted==1);
        s.sleep();
    }

    // F. Review #4. Clip frame deadlines at peer narrowing and renegotiate in the same residence.
    //    If directAgreement crosses peer departure, sendDirectBa must discard stale allowedPeers.
    {
        // F1. On shared 161/80 the peer leads by 8192 us and moves from class 128 to 124.
        auto host=networkHost<Backend>();
        auto &s=*host;
        s.access.channel=161;
        s.access.advertisedQos=s.access.acceptedQos=wmmParams();
        s.access.advertisedHt=s.access.acceptedHt=vht80(161,155);
        s.connect();
        Skywalk h(s.e);
        h.setup(s,true,false);
        const uint8_t all161[16]={161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161};
        const uint32_t flg80[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                  0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
        wideSlots(h,all161,flg80);
        s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); h.automatic(s.e,0); });
        for (unsigned i=0;!h.open || h.windows.back().channel!=161;++i) { assert(i<200); s.tick(); }
        const uint8_t allCls128[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
        h.expectedChannel=161;
        s.injectTimed(peerWideAnnouncement(h,all161,allCls128,true,true),161);
        s.tick(2);
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<40); s.tick(); }
        // Start a fresh 161/80 window to leave ample time.
        const uint32_t prevWin=h.windows.back().number;
        for (unsigned i=0;!h.open || h.windows.back().number==prevWin;++i) { assert(i<200); s.tick(); }
        const uint32_t winNum=h.windows.back().number;
        const unsigned curIdx=(winNum/4u)%16u;
        const unsigned nxtIdx=(curIdx+1u)%16u;
        uint8_t clsNarrow[16]{};
        for (unsigned j=0;j<16;++j) clsNarrow[j]=128;
        clsNarrow[nxtIdx]=124;
        // Advance the peer to nxtIdx (class 124) after 40*1024 = 40960 us, before local expiry at 65536 us.
        h.expectedChannel=161;
        auto af=peerWideAnnouncement(h,all161,clsNarrow,true,true);
        af[72]=uint8_t(winNum); af[73]=uint8_t(winNum>>8);
        af[44]=40; af[45]=0; // down=40 TU = 40960 µs
        const uint64_t injectUs=timer/1000;
        const uint64_t peerEdgeUs=injectUs+40u*1024u;
        s.injectTimed(af,161);
        s.tick(1);
        assert(timer/1000<peerEdgeUs);
        assert(s.directPeerPhy().mode==PhyMode::Vht && s.directPeerPhy().operating().widthMHz==80);
        // 1) Send 12 ms before narrowing at 80 MHz. Clip the deadline to peerEdgeUs before 65536 us.
        timer=(peerEdgeUs-12000)*1000ull;
        Skywalk::Packet p1{h.ethernet(true)};
        Skywalk::Packet *pp1=&p1;
        s.request([&]{ assert(h.offer(&pp1,1)==1); });
        for (unsigned i=0;!p1.disposed;++i) { assert(i<20); s.tick(); }
        assert(p1.completed && p1.success && s.frameDeadline==peerEdgeUs);
        // 2) Submit 100 us before narrowing. A frame needs about 244 us so 80 MHz cannot fit.
        //    Wake at the boundary and renegotiate to 20 MHz in the same 161/80 residence before sending.
        assert(timer/1000<peerEdgeUs-100);
        timer=(peerEdgeUs-100)*1000ull;
        Skywalk::Packet p2{h.ethernet(true)};
        Skywalk::Packet *pp2=&p2;
        s.request([&]{ assert(h.offer(&pp2,1)==1); });
        s.tick(1);
        assert(!p2.disposed && s.directPeerPhy().operating().widthMHz==80);
        for (unsigned i=0;!p2.disposed;++i) { assert(i<20); s.tick(); }
        assert(p2.completed && p2.success && h.open && h.windows.back().number==winNum);
        assert(s.directPeerPhy().operating().widthMHz==20);
        s.sleep();
    }
    {
        // F2. directAgreement crosses the peer's 149 -> 6 departure. Ignore stale allowedPeers in sendDirectBa.
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const uint8_t all149[16]={149,149,149,149,149,149,149,149,149,149,149,149,149,149,149,149};
        const uint32_t flg80[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                  0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
        wideSlots(h,all149,flg80);
        s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); h.automatic(s.e,0); });
        for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<200); s.tick(); }
        const uint8_t allCls128[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
        h.expectedChannel=149;
        s.injectTimed(peerWideAnnouncement(h,all149,allCls128,true,true),149);
        s.tick(2);
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<30); s.tick(); }
        const uint32_t prevWin=h.windows.back().number;
        for (unsigned i=0;!h.open || h.windows.back().number==prevWin;++i) { assert(i<200); s.tick(); }
        const uint32_t winNum=h.windows.back().number;
        const unsigned curIdx=(winNum/4u)%16u;
        const unsigned nxtIdx=(curIdx+1u)%16u;
        uint8_t peerCh[16]{},peerCls[16]{};
        for (unsigned j=0;j<16;++j) { peerCh[j]=149; peerCls[j]=128; }
        peerCh[nxtIdx]=6; peerCls[nxtIdx]=81;
        h.expectedChannel=149;
        auto af=peerWideAnnouncement(h,peerCh,peerCls,true,true);
        af[72]=uint8_t(winNum); af[73]=uint8_t(winNum>>8);
        af[44]=40; af[45]=0; // Peer moves to 6 in 40960 us.
        const uint64_t leaveUs=timer/1000+40u*1024u;
        s.injectTimed(af,149);
        s.tick(1);
        assert(timer/1000<leaveUs);
        timer=(leaveUs-2000)*1000ull;
        const size_t actBefore=s.access.directActions.size();
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        // RX BA setup advances 4 ms past leaveUs. Recheck in sendDirectBa and withhold the response.
        s.directAgreementDelayUs=4000;
        s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,14,64,10,0,false),149);
        s.tick(1);
        s.directAgreementDelayUs=0;
        assert(timer/1000>leaveUs && h.open && s.directBaSize(false,0)==64);
        for (size_t i=actBefore;i<s.access.directActions.size();++i) {
            const auto &f=s.access.directActions[i].bytes;
            assert(!(f.size()>=33 && f[24]==3 && f[25]==1 && f[26]==14));
        }
        s.sleep();
    }
    {
        // F3 (review 2 #3). With 2 ms left, directAgreement crosses local grant end E.
        // a) Two ADDBAs in one tick. If TID 0 crosses E, never start enabling TID 1.
        // b) On dialog replacement, do not enable the new agreement if retireDirectRx(disable) crosses E.
        auto host=networkHost<Backend>();
        auto &s=*host;
        s.access.channel=161;
        s.access.advertisedQos=s.access.acceptedQos=wmmParams();
        s.access.advertisedHt=s.access.acceptedHt=vht80(161,155);
        s.connect();
        Skywalk h(s.e);
        h.setup(s,true,false);
        const uint8_t chMix[16]={149,161,161,161,161,161,161,161,149,161,161,161,161,161,161,161};
        const uint8_t clsMix[16]={128,128,128,128,128,128,128,128,128,128,128,128,128,128,128,128};
        const uint32_t flgMix[16]={0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410,
                                   0x410,0x410,0x410,0x410,0x410,0x410,0x410,0x410};
        wideSlots(h,chMix,flgMix);
        s.request([&]{ assert(!s.e.directRequest(true,129,h.sequence)); h.automatic(s.e,1u|(1u<<8)); });
        for (unsigned i=0;!h.open || h.windows.back().channel!=161;++i) { assert(i<200); s.tick(); }
        h.expectedChannel=161;
        s.injectTimed(peerWideAnnouncement(h,chMix,clsMix,true,true),161);
        s.tick(2);
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<40); s.tick(); }
        // Limit this off-channel 149 grant to 20 ms.
        auto beacon=timer;
        const auto keepAlive=[&] {
            if (!s.access.asleep && timer-beacon>102400000ull) { s.announce(); beacon=timer; }
        };
        s.grantLimitUs=20000;
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        // F3a. With 2 ms remaining before E on 149, inject TID 0 and TID 1 ADDBA in the same tick.
        for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<600); keepAlive(); s.tick(); }
        const uint64_t grantEnd1=s.grantedEnd;
        assert(grantEnd1 && timer/1000<grantEnd1-2000);
        timer=(grantEnd1-2000)*1000ull;
        s.directAgreementDelayUs=4000;
        s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,20,64,10,0,false),149);
        s.injectTimed(directBaAction(h.other,h.mine,bssid,0,1,21,64,20,0,false),149);
        s.tick(1);
        s.directAgreementDelayUs=0;
        assert(timer/1000>grantEnd1 && s.directBaSize(false,0)==64 && s.directBaSize(false,1)==0);

        // F3b. With 2 ms before E2 in the next 149 window, replace dialog 20 with 22.
        // When synchronous disable crosses E2, leave the old agreement down and 22 disabled.
        const uint32_t win1=h.windows.back().number;
        for (unsigned i=0;!h.open || h.windows.back().channel!=149 || h.windows.back().number==win1;++i) {
            assert(i<900);
            keepAlive();
            s.tick();
        }
        const uint64_t grantEnd2=s.grantedEnd;
        assert(grantEnd2 && timer/1000<grantEnd2-2000);
        timer=(grantEnd2-2000)*1000ull;
        s.directAgreementDelayUs=4000;
        s.injectTimed(directBaAction(h.other,h.mine,bssid,0,0,22,64,30,0,false),149);
        s.tick(1);
        s.directAgreementDelayUs=0;
        assert(timer/1000>grantEnd2 && s.directBaSize(false,0)==0);
        s.sleep();
    }
#endif
}

// Exercise tickets alone, including late and duplicate firmware completions, without driver or peer.
inline void staleAction() {
    {
        using M=wa::BaMessage;
        auto ba=std::make_unique<wa::DirectBa>();
        const wa::DirectBa::Scope scope{3,4,5};
        auto &a=ba->deletes[0];
        auto &b=ba->deletes[1];
        a.remember(scope,{},M::delba(0,37,false),12);
        a.remember(scope,{},M::delba(0,37,true),13);
        a.remember(scope,{},M::delba(0,39,false),14);
        // A BAR recovery request without an active agreement has no epoch. Keep the last known one.
        a.remember(scope,{},M::delba(0,37,false));
        b.remember({4,4,5},{},M::delba(0,37,false),15);
        assert(a.rx[0].epoch==14 && a.rx[0].reason==39 && a.tx.epoch==13);
        assert(ba->queueOut(0,scope,M::request(0,1,10,64),16));
        assert(ba->queueOut(1,{4,4,5},M::request(0,2,20,64),17));
        ba->clearPeer(0);
        assert(ba->outCount==1 && ba->out[0].peer==1);
        assert(a.tx.epoch==13 && b.rx[0].epoch==15);
        a.remember({3,4,6},{},M::delba(0,37,false),18);
        assert(a.rx[0].epoch==18 && !a.tx.reason && b.rx[0].epoch==15);
        ba->reset();
        assert(!a.session && !b.session && !ba->outCount);
    }
    using Tx=wa::DirectBa::TxSession;
    for (unsigned cause=0;cause<7;++cause) {
        auto ba=std::make_unique<wa::DirectBa>();
        const wa::Ticket old{3,17,wa::Kind::Action};
        ba->flight=old;
        ba->sentAction.agreementEpoch=7;
        ba->sentAction.message=wa::BaMessage::request(0,6,0,64);
        auto &tx=ba->peers[0].tx;
        tx.a.flow.owner=cause==0 ? 4 : 3;
        tx.a.epoch=cause==1 ? 8 : 7;
        tx.dialog=cause==2 ? 7 : 6;
        tx.state=cause==3 ? Tx::Active : Tx::Waiting;
        auto ticket=old;
        if (cause==4) ++ticket.serial;
        ba->completedAction(ticket,cause==5 ? wa::TxResult::Sent :
                                   cause==6 ? wa::TxResult::Reclaimed : wa::TxResult::Failed);
        assert(tx.state==(cause==3 ? Tx::Active : Tx::Waiting) && tx.a.epoch && !tx.retryAt);
        assert(bool(ba->flight.owner)==(cause==4));
        if (cause!=4) {
            ba->completedAction(old,wa::TxResult::Failed);
            assert(tx.a.epoch);
        }
    }
}

#ifdef WA_EVENT_PROBE
// Distinguish input queue stalls from reorder stalls. R1 recorded 125 full events at 331..342 s
// without causes. Reproduce each kind independently. Never count rejected input as delivered.
inline void pressureKinds() {
    DataManager h;
    h.heard.push_back(h.neighbour());
    auto io=std::make_unique<wa::DirectChannel>();
    auto d=std::make_unique<wa::DirectWork>(*io);
    auto pool=std::make_unique<wa::DirectReorder>();
    io->enabled=true;
    auto &q=io->wanted[0];
    q.key=q.lifetime=1;
    q.destination=h.other;
    auto &binding=d->bound[0];
    binding.installed=true;
    binding.flow.owner=binding.session=binding.lifetime=1;
    binding.remote=h.other;
    const auto *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
    const auto push=[&](unsigned sn,unsigned tid) {
        auto frame=qosData(h,h.ethernet(false),sn,tid);
        return d->receive(frame.data(),unsigned(frame.size()),h.mine,bssid,1,100+sn,true,false,true,100+sn,true);
    };
    for (unsigned i=0;i<64;++i) assert(push(i,1));
    assert(!push(64,1));
    auto &rx=d->ba.peers[0].rx[0];
    rx.lane=wa::DirectBa::openLane(*pool,1,65,64);
    rx.state=wa::DirectBa::RxSession::Active;
    assert(rx.lane && push(65,0) && !push(66,0));
    rx.state=wa::DirectBa::RxSession::Retiring;
    assert(!push(67,0));
    auto &stats=io->step.evidence;
    assert(stats.entryFull==1 && stats.retiringFull==1 && stats.laneFull==1);
    assert(stats.lastEntry==(64u|(1u<<12)));
    assert(io->counters[wa::DirectChannel::RxFull]==3 && stats.blockedAt==164);
    assert(io->received==64);
    io->received=0;
    assert(d->ba.flushRx(*d,180) && io->received==1 && !rx.lane);
    stats.released(180);
    assert(stats.unblocked==1 && stats.longestUs==16 && !stats.blockedAt);
}
#endif

template<class Backend> void retirePressure() {
#if defined(WA_VHT80)
    // D. Under multi-TID pressure (32+34=66 > inputCapacity=64), drain the scan Detach tail in order via Retiring (#4).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const uint8_t *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        assert(h.requestPeer(s,0));
        for (unsigned i=0;!h.cached;++i) { assert(i<80); s.tick(); }
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,15,64,40,0,false),6);
        s.injectAt(directBaAction(h.other,h.mine,bssid,0,1,16,64,10,0,false),6);
        s.tick(4);
        assert(s.directBaSize(false,0)==64 && s.directBaSize(false,1)==64);
        // TID 0 holds 32 (SN 41..72, missing 40), TID 1 holds 34 (11..44, missing 10). Total 66 > 64.
        for (unsigned k=0;k<32;++k) {
            auto e=h.ethernet(false);
            e[21]=uint8_t(100+k);
            s.injectAt(qosData(h,e,41+k,0),6);
        }
        s.tick(2);
        for (unsigned k=0;k<34;++k) {
            auto e=h.ethernet(false);
            e[21]=uint8_t(200+k);
            s.injectAt(qosData(h,e,11+k,1),6);
        }
        s.tick(2);
        assert(h.delivered.empty());
        // An external scan triggers ScanRetention::Detach. The first 64 frames fill direct input.
        // Keep two in Retiring until input drains. Deliver both before peer release and scan completion.
        const auto scansBefore=s.scanStatus.size();
        s.requestScan({6});
        for (unsigned i=0;i<80 && (s.scanStatus.size()==scansBefore || h.delivered.size()<66);++i) s.tick();
        assert(h.delivered.size()==66 && s.scanStatus.size()>scansBefore && !s.scanStatus.back());
        // Verify intact delivery of TID 1's last two frames (232, 233).
        bool saw232=false,saw233=false;
        for (const auto &pkt:h.delivered) {
            if (pkt[21]==232) saw232=true;
            if (pkt[21]==233) saw233=true;
        }
        assert(saw232 && saw233);
#ifdef WA_EVENT_PROBE
        s.e.observe();
        auto stats=std::make_unique<wa::DirectEvidence>();
        assert(s.owner.evidenceReport.size()==sizeof(*stats));
        memcpy(stats.get(),s.owner.evidenceReport.data(),sizeof(*stats));
        assert(stats->delivered==66 && stats->peak==64);
        assert(!stats->entryFull && !stats->retiringFull && !stats->laneFull);
#endif
        s.sleep();
    }

#endif
}

template<class Backend> void scenarios() {
    staleAction();
#ifdef WA_EVENT_PROBE
    pressureKinds();
#endif
    retirePressure<Backend>();
    baAddressChecks();
    directWideNegotiation<Backend>();
    directTxBlockAck<Backend>();
    directRxBlockAck<Backend>();
    rxDuringAddba<Backend>();
    directIsolationAndLossless<Backend>();
    puts("Shared AWDL tests passed 80/40/20 negotiation, VHT exclusion on 2.4 GHz, QoS, bidirectional BA reordering, isolation and teardown");
}

}
}
