#pragma once
#include "bridge/coordinator.hpp"
#include <memory>

namespace {
inline Bytes blockAckRequest(const uint8_t *ap,const uint8_t *local,unsigned tid,unsigned sn) {
    Bytes bar(20);
    bar[0]=0x84;
    memcpy(bar.data()+4,local,6);
    memcpy(bar.data()+10,ap,6);
    bar[16]=4;
    bar[17]=uint8_t(tid<<4);
    bar[18]=uint8_t(sn<<4);
    bar[19]=uint8_t(sn>>4);
    return bar;
}

inline Bytes numbered(const uint8_t *ap,const Bytes &packet,unsigned tid,unsigned sn,bool secure) {
    auto f=data(ap,packet.data(),false,secure,tid);
    f[22]=uint8_t(sn<<4);
    f[23]=uint8_t(sn>>4);
    f.resize(32);
    f.insert(f.end(),packet.begin()+12,packet.end());
    return f;
}

template<class Backend> void htNegotiation() {
    auto memory=std::make_unique<RxStream>();
    for (unsigned mode=0;mode<13;++mode) {
        Desktop<Backend> d(Backend::defaults(),{BlockAckPolicy::Disabled,BlockAckPolicy::Device});
        auto &ap=d.access;
        if (mode==10) ap.channel=6;
        auto &hw=static_cast<Coordinator &>(*d.machine);
        hw.mode=mode ? StationMode::Ht20 : StationMode::Wmm;
        ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        switch (mode) {
        case 1: ap.advertisedQos.clear(); break;
        case 2: ap.advertisedHt[37]=1; break; // Require the client to receive a second stream.
        case 3: ap.advertisedHt[5]=0; break;
        case 4: ap.acceptedQos.clear(); break;
        case 5: ap.acceptedHt.clear(); break;
        case 6: ap.acceptedHt[30]=157; break;
        case 7: ap.acceptedHt[5]=0; break;
        case 8: ap.acceptedHt.insert(ap.acceptedHt.end(),ap.advertisedHt.begin(),ap.advertisedHt.end()); break;
        case 11: case 12: {
            // AP advertises 80 MHz and two streams on 161. Client requests HT20 only.
            Bytes extra={191,12,0,0,0,0,0xfa,0xff,0,0,0xfa,0xff,0,0,
                         192,5,1,155,0,0xfc,0xff,255,22,35,0,0,0,0,0,0,
                         4,0,0,0,0,0,0,0,0,0,0,0xfa,0xff,0xfa,0xff,
                         255,7,36,0,0,0,0,0xfc,0xff};
            ap.advertisedHt.insert(ap.advertisedHt.end(),extra.begin(),extra.end());
            if (mode==12) extra[17]=42;
            ap.acceptedHt.insert(ap.acceptedHt.end(),extra.begin(),extra.end());
            break;
        }
        }
        d.associate(commandFor(ap.address));
        d.run(12);
        d.announce();
        const bool negotiated=mode>=9;
        assert(d.link && ap.requestedHt==(mode>=4));
        assert(hw.station().home()==ChannelSpec(ap.channel));
#ifdef WA_VHT80
        assert(d.radio.description().permits(d.radio.region,{5,161,155,80}));
        assert(d.radio.description().enabled.streams==2);
#else
        assert(!d.radio.description().permits(d.radio.region,{5,161,155,80}));
        assert(d.radio.description().enabled.streams==1);
#endif
        assert(hw.openRx({d.link},1,ap.channel,0,8,*memory)==negotiated);
        if (negotiated) assert(hw.closeRx({d.link},1));
        assert((hw.pull({d.link,{Interface::Station,0,5}},false)==Pull::All)==(mode!=1 && mode!=4));
        d.stop();
    }
    puts("HT20 passed dual-band negotiation, single stream, basic MCS, absent WMM and fallback on missing or conflicting parameters");
}

template<class Backend> void openReorder() {
    auto memory=std::make_unique<RxStream>();
    Desktop<Backend> d(Backend::defaults(),{BlockAckPolicy::Disabled,BlockAckPolicy::Device});
    auto &ap=d.access;
    auto &hw=static_cast<Coordinator &>(*d.machine);
    hw.mode=StationMode::Ht20;
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    d.associate(commandFor(ap.address));
    d.run(12);
    d.announce();
    assert(d.link);
    const Flow q{d.link,{Interface::Station,0,4}};
    assert(!hw.openRx(q,0,ap.channel,4095,8,*memory));
    assert(!hw.openRx(q,1,149,4095,8,*memory));
    assert(!hw.openRx({d.link+1,q.path},1,ap.channel,4095,8,*memory));
    assert(!hw.openRx({d.link,{Interface::Direct,1,4}},1,ap.channel,4095,8,*memory));
    assert(hw.openRx(q,1,ap.channel,4095,8,*memory));
    assert(!hw.openRx(q,2,ap.channel,0,8,*memory));
    assert(!hw.openRx({d.link},1,ap.channel,0,8,*memory));
    auto count=d.incoming;
    auto down=echo(d.localMac,true);
    auto wire=[&](unsigned sn) { return numbered(ap.address,down,4,sn,false); };
    d.injectFrame(wire(0));
    d.step();
    assert(d.incoming==count);
    d.injectFrame(wire(0));
    d.injectFrame(wire(4095));
    d.step();
    count+=2;
    assert(d.incoming==count);
    d.injectFrame(wire(4095));
    d.injectFrame(wire(3));
    d.step();
    const auto bar=blockAckRequest(ap.address,d.localMac,4,3);
    auto wrong=bar;
    wrong[10]^=4;
    d.injectFrame(wrong);
    wrong=bar;
    wrong[4]^=4;
    d.injectFrame(wrong);
    wrong=bar;
    wrong[16]|=2;
    d.injectFrame(wrong);
    d.radio.injectAt(bar,157);
    d.step(10);
    assert(d.incoming==count);
    d.injectFrame(bar);
    d.step(10);
    assert(d.incoming==++count);
    d.injectFrame(wire(7));
    d.step();
    d.step(39999);
    assert(d.incoming==count);
    d.step(1);
    assert(d.incoming==++count);
    d.injectFrame(wire(9));
    d.step();
    assert(!hw.closeRx(q,2) && hw.closeRx(q,1));
    assert(!hw.openRx(q,1,ap.channel,8,8,*memory));
    assert(hw.openRx(q,2,ap.channel,8,8,*memory));
    d.injectFrame(wire(8));
    d.step();
    assert(d.incoming==++count);
    d.injectFrame(wire(10));
    d.step();
    assert(d.incoming==count);
    d.stop();
    assert(!memory->bound());
    puts("RX window passed wraparound, duplicates, gap expiry, valid and off-channel BARs, session revocation and generation reuse");
}
}
