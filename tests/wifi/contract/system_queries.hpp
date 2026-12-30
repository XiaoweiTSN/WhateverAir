#pragma once
#include "network_task.hpp"
#include "phy_sample.hpp"

namespace {
// Read 25G332 consumer offsets. Detect out-of-bounds access, mixing on-air IEs or inferring local state from AP.
template<class Backend> void cardQueries() {
    uint8_t element[28]{};
    assert(!wa_wifi_offer(&fullPhy,45,2,80,2,element,28));
    assert(!wa_wifi_offer(&fullPhy,45,2,20,3,element,28));
    assert(!wa_wifi_offer(&fullPhy,191,2,40,1,element,14));
    assert(!wa_wifi_offer(&fullPhy,255,5,80,1,element,23));
    for (auto b:element) assert(!b);
    assert(wa_wifi_offer(&fullPhy,255,2,20,1,element,24));
    assert(element[9]==32 && element[20]==254 && !element[24]);
    auto model=networkHost<Backend>();
    auto &s=*model;
#ifdef WA_HE80
    // Freeze identity on first publication. Restart cannot silently change optional fields or lose TX capabilities.
    auto other=s.description();
    other.phy.hePhy[2]^=4;
    assert(other.valid() && !s.identify(other));
    uint8_t he[40]{};
    other.phy.heTx=0xffff;
    assert(!other.valid() && !wa::tahoe::describeLocalPhy(570,other,s.region,he));
#endif
    uint8_t before[3][42]{};
    for (unsigned linked=0;linked<2;++linked) {
        if (linked) s.connect(); // An AP without HT cannot hide local HT capability.
        unsigned row=0;
        for (auto kind:{154u,214u,570u}) {
            const unsigned n=kind==154 ? 32 : kind==214 ? 20 : 40;
            uint8_t packet[42]; memset(packet,0x5a,sizeof packet);
            auto *p=packet+1;
            s.request([&] {
                assert(s.e.localPhy(kind,nullptr,n)==kIOReturnBadArgument);
                assert(s.e.localPhy(kind,p,n-1)==kIOReturnBadArgument);
                for (auto byte:packet) assert(byte==0x5a);
                const auto result=s.e.localPhy(kind,p,n);
                bool supported=false;
#ifdef WA_HT20
                supported=kind==154;
#endif
#ifdef WA_VHT80
                supported|=kind==214;
#endif
#ifdef WA_HE80
                supported|=kind==570;
#endif
                if (!supported) {
                    assert(result==kIOReturnUnsupported);
                    for (auto byte:packet) assert(byte==0x5a);
                    return;
                }
                assert(!result && p[0]==1 && !p[1] && !p[2] && !p[3]);
                if (kind==154) {
                    assert(p[4]==45 && p[5]==26 && p[9]==255 && p[21]==1);
#ifdef WA_VHT80
                    assert((p[6]&2) && p[10]==255);
#else
                    assert(!(p[6]&2) && !p[10]);
#endif
                } else if (kind==214) {
                    assert(p[4]==191 && p[5]==12 && (p[6]&32) && p[10]==0xfa && p[11]==255);
                    assert(p[14]==0xfa && p[15]==255 && !p[18] && !p[19]);
                } else {
                    assert(s.wcl.caps[17]&128);
                    assert(p[8]==1 && p[9]==8 && (p[14]&6)==2);
                    assert(p[26]==0xfa && p[27]==255 && p[28]==0xfa && p[29]==255);
                    for (unsigned i=30;i<38;++i) assert(p[i]==255);
                    assert(!p[25] && !p[38] && !p[39]);
                }
                assert(packet[0]==0x5a && p[n]==0x5a);
            });
            if (!linked) memcpy(before[row],packet,sizeof packet);
            else assert(!memcmp(before[row],packet,sizeof packet));
            ++row;
        }
    }
    auto checkRate=[&](unsigned want) {
        s.request([&] {
            uint32_t reply[7]{};
            reply[6]=0xbaff;
            assert(s.e.txQuery(8,reply,23)==kIOReturnBadArgument);
            const auto status=s.e.txQuery(8,reply,24);
            if ((status==kIOReturnSuccess)!=bool(want))
                fprintf(stderr,"Expected TX rate %u, system reported %u, status %x\n",want,reply[2],unsigned(status));
            assert((status==kIOReturnSuccess)==bool(want));
            assert(reply[0]==!!want && reply[1]==!!want && reply[2]==want);
            assert(!reply[3] && !reply[4] && !reply[5] && reply[6]==0xbaff);
            assert(s.e.txQuery(57,reply,8)!=kIOReturnSuccess); // OFDM has no HT index.
            assert(s.e.txQuery(55,reply,8)!=kIOReturnSuccess);
            assert(s.e.txQuery(195,reply,20)!=kIOReturnSuccess);
        });
    };
    checkRate(0); // Negotiation and beacons alone cannot supply a TX sample.
    s.access.report=WirelessAp::Ofdm54;
    const auto count=s.access.outbound;
    s.queuePacket(echo(s.localMac,false));
    for (unsigned i=0;s.access.outbound==count;++i) { assert(i<5); s.tick(); }
    const auto sent=timer; // Use the simulated AP's receive time. Queries never read the driver's sample timestamp.
    s.tick(2);
    checkRate(54);
    s.access.report=WirelessAp::NoSample;
    timer=sent+2000000000ull;
    checkRate(54);
    timer+=1000;
    checkRate(54);
    // Idle time or beacons alone leave the TX sample valid for this association.
    timer=sent+2100000000ull;
    s.announce();
    s.tick(2);
    checkRate(54);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.policies.size()==97 && s.owner.policies[6]==54);
#endif
    s.access.report=WirelessAp::Ofdm54;
    s.transmit(echo(s.localMac,false));
    s.tick(2);
    checkRate(54);
    s.request([&]{assert(!s.e.leave(false));});
    s.tick(5);
    s.request([&] {
        uint32_t reply[6]{};
        assert(s.e.txQuery(8,reply,24)==IOReturn(0xe0822403));
    });
    s.connect();
    checkRate(0);
    s.sleep();
    checkRate(0);
    model.reset();
#ifdef WA_HT20
    for (bool vht:{false,true}) {
#ifndef WA_VHT80
        if (vht) continue;
#endif
        auto link=networkHost<Backend>();
        auto &t=*link;
        auto &ap=t.access;
        ap.channel=161;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=vht ? vht80(161,155) : ht20(161);
        t.connect();
        t.request([&] {
            uint32_t reply[2]{};
            assert(t.e.txQuery(353,reply,8)==kIOReturnNotReady);
        });
        ap.report=vht ? WirelessAp::Vht80Short : WirelessAp::Ht20Long;
        const auto count=ap.outbound;
        const auto frame=echo(t.localMac,false);
        std::vector<Bytes> sent;
        ap.capture=&sent;
        t.queuePacket(frame);
        t.tick(4);
        ap.capture=nullptr;
        // An ADDBA may follow the data frame. Check the data frame to avoid sampling a management frame.
        assert(ap.outbound==count+1 && sent.size()==1 && sent[0].size()==frame.size()+20 && sent[0][0]==0x88);
        assert(!memcmp(sent[0].data()+32,frame.data()+12,frame.size()-12));
        timer+=2100000000ull;
        t.request([&] {
            uint32_t reply[6]={0,0,0xbeef};
            assert(t.e.txQuery(55,reply,7)==kIOReturnBadArgument && !reply[1]);
            assert(!t.e.txQuery(353,reply,8) && reply[0]==1 && reply[1]==(vht ? 2u : 1u));
            assert(!t.e.txQuery(55,reply,8) && reply[0]==1 && reply[1]==(vht ? 400u : 800u));
            assert(reply[2]==0xbeef);
            assert(!t.e.txQuery(8,reply,24) && reply[2]==(vht ? 866u : 65u));
            assert(!t.e.txQuery(57,reply,8) && reply[1]==(vht ? 9u : 7u));
            const auto rc=t.e.txQuery(195,reply,20);
            if (vht) assert(!rc && reply[1]==9 && reply[2]==2 && reply[3]==80 && reply[4]==400);
            else assert(rc==kIOReturnUnsupported);
        });
        if (vht) {
            // Even a negotiated 2SS link can transmit at 1SS. Report the stream count from the last TX.
            ap.report=WirelessAp::Ht20Long;
            t.queuePacket(frame);
            t.tick(4);
            t.request([&] {
                uint32_t reply[6]{};
                assert(!t.e.txQuery(8,reply,24) && reply[2]==65);
                assert(!t.e.txQuery(353,reply,8) && reply[1]==1);
            });
        }
        t.sleep();
    }
#endif
    puts("Local HT, VHT and HE queries passed layout, length, disabled state and consistency before and after joining");
}
}
