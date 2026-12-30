#pragma once
// 25G332 same-SSID APs authenticate independently over the air. Control uses only WCL messages and queries.
// One hostap authenticator switches in observed association order. Never read PMK from the driver.
namespace {
template<class Backend> void roamWpa() {
#ifdef WA_VHT80
    enum Case { Weak, Boost, Forced, Fallback, AuthFailed, AssocFailed, NoKeys, Both, Sleep, Off };
    for (auto which:{Weak,Boost,Forced,Fallback,AuthFailed,AssocFailed,NoKeys,Both,Sleep,Off}) {
        auto owner=std::make_unique<PersonalTask<Backend>>();
        auto &s=*owner;
        auto &old=s.access;
        old.channel=36;
        old.signal=-80;
        bool wide=false;
#ifdef WA_HE80
        wide=which==Forced;
        if (wide) {
            old.advertisedQos=old.acceptedQos=wmmParams();
            auto info=he80(36,0);
            info[68]=0; // VHT Operation takes the 40 MHz primary and secondary channels from HT Operation.
            old.advertisedHt=old.acceptedHt=info;
        }
#endif
        // wa_random writes exactly 32 bytes. beginJoin takes the first 24.
        uint8_t password[32],pmk[32];
        wa_random(password);
        for (auto &v:password) v='A'+v%26;
        const uint8_t name[]={'t','e','s','t'};
        assert(!wa_pmk(password,24,name,sizeof name,pmk));
        s.beginJoin(old.address,password);
        s.handshake(pmk);
        if (wide) {
            s.observe();
            assert(old.requestedHe && s.metrics.link.widthMHz==40);
            assert(s.reportIp(s.ipRound,IpResult::Dhcp));
        } else s.exercise();
        const auto cycle=s.ipRound; const auto refresh=s.net.refreshes;
        PersonalAp<WirelessAp> next;
        next.address=wlan::router;
        next.channel=161;
        next.signal=which==Boost ? -74 : -28;
#ifdef WA_HE80
        if (wide) {
            next.advertisedQos=next.acceptedQos=wmmParams();
            next.advertisedHt=next.acceptedHt=he80(161,155);
        }
#endif
        old.neighbour=&next;
        if (which==Fallback || which==AssocFailed) next.rejectReassoc=11;
        if (which==AssocFailed) next.rejectAssoc=17;
        if (which==AuthFailed || which==Both) next.rejectAuth=17;
        if (which==Both) old.rejectAuth=17;
        auto pump=[&](auto done) {
            for (unsigned i=0;!done();++i) {
                assert(i<3000 && linkUp && s.net.active && !down);
                s.tick();
            }
        };
#ifdef WA_AWDL
        discovery_tests::Skywalk sky(s.e);
        if (which==Forced) sky.setup(s,true,false,36);
#endif
        s.hold454=true;
        if (which==Weak || which==Boost) {
            uint8_t raw[572]{};
            raw[184]=1;
            auto word=[&](unsigned field,int v) {
                raw[188+field]=uint8_t(v); raw[189+field]=uint8_t(v>>8);
            };
            word(4,-75); word(6,-95); word(8,1); word(10,20); word(12,1);
            word(14,2); word(16,10); word(28,3); word(44,10); word(46,-75); word(48,5);
            raw[560]=11; raw[571]=0xaa;
            uint8_t lock=1, excluded[43]={1};
            memcpy(excluded+1,next.address,6);
            s.request([&] {
                assert(!s.e.roamLock(&lock,1));
                assert(s.e.roamProfile(raw,571)==kIOReturnBadArgument);
                assert(!s.e.roamProfile(raw,sizeof raw));
            });
            const auto before=old.searches;
            s.announce(); s.tick(20);
            assert(old.searches==before);
#ifdef WA_EVENT_PROBE
            s.e.observe();
            assert(s.owner.roamStats.size()==17 && !s.owner.roamStats[6] &&
                   int32_t(s.owner.roamStats[15])==-75 && s.owner.roamStats[16]==10);
#endif
            lock=0;
            s.request([&]{ assert(!s.e.excludeBss(excluded,43)); assert(!s.e.roamLock(&lock,1)); });
            pump([&]{return old.searches!=before;});
            const auto until=timer+2500000000ULL;
            pump([&]{return timer>=until;});
            assert(!next.authRequests && linkUp && s.scanStatus.empty());
            excluded[0]=0;
            s.request([&]{ assert(!s.e.excludeBss(excluded,43)); });
            s.announce();
        } else {
            uint8_t raw[188]{};
            memcpy(raw+100,next.address,6);
            raw[144]=1; raw[148]=1; raw[0]=161; raw[1]=0xd0;
            raw[152]=0x80; raw[187]=4; memcpy(raw+155,name,4);
            s.request([&]{ assert(!s.e.reassociate(raw,sizeof raw)); });
        }
        pump([&]{return next.authRequests;});
        if (which==Sleep || which==Off) {
            if (which==Off) {
                s.request([&]{s.e.switchPower(false);});
                s.tick();
                assert(!linkUp);
            }
            s.sleep();
        } else {
            // Wait for target rejection or withhold EAPOL after target association to time out the handshake.
            if (which==NoKeys) {
                pump([&]{return next.reassociations;});
                s.tick(3);
                timer+=13000000000ULL;
            }
            const bool back=which==AuthFailed || which==AssocFailed || which==NoKeys || which==Both;
            pump([&]{return back ? old.authRequests>=2 : next.reassociations && (which!=Fallback || next.joins);});
            if (which==Both) {
                s.tick(10);
                assert(!linkUp && !s.net.active && down==1 && s.moves.size()==1 && s.moves[0][0]);
                s.sleep();
            } else {
                s.tick(4);
                if (which!=AuthFailed) assert(next.reassociations==1 && !memcmp(next.previousAp.bytes,old.address,6));
                if (which==Fallback || which==AssocFailed) assert(next.joins==1);
                ap_destroy(); old.active=false;
                auto handshake=[&](auto &peer) {
                    peer.start(pmk);
                    s.injectAt(peer.advertisement(),peer.channel);
                    for (int round=0;round<2;++round) {
                        s.injectAt(peer.message(false),peer.channel); s.tick();
                        peer.accept(false); s.tick();
                        assert(linkUp && !down);
                    }
                };
                if (back) handshake(old); else handshake(next);
                s.tick(3);
                if (!back) {
                    assert(s.movedLinks==1 && s.moves.empty());
                    s.hold454=false;
                    const auto calls=s.e.linkDone.read().calls;
                    s.request([&]{
                        assert(s.e.updateFastLane(nullptr)==kIOReturnBadArgument);
                        uint8_t pending[188]{};
                        pending[144]=1;
                        memcpy(pending+100,old.address,6);
                        assert(s.e.reassociate(pending,sizeof pending)==kIOReturnBusy);
                    });
                    s.tick(2);
                    assert(s.moves.empty() && s.e.linkDone.read().calls==calls);
                    // On hardware, 502 confirms after 454. Seamless handoff needs no new IP notification.
                    const uint8_t flags[]={uint8_t(which!=Fallback),uint8_t(which==Weak || which==Forced)};
                    s.request([&]{assert(!s.e.updateFastLane(flags));});
                    assert(s.infra.fastlaneCapable==bool(flags[0]) && s.e.linkDone.read().calls==calls);
                }
                pump([&]{return !s.moves.empty();});
                assert(s.moves.size()==1 && bool(s.moves[0][0])==back && s.movedLinks==unsigned(!back));
#ifdef WA_EVENT_PROBE
                s.e.observe();
                const auto &stats=s.owner.roamStats;
                assert(stats.size()==17 && stats[0]==1 && stats[7]==1 && stats[9]==next.reassociations &&
                       stats[10]==!back && stats[11]==back && !stats[12] && stats[13]);
                if (which==Weak || which==Boost)
                    assert(stats[1]==1 && stats[2]==11 && stats[3]==2 && int32_t(stats[4])==-75 &&
                           stats[5]==10 && stats[6]>=2 && stats[8] && stats[14]==8);
#endif
                auto &peer=back ? static_cast<WirelessAp &>(old) : static_cast<WirelessAp &>(next);
                assert(!memcmp(s.linkPeer.bytes,peer.address,6) && s.scanStatus.empty());
                assert(s.ipRound==cycle && s.net.refreshes==refresh && !down && s.associations==1);
                if (wide) {
                    s.observe();
                    assert(next.requestedHe && s.metrics.link.widthMHz==80 && s.metrics.link.centerChannel==155);
                }
                const auto prior=peer.outbound;
                s.queuePacket(echo(s.localMac,false));
                pump([&]{return peer.outbound!=prior;});
                auto wire=peer.last;
                if (wide) {
                    assert(wire[0]==0x88 && wire.size()>=34);
                    wire[0]=8;
                    wire.erase(wire.begin()+24,wire.begin()+26);
                }
                const auto reply=gatewayReply(wire);
                assert(!reply.empty());
                auto frame=data(peer.address,s.localMac,false,true);
                frame.resize(30);
                frame.insert(frame.end(),reply.begin()+12,reply.end());
                const auto delivered=s.bsd.delivered;
                s.injectStation(frame,peer.channel,++peer.counter);
                pump([&]{return s.bsd.delivered!=delivered;});
                assert(s.bsd.last==echo(s.localMac,true));
#ifdef WA_AWDL
                if (which==Forced) {
                    const auto windows=sky.windows.size();
                    discovery_tests::appleSlots(s,sky,{161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161});
                    pump([&]{return sky.windows.size()>windows && sky.windows.back().channel==161;});
                    assert(!sky.wrongState);
                }
#endif
                if (!back) {
                    uint8_t another[188]{};
                    another[144]=1;
                    memcpy(another+100,old.address,6);
                    s.request([&]{ assert(!s.e.reassociate(another,sizeof another)); });
                }
                s.sleep();
            }
        }
        const auto *bytes=reinterpret_cast<const uint8_t *>(&s.auth);
        assert(std::search(bytes,bytes+sizeof s.auth,pmk,pmk+32)==bytes+sizeof s.auth);
        erase(password,sizeof password); erase(pmk,sizeof pmk);
    }
    puts("WCL weak-signal and directed roaming, dual-AP hostap fallback, carrier continuity and data flow passed");
#endif
}
}
