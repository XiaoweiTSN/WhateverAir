#pragma once
#include "receiver.hpp"

namespace {
template<class Backend> void roamingRequests() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
    auto &w=s.wcl;
    auto &ap=s.access;
    ap.channel=1;
    assert((w.caps[3]&0x20) && !(w.caps[7]&2) && !(w.caps[9]&64) && !(w.caps[11]&64));
    assert(w.singleApRequest(s.linkPeer,false).empty());
    auto lock=[&](uint8_t value) {
        s.request([&] { assert(!s.e.roamLock(&value,1)); });
    };
    auto join=[&](uint8_t ch) {
        const auto scanned=s.scanStatus.size();
        const auto start=timer/1000;
        s.requestScan({ch});
        for (unsigned i=0;i<1000 && s.scanStatus.size()==scanned;++i) s.tick();
        assert(s.scanStatus.size()==scanned+1 && !s.scanStatus.back());
        MacAddress bssid{};
        for (const auto &entry:w.neighbours) {
            const auto &row=entry.row;
            if (entry.seen>=start && row[0x27]==ch && row[0x26]==4 && !memcmp(row.data()+6,"test",4))
                memcpy(bssid.bytes,row.data()+0x29,6);
        }
        assert(bssid.valid());
        s.request([&] { assert(!s.requestJoin(commandFor(bssid.bytes))); });
        s.tick(16);
        assert(!linkUp);
        s.announce(); s.tick();
        assert(linkUp && s.linkPeer==bssid);
    };
    join(1);
    s.exercise();
    assert(w.singleApRequest(s.linkPeer,true).empty());
    const auto attempt=w.singleApRequest(s.linkPeer,false);
    assert(attempt.size()==188);
    const auto previous=s.linkPeer;
    const auto calls=s.e.linkDone.read().calls;
    const auto searches=ap.searches;
    auto ask=[&](const Bytes &request) {
        IOReturn response=kIOReturnError;
        s.request([&] { response=s.e.reassociate(request.data(),request.size()); });
        w.reassocResult(response,true);
        assert(w.saved==(response==kIOReturnBusy) && w.awaitCompletion==!response);
        return response;
    };
    // Keep one retry only for explicit transient busy. A refusal cannot leave a request pending indefinitely.
    w.reassocResult(kIOReturnBusy,false); assert(!w.saved);
    w.reassocResult(kIOReturnBusy,true); assert(w.saved);
    assert(!ask(attempt) && ask(attempt)==kIOReturnBusy);
    for (unsigned i=0;s.moves.empty();++i) { assert(i<2000); s.tick(); }
    assert(s.moves.back()[0] && ap.searches>searches && s.scanStatus.size()==1);
    w.lockRoam(4,true,lock);
    w.lockRoam(16,true,lock);
    w.lockRoam(4,false,lock);
    assert(w.lockCommands==1 && ask(attempt)==kIOReturnNotPermitted);
    uint8_t invalid=2;
    s.request([&] {
        assert(s.e.roamLock(&invalid,1)==kIOReturnBadArgument);
        assert(s.e.roamLock(&invalid,0)==kIOReturnBadArgument);
    });
    assert(ask(attempt)==kIOReturnNotPermitted);
    w.lockRoam(16,false,lock);
    w.lockRoam(16,false,lock,true);
    assert(w.lockCommands==3 && !ask(attempt));
    auto directed=attempt;
    memcpy(directed.data()+100,wlan::router,6);
    directed[148]=1; directed[0]=161; directed[1]=0xd0;
    assert(ask(directed)==kIOReturnBusy);
    for (unsigned i=0;s.moves.size()<2;++i) { assert(i<2000); s.tick(); }
    assert(!ask(directed));
    auto bad=directed;
    bad[144]=8; assert(ask(bad)==kIOReturnBadArgument);
    bad=directed; bad[148]=51; assert(ask(bad)==kIOReturnBadArgument);
    bad=directed; bad[187]=33; assert(ask(bad)==kIOReturnBadArgument);
    bad=directed; bad.pop_back(); assert(ask(bad)==kIOReturnBadArgument);
    for (unsigned i=0;s.moves.size()<3;++i) { assert(i<2000); s.tick(); }
    assert(s.linkPeer==previous && linkUp && ap.joins==1 && !ap.leaves && ap.searches>searches &&
           s.e.linkDone.read().calls==calls);
    s.transmit(echo(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==echo(s.localMac,true));
    // Roam lock allows user scans and explicit joins. Shutdown clears the lock.
    w.lockRoam(2,true,lock);
    s.request([&] { assert(!s.e.leave(false)); });
    s.tick(12);
    assert(!linkUp && ask(attempt)==kIOReturnNotReady);
    ap.channel=161;
    join(161);
    assert(w.singleApRequest(s.linkPeer,false).empty());
    assert(linkUp && ap.joins==2);
    s.sleep(); s.wake();
    join(161);
    assert(!ask(attempt));
    s.sleep();
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v[46]==2 && v[47]==2 && v[48]==6 && v[49]==2 && v[50]==2 && !v[70]);
    assert(v[55]>=3);
#endif
}

// Both APs verify address, channel and reassociation on air. The host sees the switch only through events.
template<class Backend> void roamOpen() {
    for (unsigned mode=0;mode<6;++mode) {
        auto host=networkHost<Backend>(false,true);
        auto &s=*host;
        auto &old=s.access;
        old.signal=-80;
        if (mode==1) s.fastLaneFlags[0]=1;
        s.connect();
        if (!mode) {
            old.report=WirelessAp::Ofdm54;
            s.transmit(echo(s.localMac,false));
            s.tick(2);
            s.request([&] {
                uint32_t rate[6]{};
                assert(!s.e.txQuery(8,rate,24) && rate[2]==54);
            });
            old.report=WirelessAp::NoSample;
            s.fastLaneFlags[0]=s.fastLaneFlags[1]=1;
        }
        WirelessAp next;
        next.address=wlan::router;
        next.channel=161;
        next.signal=-28;
        old.neighbour=&next;
        if (mode==1) next.rejectReassoc=11;
        if (mode==2) next.rejectAuth=17;
        if (mode==4) {
            // A 6 GHz request cannot target a matching channel number on 5 GHz. The negative threshold comes from 426.
            uint8_t raw[188]{};
            memcpy(raw+100,next.address,6);
            raw[144]=raw[148]=1;
            raw[0]=next.channel;
            raw[1]=0x50;
            for (unsigned k=1;k<=2;++k) {
                s.request([&]{assert(!s.e.reassociate(raw,sizeof raw));});
                for (unsigned i=0;s.moves.size()<k;++i) { assert(i<2000 && !next.authRequests); s.tick(); }
                assert(s.moves.back()[0] && !next.authRequests && !down);
                raw[1]=0xd0;
                raw[154]=uint8_t(-27);
            }
            s.sleep();
            continue;
        }
        if (mode==5) {
            struct Occupant final : PeerPort {
                unsigned denied=0;
                BeforeScan beforeScan(const ScanRelease &t) override {
                    if (t.reason==ReleaseReason::Scan) return BeforeScan::Compatible;
                    assert(t.reason==ReleaseReason::Join);
                    ++denied;
                    return BeforeScan::Refused;
                }
                void completed(Ticket,TxResult) override { assert(false); }
            } occupant;
            auto &r=static_cast<Coordinator &>(*s.io.runtime);
            const Flow flow{9,{Interface::Direct,1,0}};
            assert(r.attach(flow,old.channel,occupant));
            uint8_t raw[188]{};
            s.request([&]{assert(!s.e.reassociate(raw,sizeof raw));});
            for (unsigned i=0;s.moves.empty();++i) {assert(i<2000 && occupant.denied<=1);s.tick();}
            assert(occupant.denied==1 && s.moves.back()[0] && !next.authRequests && !down);
            s.transmit(echo(s.localMac,false));
            assert(r.detach(flow));
            s.sleep();
            continue;
        }
        if (mode==3) {
            uint8_t profile[572]{};
            auto *band=profile+(old.channel>14 ? 184 : 0);
            band[0]=1;
            band[8]=181; band[9]=255;
            band[10]=161; band[11]=255;
            band[16]=1; band[48]=10;
            const auto before=old.searches;
            for (uint8_t bands:{0,4}) {
                band[32]=bands;
                s.request([&]{ assert(!s.e.roamProfile(profile,sizeof profile)); });
                s.announce(); s.tick(30);
                assert(old.searches==before);
            }
            band[32]=3;
            memcpy(band+64,band+4,60);
            band[8]=band[9]=0;
            s.request([&]{ assert(!s.e.roamProfile(profile,sizeof profile)); });
            s.announce(); s.tick(30);
            assert(old.searches==before);
            band[8]=181; band[9]=255;
            s.holdScan();
            s.request([&] { assert(!s.e.roamProfile(profile,sizeof profile)); });
            s.announce();
            for (unsigned i=0;old.searches==before;++i) {assert(i<1000);s.tick();}
            const auto results=s.scanResults;
            s.requestScan({old.channel});
            s.tick(2);
            assert(s.scanStatus.empty() && s.scanResults==results);
            s.finishScan();
            for (unsigned i=0;s.scanStatus.empty();++i) {assert(i<1000);s.tick();}
            assert(s.scanStatus.size()==1 && !s.scanStatus.back() && !next.authRequests);
            s.announce();
        } else {
            uint8_t raw[188]{};
            if (!mode) memset(raw+100,255,6);
            else memcpy(raw+100,next.address,6);
            raw[144]=1;
            s.request([&] { assert(!s.e.reassociate(raw,sizeof raw)); });
        }
        for (unsigned i=0;s.moves.empty();++i) {
            assert(i<2000 && !down && linkUp);
            if (mode==2 && old.joins==2) s.announce();
            else if (next.reassociations && (mode!=1 || next.joins)) s.injectAt(next.advertisement(),next.channel);
            s.tick();
        }
        const bool rollback=mode==2;
        assert(!down && linkUp && next.authRequests && s.moves.size()==1 && bool(s.moves[0][0])==rollback);
        assert(s.movedLinks==!rollback && next.joins==(mode==1) && s.scanStatus.size()==unsigned(mode==3));
#ifdef WA_EVENT_PROBE
        if (mode==3) {
            s.e.observe();
            const auto &stats=s.owner.roamStats;
            assert(stats[6]==2 && !stats[8] && stats[10]==1);
        }
#endif
        if (!rollback) assert(next.reassociations==1 && !memcmp(next.previousAp.bytes,old.address,6));
        if (!mode) s.request([&] {
            uint32_t reply[6]{};
            assert(s.e.txQuery(8,reply,24)==kIOReturnNotReady);
            assert(s.e.txQuery(353,reply,8)==kIOReturnNotReady);
        });
        s.sleep();
    }
}

// WCL takes only observed channels from 424. The system updates the list without synthesizing BSSID or 201.
template<class Backend> void systemNeighbours() {
    // Provide the same usable primary channels while preserving backend power, width and regional constraints.
    static const Region map=[] {
        Region r=Backend::defaults();
        for (uint8_t ch:{1,2,3,4,5,6,11,36,161}) {
            if (!r.find(ch)) { assert(r.count<64); r.rules[r.count++]={ch,0,true,true,false}; }
            assert(r.permits(ch));
        }
        if (!r.find(52)) { assert(r.count<64); r.rules[r.count++]={52,0,false,true,true}; }
        assert(!r.permits(52));
        return r;
    }();
    struct Airspace : Backend {
        Airspace():Backend(map) {}
    };
    auto host=networkHost<Airspace>(false,true);
    auto &s=*host;
    auto &ap=s.access;
    WirelessAp near,other,incompatible;
    uint8_t a[]={2,16,0,0,0,1},b[]={2,16,0,0,0,2},c[]={2,16,0,0,0,3};
    near.address=a; near.channel=6; near.signal=-35;
    other.address=b; other.channel=1; other.signal=-43;
    incompatible.address=c; incompatible.channel=6; incompatible.secured=true;
    ap.neighbour=&near; near.neighbour=&other; other.neighbour=&incompatible;
    unsigned attempt=0;
    auto channels=[&](std::initializer_list<uint16_t> expected) {
        ++attempt;
        uint8_t raw[22];
        memset(raw,0xee,sizeof raw);
        s.request([&] { assert(!s.e.hotChannels(raw+1,20)); });
        if (raw[17]!=expected.size())
            fprintf(stderr,"Neighbor query %u received %u entries, expected %zu from %u scan results\n",
                    attempt,unsigned(raw[17]),expected.size(),unsigned(s.scanResults));
        assert(raw[0]==0xee && raw[21]==0xee && raw[17]==expected.size());
        unsigned i=1;
        for (auto spec:expected) {
            assert(unsigned(raw[i]|raw[i+1]<<8)==spec);
            i+=2;
        }
        for (;i<21;++i) if (i!=17) assert(!raw[i]);
    };
    uint8_t list[43]{};
    s.request([&] { assert(s.e.hotChannels(list,20)==kIOReturnNotReady); });
    s.connect();
    auto scan=[&] {
        const auto before=s.scanStatus.size();
        s.requestScan({1,6,161});
        for (unsigned i=0;i<1000 && before==s.scanStatus.size();++i) s.tick();
        assert(s.scanStatus.size()==before+1 && !s.scanStatus.back());
    };
    scan();
    channels({0x1006,0x1001});
    const auto observations=s.scanResults;
    list[0]=1;
    memcpy(list+1,a,6);
    s.request([&] {
        assert(!s.e.excludeBss(list,sizeof list));
        assert(s.e.excludeBss(list,42)==kIOReturnBadArgument);
        list[0]=8;
        assert(s.e.excludeBss(list,sizeof list)==kIOReturnBadArgument);
        list[0]=1;
        list[1]=3;
        assert(s.e.excludeBss(list,sizeof list)==kIOReturnBadArgument);
        list[1]=2;
    });
    channels({0x1001});
    assert(s.scanResults==observations && ap.joins==1 && !near.joins && !other.joins);
    list[0]=0;
    s.request([&] { assert(!s.e.excludeBss(list,sizeof list)); });
    channels({0x1006,0x1001});
    for (unsigned i=0;i<62;++i) { timer+=500000000; s.announce(); s.tick(2); }
    channels({});
    other.channel=6;
    scan();
    channels({0x1006});
    list[0]=1;
    s.request([&] { assert(!s.e.excludeBss(list,sizeof list)); });
    channels({0x1006}); // Another AP on this channel is still eligible.
    list[0]=2;
    memcpy(list+7,b,6);
    s.request([&] { assert(!s.e.excludeBss(list,sizeof list)); });
    channels({});
    s.sleep();
    s.wake();
    s.request([&] { assert(s.e.hotChannels(list,20)==kIOReturnNotReady); });
    s.connect();
    scan();
    channels({0x1006});
    // The strongest eighth channel replaces the weakest even when full. Both APs on 6 share a single slot.
    WirelessAp more[7];
    const uint8_t band[]={1,2,3,4,5,11,36};
    uint8_t macs[7][6]{};
    for (unsigned i=0;i<7;++i) {
        macs[i][0]=2; macs[i][1]=36; macs[i][5]=uint8_t(i+1);
        more[i].address=macs[i];
        more[i].channel=band[i];
        more[i].signal=i==6 ? -30 : -76+int(i);
        if (i) more[i-1].neighbour=more+i;
        memcpy(list+1+6*i,macs[i],6);
    }
    WirelessAp passive;
    const uint8_t listenOnly[]={2,0,36,0,0,52};
    passive.channel=52;
    passive.address=listenOnly;
    passive.signal=-20;
    incompatible.neighbour=&passive;
    passive.neighbour=more;
    auto prior=s.scanStatus.size();
    s.requestScan({1,2,3,4,5,6,11,36,52,161});
    for (unsigned i=0;i<2000 && prior==s.scanStatus.size();++i) s.tick();
    assert(s.scanStatus.size()==prior+1 && !s.scanStatus.back());
    channels({0xd024,0x1006,0x100b,0x1005,0x1004,0x1003,0x1002});
    list[0]=7;
    s.request([&] { assert(!s.e.excludeBss(list,sizeof list)); });
    channels({0x1006});
    s.sleep();
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v[43]==attempt && v[44]==1 && v[45]==5);
#endif
}

// The device contract allows unspecified BSSID. Tahoe directed requests use Desktop separately.
template<class Backend> void candidateSelection() {
    Backend radio;
    Receiver host;
    auto &first=radio.access;
    WirelessAp other;
    other.address=router;
    other.channel=6;
    other.signal=-38;
    first.neighbour=&other;
    Runtime *r=radio.boot(host);
    assert(r);
    uint64_t now=100, id=0;
    auto run=[&](unsigned n=1) { while (n--) assert(r->update(now+=10000)); };
    Join j{};
    j.length=4;
    memcpy(j.name,"test",4);
    j.protection=Protection::Open;
    auto connect=[&](WirelessAp &expected) {
        const auto before=expected.authRequests;
        assert(r->idle() && r->join(++id,j,now));
        run(12);
        assert(!host.link && expected.authRequests==before+1);
        radio.injectAt(expected.advertisement(),expected.channel);
        run();
        assert(host.link==id && r->online());
        assert(r->leave(Cause::Requested));
        run(4);
        assert(!host.link && r->idle());
    };

    // Scan on cache miss. Signal decides first, then channel hints change selection. An explicit address takes priority.
    connect(other);
    const auto searched=first.searches;
    assert(searched && !host.terminals && !host.replies);
    j.channel=161;
    connect(first);
    memcpy(j.bssid,other.address,6);
    connect(other);
    assert(first.searches==searched && !host.terminals);
    // An AP changed to incompatible security under the same SSID. Rediscover on expiry before authentication.
    now+=31000000;
    other.secured=true;
    const auto prior=other.authRequests;
    assert(r->join(++id,j,now));
    run(12);
    assert(host.failed==id && host.cause==Cause::Unsupported && r->idle());
    assert(other.authRequests==prior && first.searches>searched && !host.terminals);
    other.advertise=false;
    assert(r->join(++id,j,now));
    run(12);
    assert(host.failed==id && !host.link && !host.terminals && r->idle());
    // Cancel the internal scan with the join. Even after visible failure, wait for hardware return before selection.
    other.advertise=true;
    other.secured=false;
    now+=31000000;
    radio.holdScan();
    assert(r->join(++id,j,now));
    assert(r->leave(Cause::Aborted));
    run(2);
    assert(host.failed==id && host.cause==Cause::Aborted && !r->idle() && !host.terminals);
    radio.finishScan();
    run(6);
    assert(r->idle() && host.failed==id && !host.terminals && other.authRequests==prior);
    const auto before=first.searches;
    connect(other);
    assert(first.searches>before && !host.terminals && host.endedCount==id);
    assert(radio.stop(Cause::Sleep));
    puts("Same-SSID APs passed cache preference, channel hints, address selection, refresh on expiry, security changes and return after cancellation");
}
}
