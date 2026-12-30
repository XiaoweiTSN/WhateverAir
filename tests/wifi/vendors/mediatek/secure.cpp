#include "tests/wifi/contract/personal.hpp"
#include "mt7922_radio.hpp"
#include "tests/wifi/contract/roam.hpp"

namespace {
struct AuthAp : PersonalAp<AccessPoint> {
    bool rejectKey=false;
    unsigned keyFailures=0;
    void command(Card &card,const uint8_t *p,unsigned n) override {
        if (rejectKey && p[43]==7 && p[34]==3 && n==100 && p[56]==17) {
            rejectKey=false;
            ++keyFailures;
            fault = Fault::Rejected;
            AccessPoint::command(card,p,n);
            fault = Fault::None;
        } else AccessPoint::command(card,p,n);
    }
#if defined(WA_RADIO_PROBE) && defined(WA_SCAN_SLICES)
    Bytes duringReturn;
#endif
    void payload(Card &card,unsigned id,const uint8_t *p,unsigned n) override {
#if defined(WA_RADIO_PROBE) && defined(WA_SCAN_SLICES)
        // Schedule RX pages solely from firmware commands to coincide with path and channel switch replies.
        if (!duringReturn.empty() && (id==256+0x4e || id==256+8)) {
            // Firmware handles departure by default. Assume no host PM1 receipt at the AP. PM0 has yet to go out.
            assert(!dozeFrames && !wakeFrames);
            if (id==256+0x4e) {
                timer+=3000000;
                inject(card,duringReturn,0,++counter,MT_CIPHER_AES_CCMP,0);
                duringReturn[1]|=8;
            } else {
                assert(duringReturn[1]&8);
                timer+=12000000;
                inject(card,duringReturn,0,counter);
                duringReturn.clear();
            }
        }
#else
        (void)card;
#endif
        if (id!=3 || n!=52 || p[8]!=17) return;
        assert(p[16]==MCU_CIPHER_AES_CCMP && p[19]==16);
        assert(p[1]==1 || p[1]==19);
        installed(p[1]==19,p[18],p+20);
    }
    // Model key miss without useful WCID or PN. Build RXD CM, CLM and error bits only here.
    void ciphertext(Card &card,const Bytes &v,uint8_t rxChannel,unsigned miss=0,unsigned errors=0) {
        auto *p=card.radio.record(card,2,unsigned(32+v.size()));
        p[3]=2<<3;
        p[4]=0xff;
        p[5]=0x23;
        p[6]=uint8_t((miss ? MT_CIPHER_AES_CCMP : 0) | ((miss&1)<<7));
        p[7]=uint8_t((miss>>1)|errors);
        p[13]=rxChannel;
        p[28]=128;
        memcpy(p+32,v.data(),v.size());
    }
};

enum class Trial { Success, FailInstall, LostCompletion, Cancel };
void run(Trial trial) {
    AuthAp ap;
    Personal auth;
    Station s(ap,auth);
    auto &m = s.machine.session;
    uint8_t master[32];
    wa_random(master);
    auto &cred = s.join.secret;
    cred.form = Secret::Pmk;
    cred.size = 32;
    memcpy(cred.data,master,32);
    unsigned id = 1;
    if (trial==Trial::Success) {
        // AP rejects wrong password. After timeout retry the right one within the same firmware boot.
        cred.data[0]^=1;
        s.connect(id++);
        ap.start(master);
        s.announce();
        ap.submit(s,ap.message(false));
        ap.accept(false);
        s.step();
        assert(!s.link && !ap.pairs && !ap.groups);
        s.step(13000000); s.step();
        assert(s.cause==Cause::KeyTimeout && m.idle() && !s.links);
        cred.form = Secret::Passphrase;
        cred.size = 24;
        for (unsigned i=0;i<cred.size;++i) cred.data[i]='A'+master[i]%26;
        assert(!wa_pmk(cred.data,cred.size,s.join.name,s.join.length,master));
    }
    s.connect(id);
    ap.start(master);
    assert(m.station().home()==161 && !s.link && !m.available());
    s.announce();
    assert(!s.link && !ap.pairs);
    auto plain = data(ap.address,s.localMac,false,false);
    ap.inject(s.f.card,plain);
    s.step();
    assert(!s.received);
    auto first = ap.message(false);
    ap.submit(s,first);
    assert(ap.reply.size()==121);
    ap.accept(false);
    s.step();
    auto third = ap.message(false);
    auto bad = third;
    bad[32+81] ^= 1;
    ap.submit(s,bad);
    assert(ap.reply.empty() && !ap.pairs);
    bad = third; bad[32+113] ^= 8;
    ap.submit(s,bad);
    assert(ap.reply.empty());
    if (trial==Trial::Success) {
        for (size_t n=32;n<third.size();++n) {
            ap.submit(s,Bytes(third.begin(),third.begin()+n));
            assert(ap.reply.empty() && !ap.pairs);
        }
    }
    ap.silent = true;
    ap.submit(s,third);
    assert(ap.reply.size()==99 && !ap.pairs && !ap.groups && !s.link && s.machine.tx.trace.pending==1);
    const auto pending = ap.token;
    ap.silent = false;
    s.step(30000);
    assert(!s.link && !ap.pairs && !ap.groups);
    if (trial==Trial::LostCompletion) {
        s.step(3100000);
        assert(!s.link && s.cause==Cause::KeyTimeout && !m.idle());
        assert(!m.update(s.now+5000000));
        s.close(Cause::Hardware);
        return;
    }
    ap.completion(s.f.card,pending,true);
    if (trial==Trial::Cancel) {
        assert(m.leave(Cause::Aborted));
        s.step(); s.step();
        assert(m.idle() && !ap.pairs && !ap.groups && !s.links);
        return;
    }
    if (trial==Trial::FailInstall) {
        ap.rejectKey = true;
        assert(!m.update(s.now+1) && !s.machine.pipe.healthy() && !s.links && ap.keyFailures==1);
        s.close(Cause::Hardware);
        return;
    }
    ap.accept(false);
    s.step(); s.step();
    assert(s.link==id && s.links==1 && ap.pairs==1 && ap.groups==1);
    ap.validate();
    auto payload = data(ap.address,s.localMac,false,true);
    payload.insert(payload.end(),{7,8,9});
    // The old model used the MCU key installation code in RXD, where it denotes WEP104.
    // After rejection, valid CCMP with the same PN must pass. Invalid frames cannot advance replay state.
    const auto ignored=m.ignored;
    ap.inject(s.f.card,payload,0,++ap.counter,MT_CIPHER_WEP104);
    s.step();
    assert(!s.received && m.ignored==ignored+1);
    // Even correctly marked CCMP from an unknown WCID cannot enter the shared replay window.
    auto *wrongPeer=ap.inject(s.f.card,payload,0,ap.counter);
    assert(wrongPeer);
    wrongPeer[4]=12;
    s.step();
    assert(!s.received && m.ignored==ignored+2);
    // Group table membership cannot establish unicast PTK ownership even within the same connection.
    auto *wrongTable=ap.inject(s.f.card,payload,0,ap.counter);
    assert(wrongTable);
    wrongTable[4]=19;
    s.step();
    assert(!s.received && m.ignored==ignored+3);
    ap.inject(s.f.card,payload,0,ap.counter);
    s.step();
    assert(s.received==1);
    ap.submit(s,third);
    s.step();
    assert(ap.reply.size()==99 && ap.pairs==1 && ap.groups==1 && s.links==1);
    ap.reply.clear();
    ap.inject(s.f.card,payload,0,ap.counter);
    ap.inject(s.f.card,plain);
    s.step();
    assert(s.received==1);
    assert(m.send(s.link,s.now,s.network.data(),unsigned(s.network.size()))==Offer::Queued);
    s.step();
    assert(ap.outbound==1);
    auto broadcast = data(ap.address,wlan::group,false,true);
    broadcast.insert(broadcast.end(),{1,2,3,4});
    // Simulate loss of a broadcast entry with GTK unchanged. Firmware must not deliver decrypted frames on the client's behalf.
    assert(ap.multicast && ap.groupAdds==2 && ap.groupDeletes==1);
    ap.multicast=false;
    ap.inject(s.f.card,broadcast,ap.slot,1);
    s.step();
    assert(s.received==1);
    ap.multicast=true;
    ap.inject(s.f.card,broadcast,ap.slot,1);
    s.step();
    assert(s.received==2);
    for (unsigned i=0;i<4;++i) {
        const auto old = ap.slot;
        ap_rotate();
        auto groupMessage = ap.message(true);
        if (!i) {
            const auto before=ap.scans;
            s.scan(60);
            ap.submit(s,groupMessage,true);
            assert(s.result==Result::Cancelled && s.terminals==1 && ap.reply.empty());
            assert(s.machine.scanner.running() && !m.available() && ap.scans==before+1);
            ap.delayNext=true;
            s.step();
            assert(!s.machine.scanner.running() && ap.scans==before+1 && ap.wakeFrames==1);
            // AP received PM0 but firmware holds the ACK. Even another tick must not start the rekey reply.
            assert(ap.deferred && ap.reply.empty() && !m.available());
            s.step();
            assert(ap.reply.empty() && ap.groups==1 && !m.available());
            ap.deferred=false;
            ap.completion(s.f.card,ap.delayed,true,ap.delayedWcid,3);
            s.step();
            assert(s.terminals==1 && ap.wakeFrames==1 && ap.scans==before+1);
        } else ap.submit(s,groupMessage,true);
        assert(ap.reply.size()==99);
        ap.accept(true);
        s.step();
        assert(ap.pairs==1 && ap.groups==2+i && ap.slot!=old && s.links==1);
        ap.validate();
        ap.submit(s,groupMessage,true);
        s.step();
        assert(ap.reply.size()==99 && ap.groups==2+i && s.link==id);
        ap.reply.clear();
        ap.inject(s.f.card,broadcast,ap.slot,1);
        ap.inject(s.f.card,broadcast,ap.slot,1);
        s.step();
        assert(s.received==3+i);
    }
    assert(m.station().stats.renewals==4 && m.station().stats.pair==1 && m.station().stats.group==5);
    assert(m.leave(Cause::Requested));
    s.step(); s.step();
    assert(m.idle() && !s.link);
}

using MtkPersonal=Mt7922Radio<AuthAp,Personal>;
using MeasuredTask=PersonalTask<MtkPersonal>;

// Check table entries, probes and RXD flags here. Both backends run the same encrypted broadcast scenario.
void groupDescriptors() {
    auto task=std::make_unique<MeasuredTask>();
    auto &s=*task;
    encryptedBroadcast(s);
    auto &ap=s.access;
    assert(ap.groupAdds==1);
    const auto ask=gatewayArp();
    const auto initial=s.bsd.delivered;
    for (unsigned miss=1;miss<=3;++miss) {
        const auto qos=ap.seal(ask,3,miss,miss==3);
        for (unsigned error:{2,4,8,16}) {
            ap.ciphertext(s.f.card,qos,ap.channel,miss,error);
            s.tick();
            assert(s.bsd.delivered==initial+miss-1);
        }
        ap.ciphertext(s.f.card,qos,ap.channel,miss);
        s.tick();
        assert(s.bsd.delivered==initial+miss && s.bsd.last==ask);
    }
#ifdef WA_RADIO_PROBE
    // Trace actual RXD Group 1 through exported time bins. Vary only the PN difference between AP transmissions.
    const auto packet=echo(s.localMac,true);
    s.receive(packet);
    ap.counter+=4;
    timer+=1024000000;
    s.receive(packet);
    s.observe();
    const auto &trace=s.board.observation;
    const auto &gap=trace.bins[trace.tick%40];
    assert(gap.hostGapUs>=1024000 && (gap.gapFlags&1) && gap.pnStep==5);
    // AP repeats one unicast PN twice. After RXD and replay checks deliver only the next frame.
    const auto count=s.bsd.delivered;
    auto retry=data(ap.address,packet.data(),false,true);
    retry.resize(30);
    retry.insert(retry.end(),packet.begin()+12,packet.end());
    retry[1]|=8;
    for (unsigned i=0;i<2;++i) {
        timer+=2000000; // Interrupts can coincide. Force the AP to retry after 2 ms.
        ap.inject(s.f.card,retry,0,ap.counter);
        s.tick();
        assert(s.bsd.delivered==count);
    }
    timer+=1024000000;
    ap.counter+=2;
    s.receive(packet);
    s.observe();
    const auto &recovery=trace.bins[trace.tick%40];
    assert(s.bsd.delivered==count+1 && recovery.hostGapUs>=1024000);
    assert(recovery.gapFlags==8 && !recovery.pnStep && recovery.sameRetries==2 &&
           recovery.retrySpanUs==4000 && recovery.resumePnStep==3 && !recovery.resumeSeqStep);
    // This retry occurs on a stable link. Separate DMA pages require independent receive decisions.
    assert(recovery.left.phase==RxPhase::Home && recovery.right.phase==RxPhase::Home);
    assert(recovery.left.result==RxResult::SameRetry && recovery.right.result==RxResult::Delivered);
    assert(recovery.left.frameBytes==retry.size() && recovery.left.pageBytes>retry.size());
    assert(recovery.retryOrigin==1 && recovery.retryTrail==1 && (recovery.verifiedPhases&1));
#ifdef WA_SCAN_SLICES
    // Synchronous command polling also handles home data. Check command phase, retries and actual BSD deliveries.
    const auto previous=s.scanStatus.size();
    ap.duringReturn=retry;
    ap.duringReturn[1]&=~8;
    s.requestScan({1});
    for (unsigned i=0;i<50 && s.scanStatus.size()==previous;++i) s.tick();
    assert(s.scanStatus.size()==previous+1 && !s.scanStatus.back() && ap.duringReturn.empty());
    s.observe();
    assert(trace.recent.pathUs==3000 && trace.recent.switchUs==12000 && ap.wakeFrames==1);
    assert(s.bsd.delivered==count+2 && s.bsd.last==packet && linkUp);
    unsigned good=0,repeats=0;
    for (const auto &b:trace.bins) {
        if (b.verifiedPhases&8) ++good;
        if (b.repeatPhases&16) ++repeats;
    }
    assert(good==1 && repeats==1);
    timer+=1024000000;
    s.receive(packet);
    s.e.observe();
    const auto &after=trace.bins[trace.tick%40];
    assert(after.retryOrigin==4 && after.retryTrail==16 && after.left.phase==RxPhase::Switch);
    assert(after.left.ring==2 && after.right.phase==RxPhase::Home && after.resumePnStep==1);
    sample(s,"return-rx");
#endif
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    // AP sends broadcast before departure. Host receives the key-miss page after off-channel grant.
    // Host decryption alone cannot count as delivery or hide the ordinary RX rejection reason.
    discovery_tests::Skywalk h(s.e);
    h.setup(s,true,false,ap.channel);
    discovery_tests::appleSlots(s,h,{0,0,0,0,149});
    s.request([&]{ h.automatic(s.e,UINT32_MAX); });
    for (unsigned i=0;!h.open || h.windows.back().channel!=149;++i) { assert(i<1200); s.tick(); }
    assert(ap.asleep && ap.lastChannel==149 && ap.channel!=149);
    const auto received=s.bsd.delivered;
    s.observe();
    const auto drops=s.metrics.station.drops;
    const auto &home=s.board.cost.home;
    const auto rows=home.rxs;
    const auto late=ap.seal(ask,4,1);
    ap.ciphertext(s.f.card,late,ap.channel,1);
    s.tick();
    s.observe();
    assert(s.bsd.delivered==received && s.metrics.station.drops==drops+1);
    assert(home.rxs==rows+1);
    const auto &row=home.rx[rows%wa::mt792x::HomeTrace::rxCount];
    assert(row.operation && !row.tag && (row.flags&4) && row.channel==ap.channel &&
           row.reject==EchoReception::Permission && row.lane==2);
    for (unsigned i=0;ap.asleep;++i) { assert(i<1200); s.tick(); }
    // AP sends on PM0 receipt. Data arrives with PM0 completion. Return the visit before delivery.
    ap.ciphertext(s.f.card,ap.seal(ask,5,1),ap.channel,1);
    for (unsigned i=0;i<5 && s.bsd.delivered==received;++i) s.tick();
    s.observe();
    assert(s.bsd.delivered==received+1 && s.bsd.last==ask && s.metrics.station.drops==drops+1);
    assert(home.rxs==rows+1);
    unsigned closed=0;
    for (const auto &m:s.board.visits.mark)
        if (m.stage==wa::mt792x::VisitTrace::Closed && m.operation==row.operation && m.value==2) ++closed;
    assert(closed==1);
#endif
    s.sleep();
}


void plainGroup1BlockAck() {
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    // Model MT7922 plaintext unicast after PTK with Group 1, SEC_MODE=4, CM/CLM and residual key index.
    auto task=std::make_unique<PersonalTask<MtkPersonal>>();
    auto &s=*task;
    auto &ap=s.access;
    ap.channel=161;
    ap.plainGroup1=true;
    ap.plainMiss=true;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
    uint8_t pass[32],pmk[32];
    wa_random(pass);
    for (auto &x:pass) x='A'+x%26;
    const uint8_t name[]={'t','e','s','t'};
    assert(!wa_pmk(pass,24,name,4,pmk));
    s.beginJoin(ap.address,pass);
    s.handshake(pmk);
    erase(pass,sizeof pass);
    erase(pmk,sizeof pmk);
    s.queuePacket(numberedEcho(s.localMac,1));
    s.tick(4);
    assert(ap.actions.size()==1 && ap.actions[0][25]==0);
    auto resp=blockAction(ap.address,s.localMac,1,0,ap.actions[0][26],64,0);
    resp.insert(resp.end(),{159,1,0});
    s.injectFrame(resp);
    s.tick(2);
    s.queuePacket(numberedEcho(s.localMac,2));
    s.tick(4);
    assert(ap.lastAggregate);
    s.injectFrame(blockAction(ap.address,s.localMac,0,0,71,64,100));
    s.tick(2);
    assert(ap.actions.size()==2 && ap.actions.back()[25]==1 && !ap.actions.back()[27]);
    const auto before=s.bsd.delivered;
    auto down=echo(s.localMac,true);
    s.injectFrame(numbered(ap.address,down,0,101,true),0,102);
    s.tick(2);
    assert(s.bsd.delivered==before);
    // Plaintext compressed BAR with Group 1 and SEC_MODE+CM/CLM still advances reordering and releases buffered frames.
    s.injectFrame(blockAckRequest(ap.address,s.localMac,0,101));
    s.tick(2);
    assert(s.bsd.delivered==before+1 && s.bsd.last==down);
    s.injectFrame(blockAction(ap.address,s.localMac,2,0,0,0,1));
    s.tick(2);
    s.observe();
    assert(s.metrics.link.txBa==1 && !s.metrics.link.rxBa);
#ifdef WA_BA_PROBE
    const auto &ba=s.io.engine.diagnostics.ba;
    assert(!s.board.baProbe.malformed && !s.board.baProbe.cipherDrops &&
           s.board.baProbe.requests==1 && s.board.baProbe.responses==1 &&
           s.board.baProbe.deletes==1 && s.board.baProbe.lastSecurity==(MT_CIPHER_AES_CCMP | 0x20));
    assert(ba.requests==1 && ba.responses==1 && ba.deletes==1 && !ba.security && !ba.rejected);
#endif
    s.sleep();
    puts("MT7922 passed bidirectional ADDBA including extension IEs, BAR advancement and DELBA with plaintext Group 1 and SEC_MODE+CM/CLM");
#endif
}

// MT7922 under full frontend RX backpressure. While Pipe::poll() awaits synchronous firmware replies such as BA teardown,
// skip data ring RX2. Keep pending frames intact and deliver all in order once pressure clears.
void mt7922Rx2BackpressureDuringMcuWait() {
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    auto box=std::make_unique<Desktop<MtkPersonal>>(MtkPersonal::defaults(),BlockAckPolicy{BlockAckPolicy::Disabled,BlockAckPolicy::Host});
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

    auto stream6=std::make_unique<RxStream>();
    assert(hw.reserveRx({d.link,{Interface::Station,0,6}},8,*stream6));
    d.injectFrame(blockAction(ap.address,d.localMac,0,6,51,8,200,10));
    d.step(1000);
    assert(stream6->bound());
    const auto filler=echo(d.localMac,true);
    auto pRx2=echo(d.localMac,true);
    pRx2.back()^=0x7a;
    while (d.worker.incoming.available())
        assert(d.worker.incoming.put(d.link,filler.data(),unsigned(filler.size())));
    d.worker.published=0;
    // Inject encrypted TID 0 data without BA buffering into RX2. Early polling under pressure would drop it.
    d.injectFrame(numbered(ap.address,pRx2,0,50,true),0,50);
    // Advance 11 ms to expire TID 6. Table::aggregation sends synchronous UNI and waits on RX4.
    d.now+=11000;
    assert(hw.update(d.now));
    assert(!stream6->bound() && !d.worker.incoming.available());
    // Free one frontend slot then poll. Deliver the retained pRx2 intact.
    std::vector<Bytes> drained;
    auto popOne=[&] {
        const auto *pkt=d.worker.incoming.peek();
        assert(pkt);
        drained.emplace_back(pkt->bytes,pkt->bytes+pkt->size);
        d.worker.incoming.pop();
    };
    popOne();
    d.now+=1000;
    assert(hw.update(d.now));
    while (d.worker.incoming.size()) popOne();
    assert(drained.size()==49 && drained.back()==pRx2);
    d.worker.published=d.link;
    d.step(1000);
    erase(secret,sizeof secret);
    erase(pmk,sizeof pmk);
    puts("MT7922 synchronous firmware commands skipped retained RX2 frames under backpressure and delivered without loss after relief");
#endif
}

}
int main() {
    roamWpa<MtkPersonal>();
    vectors();
    keyFailures<MtkPersonal>();
    protectedAggregation<MtkPersonal>([](auto &s,uint8_t home) {
#ifdef WA_HE80
        assert(s.metrics.link.txBudget==(home>14 ? 64u : 32u));
#endif
        sample(s,home==1 ? "ht-low" : "ht-high");
    });
    retiringReplayProtection<MtkPersonal>();
    widebandScenarios<MtkPersonal>(48);
    constexpr FlightExpectations depths{16,64,64,16,16,48};
    dynamicBudgetScenarios<MtkPersonal>(depths);
    heCoexistenceAndRecovery<MtkPersonal>(depths);
    plainGroup1BlockAck();
    mt7922Rx2BackpressureDuringMcuWait();
    rotationWhileScanning<MtkPersonal>();
    groupDescriptors();
    nativeWpa<MtkPersonal>(countedNetwork<Desktop<MtkPersonal>>);
    {
        auto task=std::make_unique<MeasuredTask>();
        auto &s=*task;
        s.access.plainMiss=true; // Before key installation, raw beacons, authentication and EAPOL may lack a key match.
        personalLifecycle(s,[&](const char *name){ sample(s,name); });
    }
    for (auto t:{Trial::Success,Trial::FailInstall,Trial::LostCompletion,Trial::Cancel}) run(t);
    puts("Offline hostap AP and driver passed password, PMK, wrong-password reconnect, four-way handshake, delayed key installation, retries and four GTK rotations");
}
