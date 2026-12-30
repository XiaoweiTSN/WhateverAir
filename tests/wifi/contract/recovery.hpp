#pragma once
#include "shared.hpp"

namespace {
enum class RecoveryPoint { Linked, Sleep, Off, BootFailure, Lost, Restarted };

// One system spans shutdown, recovery and address changes. Targets may cross-check device diagnostics.
template<class Backend,class Record>
void recovery(Record record) {
    SystemTask<Backend> s;
    auto &e=s.e;
    auto &t=e.menu.trace;
    // A later subscriber only queues capability reads. Retry failed readiness notification during a subsequent exchange.
    assert(e.lowLatency(nullptr)==kIOReturnBadArgument);
    assert(e.announced && !t.downPosts && !t.postErrors);
    s.request([&] {
        for (unsigned i=0;i<128;++i) e.capabilitiesRead();
        assert(posted.empty() && t.readyPosts==1);
    });
    refuseNotice=true;
    s.tick();
    assert(!refuseNotice && t.postErrors==1 && t.readyPosts==1);
    e.schedule();
    s.tick();
    assert(t.readyPosts==2 && t.availabilityReceived==2);
    for (unsigned i=0;i<16;++i) { e.capabilitiesRead(); s.tick(); }
    assert(t.readyPosts==2 && t.availabilityReceived==2);
    // Capability reads may precede subscription. Replay on enumeration exactly once despite repeated reads or enumeration.
    const uint8_t enumerated=1;
    assert(e.enumerated(nullptr)==kIOReturnBadArgument);
    s.request([&] {
        assert(!e.enumerated(&enumerated));
        assert(posted.empty() && t.readyPosts==2);
    });
    s.tick();
    assert(t.readyPosts==3 && t.availabilityReceived==3 && t.firmwarePosts==1);
    assert(!e.enumerated(&enumerated));
    e.capabilitiesRead();
    s.tick();
    assert(t.readyPosts==3 && t.availabilityReceived==3);
    s.requestScan();
    s.tick(18);
    assert(t.completed==1 && t.visible && t.scanAcks==1);
    s.connect(true);
    s.tick();
    assert(e.snapshot.fastLane.calls==1 && !e.snapshot.fastLane.status);
    // WCL committed the current BSS. IPConfiguration has yet to send current IP status.
    assert(e.linkDone.read().calls==0);
    s.tick(3);
    assert(e.linkDone.read().calls==0);
    assert(s.reportIp(s.ipRound,IpResult::Manual));
    const auto ipDone=e.linkDone.read();
    assert(ipDone.calls==1 && !ipDone.status);
    // 444 is a query callback. Require it in the next periodic hardware sample.
    timer+=1000000000;
    s.tick();
    assert(e.snapshot.linkDone.calls==1 && !e.snapshot.linkDone.status);
    record(s,RecoveryPoint::Linked);
    queueLifecycle(s);
    record(s,RecoveryPoint::Sleep);
    s.wake();
    assert(!linkUp && down==1 && t.wakes==1 && t.sleeps==1);
    assert(t.readyPosts==4 && t.downPosts==1 && t.availabilityReceived==5 && t.firmwarePosts==2);
    s.connect();
    s.request([&] {
        // IO80211Family dispatches independently. Use distinct counts to expose misalignment and mixing. Exclude 105 from these five.
        for (auto id : {103,104,104,106,106,106,193,193,193,193,30,30,30,30,30,105})
            e.unsupported(unsigned(id));
    });
    s.tick();
    const auto &snapshot=e.snapshot.menu;
    assert(snapshot.btProfiles==1 && snapshot.btActive==2 && snapshot.btChain==3 &&
           snapshot.btExtended==4 && snapshot.btNss==5);
    s.requestScan();
    s.tick();
    s.request([&]{ e.switchPower(false); e.switchPower(true); });
    s.tick(4);
    assert(!linkUp && s.attempts==3 && !s.io.active && t.on==1 && t.off==1 && t.cancelled==1);
    s.connect();
    s.request([&]{ e.switchPower(false); });
    s.tick();
    assert(!s.io.runtime && !e.enabled() && !task.deadline && !linkUp);
    assert(!e.announced && t.readyPosts==5 && t.downPosts==3);
    const auto offJoins=t.joins, offAddresses=e.address.read().calls;
    s.request([&] {
        e.capabilitiesRead();
        assert(s.requestJoin(commandFor(s.access.address),s.address)==kIOReturnNotReady);
    });
    assert(offJoins==t.joins && offAddresses==e.address.read().calls && !task.deadline);
    record(s,RecoveryPoint::Off);
    s.sleep();
    s.wake(false);
    s.failBoot();
    s.request([&]{ e.switchPower(true); });
    s.tick();
    assert(!s.io.runtime && !s.blocked && !e.inHardware && task.deadline);
    assert(!e.announced && t.readyPosts==5 && t.downPosts==3);
    record(s,RecoveryPoint::BootFailure);
    s.tick();
    assert(s.io.runtime && s.attempts==5 && e.announced && t.readyPosts==6);
    record(s,RecoveryPoint::BootFailure);
    // 25G332 writes (1,1) for Fast Lane BSS. Sync the Skywalk flag without withdrawing the link.
    const auto done=e.linkDone.read().calls;
    s.fastLaneFlags[0]=s.fastLaneFlags[1]=1;
    s.connect();
    s.tick(5);
    assert(linkUp && s.waitingForIp && s.infra.fastlaneCapable && !e.snapshot.fastLane.status);
    s.request([&] {
        const uint8_t one[]={1,0},two[]={0,1},off[]={0,0};
        assert(e.updateFastLane(nullptr)==kIOReturnBadArgument && s.infra.fastlaneCapable);
        assert(!e.updateFastLane(two) && !s.infra.fastlaneCapable);
        assert(!e.updateFastLane(one) && s.infra.fastlaneCapable);
        assert(!e.updateFastLane(off) && !s.infra.fastlaneCapable);
        assert(!e.leave(false));
    });
    s.tick(5);
    assert(!linkUp && !s.io.active && !t.authorized && s.io.runtime->idle());
    assert(t.lastCause==unsigned(Cause::Requested) && e.linkDone.read().calls==done);
    s.fastLaneFlags[0]=s.fastLaneFlags[1]=0;
    s.request([&]{ assert(e.linkUpDone()==kIOReturnNotReady); });
    uint8_t temporary[6]={2,1,2,3,4,5}, observed[6]{}, invalid[6]{};
    assert(e.currentAddress(observed) && !memcmp(observed,s.address,6));
    assert(e.changeAddress(invalid,6)==kIOReturnBadArgument);
    invalid[0]=1;
    assert(e.changeAddress(invalid,6)==kIOReturnBadArgument);
    assert(e.changeAddress(temporary,5)==kIOReturnBadArgument);
    const unsigned firmware=s.attempts, notices=t.readyPosts+t.downPosts;
    const auto joins=e.association.read().calls;
    s.request([&] { assert(s.requestJoin(commandFor(s.access.address),invalid)==kIOReturnBadArgument); });
    assert(e.association.read().calls==joins && e.address.read().status==uint32_t(kIOReturnBadArgument));
    const auto updates=s.net.updates;
    s.requestScan();
    s.tick();
    assert(!e.changeAddress(temporary,6));
    auto blob=commandFor(s.access.address);
    s.request([&] {
        assert(!s.requestJoin(blob,temporary)); // System replays the current request.
        assert(e.changeAddress(s.address,6)==kIOReturnBusy);
    });
    s.tick(30);
    assert(s.net.updates==updates+1 && !s.bsd.refs && !s.net.refs && t.cancelled==2);
    assert(e.currentAddress(observed) && !memcmp(observed,temporary,6));
    assert(!memcmp(s.net.address,observed,6) && !memcmp(s.bsd.mac,observed,6) &&
           !memcmp(s.infra.mac,observed,6));
    assert(s.access.last.size()>16 && !memcmp(s.access.last.data()+10,observed,6));
    s.announce();
    s.tick();
    assert(s.e.menu.connected() && linkUp && !e.changeAddress(temporary,6));
    s.request([&] { assert(s.hardwareQuery()==s.cached); });
    assert(memcmp(s.cached.bytes,temporary,6));
    s.tick(2);
    assert(s.net.updates==updates+1 && s.attempts==firmware && linkUp);
    assert(notices==t.readyPosts+t.downPosts);
    assert(t.firmwarePosts==firmware-1 && t.firmwareReceived==t.firmwarePosts);
    s.sleep();
    s.wake();
    s.connect();
    assert(!memcmp(s.access.last.data()+10,temporary,6) && !memcmp(s.net.address,temporary,6));
    // Restore factory address while authorized, then join again. Old departure frames retain the previous address.
    const auto committed=s.io.announced;
    s.request([&] { assert(!s.joinFromCache(blob)); });
    refuseCarrier=true;
    for (unsigned i=0; i<10 && refuseCarrier; ++i) s.tick();
    assert(!refuseCarrier && e.snapshot.linkPending && linkUp && !s.io.active);
    assert(s.io.announced==committed && !memcmp(s.net.address,temporary,6));
    refuseCarrier=true;
    s.tick();
    assert(!refuseCarrier && e.snapshot.linkPending && !memcmp(s.net.address,temporary,6));
    const unsigned stamped=s.owner.stamps;
    s.tick(3);
    assert(s.owner.stamps==stamped && s.io.announced==committed && e.snapshot.linkPending);
    s.tick(24);
    assert(s.e.menu.pending() && !linkUp && s.e.menu.aid==32);
    assert(!memcmp(s.access.last.data()+10,s.address,6) && !memcmp(s.net.address,s.address,6));
    s.announce();
    refuseCarrier=true;
    s.tick();
    assert(!refuseCarrier && !linkUp && !s.io.announced && e.snapshot.linkPending);
    s.tick();
    assert(linkUp && !e.changeAddress(s.address,6) && !s.bsd.refs && !s.net.refs);
    assert(e.snapshot.linkErrors==3 && !e.snapshot.linkPending && t.firmwarePosts==firmware);
    s.request([&]{ assert(!e.leave(false)); });
    s.tick(5);
    assert(t.posted==t.received && t.scans==t.scanAcks && t.joins==t.connects && t.leaves==t.connects);
    s.net.failSet=true;
    const auto before=s.attempts, sent=s.access.transmissions, scans=s.access.searches;
    s.request([&] {
        assert(!s.requestJoin(blob,temporary));
    });
    s.tick(18);
    assert(!linkUp && !e.menu.pending() && s.io.stats.addressErrors==1);
    assert(t.lastCause==unsigned(Cause::AddressChange) && s.access.transmissions==sent && s.access.searches==scans);
    assert(s.attempts==before && !s.net.refs && !s.bsd.refs && memcmp(s.net.address,temporary,6));
    s.connect();
    assert(linkUp && !memcmp(s.net.address,temporary,6) && s.attempts==before);
    s.request([&]{ assert(!e.leave(false)); });
    s.tick(4);
    assert(t.posted==t.received && t.joins==t.connects+t.failures);
    // Detect lost firmware readiness even when idle. Preserve failure details during rebuild and start a new session on rejoin.
    const unsigned boots=s.attempts;
    s.loseDevice();
    timer+=1100000000;
    s.tick();
    assert(!s.io.runtime && !s.blocked && !e.announced);
    record(s,RecoveryPoint::Lost);
    s.tick();
    assert(s.attempts==boots+1 && s.io.runtime);
    record(s,RecoveryPoint::Restarted);
    assert(e.announced && t.readyPosts+t.downPosts==t.availabilityReceived);
    const auto ready=t.readyPosts;
    e.capabilitiesRead();
    assert(!e.enumerated(&enumerated));
    s.tick(2);
    assert(t.readyPosts==ready+1 && t.readyPosts+t.downPosts==t.availabilityReceived);
    s.connect();
    assert(s.reportIp(s.ipRound,IpResult::V6));
    assert(!e.fastLane.read().status && !e.linkDone.read().status);
    assert(s.io.announced && s.attempts==boots+1);
    record(s,RecoveryPoint::Restarted);
    s.request([&]{ assert(!e.leave(false)); });
    s.tick(4);
    assert(!linkUp);
    // The system updated ifnet but the first Infra property write failed. On rejoin restore
    // the property and firmware without duplicate address events or link-up on the old address.
    const auto already=s.net.updates;
    memcpy(s.net.address,s.cached.bytes,6);
    s.infra.refuseMac=true;
    s.request([&] { assert(!s.joinFromCache(blob)); });
    s.tick(10);
    assert(!linkUp && !s.infra.refuseMac && !e.currentAddress(observed) &&
           t.lastCause==unsigned(Cause::AddressChange));
    s.connect();
    assert(s.net.updates==already && !memcmp(s.bsd.mac,s.address,6) &&
           !memcmp(s.infra.mac,s.address,6) && !memcmp(s.net.address,s.address,6));
    s.request([&]{ e.switchPower(false); });
    s.tick();
    const auto prior=t.firmwarePosts, available=t.readyPosts;
    refuseFirmware=refuseNotice=true;
    s.request([&]{ e.switchPower(true); });
    s.tick();
    assert(!refuseFirmware && refuseNotice && t.firmwarePosts==prior && !e.announced);
    s.tick();
    assert(!refuseNotice && t.firmwarePosts==prior+1 && t.readyPosts==available);
    s.tick(10);
    assert(e.announced && t.readyPosts==available+1 && t.firmwarePosts==prior+1);
    assert(t.firmwareReceived==t.firmwarePosts);
    // A failed read cannot establish address change. If actual drift occurs before authorization,
    // reject link-up with stale keys and recover via normal address change after leaving.
    const auto applied=s.cached;
    const auto beforeRead=s.net.updates;
    s.net.failRead=true;
    assert(!StationIO::applyAddress(s.bsd,s.infra,&s.net,MacAddress{{2,8,1,2,3,4}}));
    assert(!s.net.failRead && s.net.updates==beforeRead);
    s.request([&]{ assert(!s.requestJoin(blob)); });
    s.tick(16);
    assert(e.menu.aid && !linkUp);
    memcpy(s.net.address,temporary,6);
    s.announce();
    s.tick();
    assert(!linkUp && !s.io.announced && e.snapshot.linkPending);
    s.tick(10);
    assert(!linkUp && !s.io.active && t.lastCause==unsigned(Cause::AddressChange));
    assert(s.io.engine.applied==applied && !memcmp(s.net.address,applied.bytes,6));
    // setLinkStatus may report failure after announcing link-up. Request withdrawal must actually bring the link down.
    // Uncommitted announced cannot represent the current system state.
    s.request([&]{ assert(!s.requestJoin(blob)); });
    s.tick(16);
    partialUp=true;
    s.announce();
    s.tick();
    assert(!partialUp && linkUp && !s.io.announced && e.snapshot.linkPending);
    const auto priorDown=down;
    s.request([&]{ assert(!e.leave(false)); });
    s.tick(8);
    assert(!linkUp && down==priorDown+1 && !e.snapshot.linkPending && !(s.net.flags&IFF_RUNNING));
    s.connect();
    assert(!e.snapshot.linkPending && s.io.announced==s.io.active);
    // kIOMessageSystemWillNotSleep preserves the active link and sleep/wake counts.
    const auto sleepsBefore=t.sleeps, wakesBefore=t.wakes;
    assert(!Endpoint::powerNotice(&e,nullptr,kIOMessageSystemWillNotSleep,nullptr,nullptr,0));
    s.tick();
    assert(linkUp && e.menu.connected() && e.open() && t.sleeps==sleepsBefore && t.wakes==wakesBefore);
    // S3 stops monotonic time. On wake or manual Wi-Fi cycling during backoff, attempt startup immediately.
    s.request([&]{ assert(!e.leave(false)); });
    s.tick(6);
    assert(!linkUp);
    s.request([&]{ e.switchPower(false); });
    s.tick();
    s.failBoot();
    s.request([&]{ e.switchPower(true); });
    s.tick();
    assert(!s.io.runtime && task.deadline>=timer+250000000);
    s.failBoot();
    s.tick();
    assert(!s.io.runtime && task.deadline>=timer+500000000);
    const auto frozen=timer;
    s.sleep();
    s.wake();
    assert(timer==frozen && s.io.runtime && e.announced);
    // Sleep and wake before the worker runs must also clear stale fault backoff.
    s.request([&]{ e.switchPower(false); });
    s.tick();
    s.failBoot();
    s.request([&]{ e.switchPower(true); });
    s.tick();
    assert(!s.io.runtime && task.deadline>=timer+250000000);
    const auto fastFrozen=timer;
    IOPowerStateChangeNotification quickNote{&s,0};
    assert(!Endpoint::powerNotice(&e,nullptr,kIOMessageSystemWillSleep,nullptr,&quickNote,sizeof quickNote));
    assert(!Endpoint::powerNotice(&e,nullptr,kIOMessageSystemHasPoweredOn,nullptr,nullptr,0));
    s.tick();
    assert(timer==fastFrozen && s.io.runtime && e.announced);
    // Manual Wi-Fi cycling with or without pump between events clears backoff immediately without waiting 8 s.
    for (bool rapid:{false,true}) {
        s.request([&]{ e.switchPower(false); });
        s.tick();
        s.failBoot();
        s.request([&]{ e.switchPower(true); });
        s.tick();
        assert(!s.io.runtime && task.deadline>=timer+250000000);
        const auto toggleFrozen=timer;
        if (rapid) {
            s.request([&]{ e.switchPower(false); e.switchPower(true); });
        } else {
            s.request([&]{ e.switchPower(false); });
            s.tick();
            s.request([&]{ e.switchPower(true); });
        }
        s.tick();
        assert(timer==toggleFrozen && s.io.runtime && e.announced);
    }
    // Rapid power cycling during fault takeDown/stop cannot carry old backoff into a fresh power cycle.
    {
        bool toggledInStop=false;
        s.onStop=[&](Cause why) {
            if (why==Cause::Hardware && !toggledInStop) {
                toggledInStop=true;
                s.request([&]{ e.switchPower(false); e.switchPower(true); });
            }
        };
        s.loseDevice();
        timer+=1100000000;
        s.tick();
        s.onStop={};
        assert(toggledInStop && !s.io.runtime && task.deadline<=timer+1000000ull);
        const auto afterStop=timer;
        s.tick();
        assert(timer<=afterStop+1000000ull && s.io.runtime && e.announced);
    }
    // Consecutive hardware startup failures back off exponentially to 8 s. Success resets the next delay to 250 ms.
    s.request([&]{ e.switchPower(false); });
    s.tick();
    const unsigned expectedMs[]={250,500,1000,2000,4000,8000,8000};
    for (unsigned i=0;i<sizeof expectedMs/sizeof *expectedMs;++i) {
        s.failBoot();
        if (!i) s.request([&]{ e.switchPower(true); });
        s.tick();
        assert(!s.io.runtime && task.deadline==timer+uint64_t(expectedMs[i])*1000000ull);
    }
    s.tick();
    assert(s.io.runtime && e.announced);
    s.request([&]{ e.switchPower(false); });
    s.tick();
    s.failBoot();
    s.request([&]{ e.switchPower(true); });
    s.tick();
    assert(!s.io.runtime && task.deadline==timer+250000000ull);
    s.tick();
    assert(s.io.runtime && e.announced);
    s.connect();
    assert(linkUp && !e.snapshot.linkPending);
    s.sleep();
    puts("Device task passed firmware notification, permanent address restore, link retry, concurrent queues, wake, sleep cancellation and backoff reset");
}
}
