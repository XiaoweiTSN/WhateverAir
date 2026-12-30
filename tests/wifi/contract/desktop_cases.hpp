#pragma once
#include "network.hpp"

namespace {
template<class Backend> void notifications() {
    Desktop<Backend> d;
    auto &point=d.access;
    const auto blob=commandFor(point.address);
    const auto& t=d.ui.trace;
    auto huge=beacon(161,false);
    while (huge.size()<=0x824) huge.insert(huge.end(),{221,0});
    d.associate(blob);
    d.run(10);
    d.injectFrame(huge);
    d.step();
    assert(!d.machine->online() && d.ui.pending() && !d.link);
    d.step(4100000);
    d.run(2);
    assert(!d.link && d.machine->idle() && t.lastCause==unsigned(Cause::NoBeacon));
    for (unsigned event:{211,201,216,212,213}) {
        d.refuseOnce=event;
        d.associate(blob);
        d.run(12);
        if (event!=211) d.announce();
        d.run(4);
        assert(!d.refuseOnce && !d.link && !t.authorized && !d.ui.pending() && d.machine->idle());
        assert(t.lastCause==unsigned(Cause::Notification) && t.joins==t.failures);
        assert(t.joinReplies==t.joins && !t.connects);
    }
    d.associate(blob);
    d.run(12);
    d.injectFrame(huge);
    d.step();
    assert(d.ui.pending() && !d.link);
    auto hidden=beacon(161,false);
    memset(hidden.data()+38,0,4);
    d.injectFrame(hidden);
    d.step();
    assert(d.link && t.connects==1 && t.postErrors==5 && t.joins==t.joinReplies);
    assert(d.ui.latest.observation[0x26]==4 && !memcmp(d.ui.latest.observation+6,"test",4));
    auto copy=d.worker.sample;
    hidden[37]=255;
    assert(!d.worker.sample.put(d.worker.ap,hidden.data(),unsigned(hidden.size()),d.worker.scratch));
    assert(!memcmp(&d.worker.sample,&copy,sizeof copy));
}

// Probe responses aid selection but cannot replace the first beacon. Wrong channel or decryption stalls joining.
template<class Backend> void receiveEvidence() {
    Desktop<Backend> d;
    auto &ap=d.access;
    ap.probeOnly=true;
    const auto &t=d.ui.trace;
    assert(d.scan()==Admission::Yes);
    d.run(12);
    assert(t.visible && t.completed==1);
    const auto scans=ap.searches;
    d.associate(commandFor(ap.address));
    d.run(12);
    assert(d.ui.aid==32 && ap.searches==scans && !d.link);
    auto probe=ap.advertisement();
    probe[0]=0x50;
    d.injectFrame(probe);
    d.radio.injectAt(ap.advertisement(),157);
    d.radio.inject6(ap.advertisement(),161); // Same primary number, different band.
    d.injectFrame(ap.advertisement(),0,1); // Plaintext header marked decrypted by backend.
    d.step();
    assert(d.ui.pending() && !d.link && !t.connects);
    d.announce();
    assert(d.link && t.connects==1 && d.ui.latest.observations==1);
    auto inbound=data(ap.address,d.localMac,false,false);
    inbound.insert(inbound.end(),{1,2,3,4});
    d.radio.injectAt(inbound,157);
    d.radio.inject6(inbound,161);
    auto unrelated=inbound;
    memcpy(unrelated.data()+10,router,6);
    d.injectFrame(unrelated);
    d.injectFrame(probe);
    d.step();
    assert(!d.incoming && d.ui.latest.observations==1);
    d.injectFrame(inbound);
    d.step();
    assert(d.incoming==1);
    d.stop();
    puts("Probe responses enabled selection. Wrong channel, BSSID or decryption flags triggered neither link-up nor delivery");
}

template<class Backend> void refusedAndLost() {
    Desktop<Backend> d;
    auto &ap=d.access;
    const auto request=commandFor(ap.address);
    const auto &t=d.ui.trace;
    ap.rejectAssoc=17;
    d.associate(request);
    d.run(12);
    assert(d.rejected==1 && !d.link && t.lastCause==unsigned(Cause::Rejected) && t.lastStatus==17);
    ap.rejectAssoc=0;
    ap.ignoreAuth=true;
    const auto before=ap.authRequests;
    d.associate(request);
    d.run(10);
    for (unsigned i=0;i<5;++i) d.step(550000);
    assert(d.rejected==2 && !d.link && ap.authRequests-before==4 && t.lastCause==unsigned(Cause::NoReply));
    ap.ignoreAuth=false;
    d.associate(request);
    d.run(12);
    assert(d.ui.pending() && !d.link);
    d.injectFrame(beacon(ap.channel,false,router));
    d.step();
    assert(!d.link && d.ui.pending());
    d.step(4200000);
    d.run(3);
    assert(d.rejected==3 && !d.link && t.lastCause==unsigned(Cause::NoBeacon));
    d.associate(request);
    d.run(12);
    d.announce();
    assert(d.link && t.connects==1);
    d.step(10000001);
    d.run(2);
    assert(!d.link && t.lastCause==unsigned(Cause::NoBeacon) && t.leaves==1);
    d.associate(request);
    d.run(12);
    d.announce();
    assert(d.link && t.connects==2 && t.joins==t.joinReplies);
    network(d);
    d.stop();
    puts("Open network passed association rejection, silence, first beacon timeout, disconnect and rejoin");
}

template<class Backend,class Exchange>
void desktopScenarios(Exchange exchange) {
    notifications<Backend>();
    refusedAndLost<Backend>();
    receiveEvidence<Backend>();
    Desktop<Backend> d;
    auto &point=d.access;
    auto &ui=d.ui;
    auto &t=ui.trace;
    assert(d.scan()==Admission::Yes);
    d.run(10);
    assert(t.results && t.visible && t.completed==1 && t.scanAcks==1);
    assert(d.scan()==Admission::Yes);
    d.step();
    assert(d.scan()==Admission::Busy);
    memcpy(d.request.data()+0x14,wlan::ap,6);
    assert(d.scan()==Admission::Yes);
    d.run(12);
    assert(t.cancelled==1 && t.completed==2);
    memset(d.request.data()+0x14,0,6);
    assert(d.scan()==Admission::Yes);
    d.request[0x1c]=4;
    memcpy(d.request.data()+0x20,"test",4);
    assert(d.scan()==Admission::Yes);
    assert(ui.cancel());
    d.run(2);
    assert(t.cancelled==3 && t.scans==5 && t.scanAcks==5);
    d.request[0x40]=3;
    const auto beforeHigh=point.searches;
    assert(d.scan()==Admission::Yes);
    d.run(12);
    assert(t.completed==3 && !t.cached && point.searches>beforeHigh);
    auto blob=commandFor(point.address);
    d.request[0x40]=1;
    d.associate(blob);
    ui.leave(true);
    d.step();
    assert(!d.machine->joining() && t.abortReplies==1 && !t.joinReplies);
    d.associate(blob);
    d.run(10);
    assert(ui.pending() && t.associates==1 && !d.link && !t.connects);
    d.announce();
    assert(t.connects==1 && ui.connected() && ui.latest.observations==1 && ui.latest.beacon[4]==0x80);
    assert(t.authorized && t.channel==161 && d.level>0);
    for (unsigned i=0;i<8;++i) d.announce();
    assert(t.lqmPosts==2 && t.beaconUpdates==2);
    uint8_t arp[60]{};
    memcpy(arp,router,6);
    memcpy(arp+6,d.localMac,6);
    arp[12]=8; arp[13]=6;
    assert(d.packets.put(d.link,arp,sizeof arp));
    d.run(2);
    assert(point.outbound==1);
    auto response = data(wlan::ap,d.localMac,false,false);
    response.insert(response.end(),{1,2,3,4});
    d.injectFrame(response);
    d.step();
    assert(d.incoming==1);
    d.run(1);
    assert(ui.rxBytes==18 && ui.txBytes==60);
    exchange(d,0,0);
    // Keep queuing AP traffic. Request a scan before the first completion. Later packets must not starve it.
    d.request[0x40]=1;
    d.radio.holdNext();
    assert(d.packets.put(d.link,arp,sizeof arp));
    d.step();
    const unsigned scans = point.searches, sent = point.outbound;
    // No usable local channel needs no airtime. A short scan still awaits the matching TX completion.
    const auto original=d.request;
    d.request[0x54]=1;
    d.request[0x5c]=196;
    assert(d.scan()==Admission::Yes);
    d.run(2);
    assert(!t.cached && t.completed==4 && point.searches==scans);
    d.request=original;
    d.request[0x40]=4;
    assert(d.scan()==Admission::Yes);
    assert(d.packets.put(d.link,arp,sizeof arp));
    d.run(12);
    assert(point.outbound==sent && point.searches==scans && d.packets.size()==1);
    d.radio.receipt(true);
    d.step();
    assert(point.searches>scans && point.outbound==sent);
    d.run(8);
    assert(d.link && t.completed==5 && point.outbound==sent+1);
    d.associate(commandFor(router));
    d.step();
    assert(!d.link && t.leaves==1 && ui.pending() && !ui.latest.observations);
    point.channel=6;
    point.address=router;
    d.run(14);
    assert(ui.pending() && !d.rejected && t.associates==2);
    d.announce();
    assert(d.link && t.channel==6 && t.connects==2);
    assert(d.worker.traffic.switched && !d.worker.traffic.dhcpRx && !d.worker.traffic.dhcpAck && !d.worker.traffic.tx4);
    auto deauth=frame(router,d.localMac,0xc0);
    deauth.insert(deauth.end(),{3,0});
    d.injectFrame(deauth);
    d.run(2);
    assert(!d.link && !ui.current() && d.level==-2 && t.lastCause==unsigned(Cause::PeerLeft));
    point.ignoreAuth=true;
    d.associate(commandFor(router));
    d.run(3);
    ui.leave(true);
    d.run(3);
    assert(t.abortReplies==2 && !ui.pending());
    d.associate(commandFor(router));
    d.run(3);
    assert(d.scan()==Admission::Yes);
    ui.power(false);
    assert(d.scan()==Admission::Unavailable);
    ui.power(true);
    assert(d.scan()==Admission::Busy);
    d.stop(Cause::Offline);
    assert(!ui.current() && !ui.pending() && !d.link && !t.authorized);
    assert(t.scans==t.scanPosts && t.joins==t.joinReplies+t.abortReplies && !t.postErrors);
    puts("Native queues passed scan replacement and cancellation, association, first beacon, link quality, TX/RX ownership, network switching and rapid power cycling");
}
}
