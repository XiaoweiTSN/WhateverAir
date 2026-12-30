#pragma once
#include "slices.hpp"
#include <memory>

namespace {
// The radio tracks its own position. Acceptance, readiness, cancellation and home return are separate events.
// The data path accepts only the actual tuned channel. The test never borrows the controller's clock window or current grant.
struct VirtualVisit : VisitPort,PeerPort {
    ChannelSpec tuned{}, supported=149;
    VisitRequest work{};
    Submission answer=Submission::Accepted;
    unsigned submitted=0,recalls=0,closedCount=0;
    uint64_t lastClosed=0,frameDeadline=0;
    bool managed=false;
    // This test port can pause with queue entries outstanding or while waiting for PM1 or PM0 acknowledgement.
    WirelessAp *ap=nullptr;
    bool defer=false,hold=false,awaiting=false,recalled=false,wakeOnly=false;
    void power(bool sleep) {
        assert(ap && work.home==tuned && !awaiting);
        uint8_t frame[24]={0x48,uint8_t(sleep ? 17 : 1)};
        memcpy(frame+4,ap->address,6);
        memcpy(frame+10,ap->station.bytes,6);
        memcpy(frame+16,ap->address,6);
        assert(ap->receive(tuned.primary,frame,sizeof frame).empty());
        awaiting=hold;
        hold=false;
    }
    void drained() {
        defer=false;
        if (!managed && work.home.primary) power(true);
        if (!awaiting) ++submitted;
    }
    void confirm(Coordinator &r,bool ok) {
        assert(awaiting && ap);
        awaiting=false;
        if (!ap->asleep) assert(ok && r.returnedVisit(work.id,tuned));
        else if (recalled || !ok) assert(home(r));
        else ++submitted;
    }
    unsigned capacity=32;
    std::vector<Ticket> sent;
    std::vector<unsigned> receipts;
    bool permits(ChannelSpec ch,bool shared) const override { return !shared && ch==supported; }
    Submission begin(const VisitRequest &req) override {
        assert(req.id && req.home==tuned && req.plan.channel==supported);
        work=req;
        recalled=false;
        if (answer==Submission::Refused) { ++submitted; return answer; }
        if (!defer) drained();
        return answer;
    }
    bool recall(uint64_t id) override {
        assert(work.id && work.id==id && !recalled);
        recalled=true;
        if (!awaiting && !defer) ++recalls;
        return true;
    }
    void closed(uint64_t id) override {
        assert(id && id!=lastClosed);
        lastClosed=id;
        ++closedCount;
    }
    Offer submit(Ticket t,uint64_t deadline,ChannelSpec target,const uint8_t *p,unsigned n) override {
        assert(target==supported && tuned==target && n==2 && p[0]==t.path.peer && p[1]==t.path.tid);
        if (sent.size()>=receipts.size()+capacity) return Offer::Busy;
        frameDeadline=deadline;
        sent.push_back(t);
        return Offer::Queued;
    }
    void completed(Ticket t,TxResult result) override { receipts.push_back(result==TxResult::Confirmed ? t.serial : 0); }
    bool home(Coordinator &r) {
        tuned=work.home;
        if (work.home.primary && (!managed || wakeOnly)) power(false);
        return awaiting || r.returnedVisit(work.id,tuned);
    }
};
inline VisitPlan visiting(Flow peer,uint64_t now) {
    return {peer,149,now,now+200000,now+90000};
}
inline Offer direct(Coordinator &r,uint64_t now,Flow f,uint64_t id) {
    const uint8_t packet[]={f.path.peer,f.path.tid};
    return r.send(f,now,packet,sizeof packet,id);
}
// The simulated region separately authorizes full bandwidth. Both backends associate at 20 MHz. The simulated radio handles temporary retunes.
template<class Backend> void wideVisit() {
    constexpr ChannelSpec wide{5,149,155,80};
    constexpr ChannelSpec blocks[]={wide,{5,149,151,40},{5,36,50,160},{2,1,3,40}};
    auto map=Backend::defaults();
    auto allow=[&](uint8_t channel) -> Rule & {
        for (unsigned i=0;i<map.count;++i)
            if (map.rules[i].primary==channel) return map.rules[i];
        assert(map.count<64);
        auto &rule=map.rules[map.count++];
        rule={channel,0,true,false,false};
        return rule;
    };
    allow(153);
    allow(157);
    map.wideCount=0;
    assert(!map.permits(wide)); // Only the four individual 20 MHz channels are available.
    map.wideCount=sizeof blocks/sizeof *blocks;
    for (unsigned i=0;i<map.wideCount;++i) map.wide[i]=blocks[i];
    assert(map.permits(wide) && !map.permits(ChannelSpec{5,153,155,80}));
    for (uint8_t part:{149,153,157,161}) {
        auto &r=allow(part);
        const auto saved=r;
        r.active=false;
        assert(!map.permits(wide));
        r.active=true;
        r.dfs=true;
        assert(!map.permits(wide));
        r=saved;
    }
    {
        const auto saved=map;
        for (uint8_t ch:{5,36,40,44,48,52,56,60,64}) allow(ch)={ch,0,true,false,false};
        for (const auto &block:blocks) assert(map.permits(block));
        map.indoors=false;
        allow(5).indoor=true;
        assert(!map.permits(blocks[3]) && map.permits(blocks[2]));
        allow(64).active=false;
        assert(!map.permits(blocks[2]));
        map=saved;
    }
    for (bool mismatch:{true,false}) {
        VirtualVisit hw;
        hw.tuned=161;
        auto host=std::make_unique<Desktop<Backend>>(map);
        auto &d=*host;
        auto simulated=d.radio.description();
        simulated.enabled.widthMHz=20;
        assert(!simulated.permits(map,wide));
        simulated.enabled.widthMHz=80;
        assert(simulated.permits(map,wide) && !simulated.permits(map,blocks[2]));
        associatedBudget(d);
        hw.ap=&d.access;
        auto &r=*d.machine;
        const Flow peer{17,{Interface::Direct,1,0}};
        assert(r.attach(peer,161,hw));
        auto plan=visiting(peer,d.now);
        plan.channel=wide;
        assert(!r.requestVisit(plan,hw)); // The radio still permits only 20 MHz.
        hw.supported=wide;
#ifndef WA_VHT80
        assert(!r.requestVisit(plan,hw) && !hw.submitted && !d.access.asleep);
        // Even if the visit port accepts wider channels, the card advertised a 20 MHz limit.
        plan.channel=hw.supported=149;
#endif
        const auto id=r.requestVisit(plan,hw);
        assert(id);
        d.run(3);
        assert(hw.submitted==1 && hw.work.plan.channel==plan.channel && d.access.asleep);
        hw.tuned=mismatch ? (plan.channel==wide ? ChannelSpec{149} : wide) : plan.channel;
        assert(r.readyVisit(id,hw.tuned,d.now,d.now+20000)==!mismatch);
        d.step(1000);
        if (mismatch) {
            assert(r.pull(peer,false,id)==Pull::Stop && direct(r,d.now,peer,id)==Offer::Drop);
        } else {
            assert(r.pull(peer,false,id)==Pull::All && direct(r,d.now,peer,id)==Offer::Queued);
            assert(r.finish(hw.sent.back(),TxResult::Confirmed) && r.cancelVisit(id));
            d.step();
        }
        assert(hw.recalls==1 && hw.home(r));
        d.run(5);
        assert(hw.lastClosed==id && !d.access.asleep && d.link && hw.tuned==161);
    }
}

template<class Backend> void linkedVisit() {
    VirtualVisit hw;
    hw.tuned=161;
    auto host=std::make_unique<Desktop<Backend>>();
    auto &d=*host;
    associatedBudget(d);
    hw.ap=&d.access;
    auto &r=*d.machine;
    const Flow peer{10,{Interface::Direct,1,0}},other{10,{Interface::Direct,2,0}},sta{d.link};
    const Flow video{10,{Interface::Direct,1,5}};
    assert(r.attach(peer,161,hw) && r.attach(other,161,hw));
    auto plan=visiting(peer,d.now);
    plan.channel=52;
    assert(!r.requestVisit(plan,hw));
    // The region must authorize transmission even when the radio can tune. A matching channel number cannot authorize 6 GHz.
    for (const ChannelSpec otherBand:{ChannelSpec{6,1,1,20},ChannelSpec{6,149,149,20}}) {
        plan.channel=hw.supported=otherBand;
        assert(!r.requestVisit(plan,hw));
    }
    for (const ChannelSpec denied:{ChannelSpec{5,36,50,160},ChannelSpec{5,52,58,80}}) {
        plan.channel=hw.supported=denied;
        assert(!r.requestVisit(plan,hw));
    }
    if (!Backend::defaults().permits({5,149,155,80})) {
        plan.channel=hw.supported={5,149,155,80};
        assert(!r.requestVisit(plan,hw));
    }
    hw.supported=149;
    plan=visiting(peer,d.now);
    plan.returnBy=plan.start;
    assert(!r.requestVisit(plan,hw));
    const auto searches=d.access.searches;
    hw.hold=true;
    const auto id=r.requestVisit(visiting(peer,d.now),hw);
    assert(id && !r.available() && !r.requestVisit(visiting(other,d.now),hw));
    d.run(2);
    assert(!hw.submitted && d.access.asleep && d.access.dozeFrames==1);
    assert(!r.readyVisit(id+1,149,d.now,d.now+50000));
    hw.confirm(r,true);
    d.step();
    assert(hw.submitted==1 && hw.work.id==id && hw.work.plan.end==hw.work.plan.start+200000 &&
           hw.work.plan.returnBy==hw.work.plan.start+90000);
    assert(r.pull(peer,false,id)==Pull::Stop && r.pull(sta,false)==Pull::Stop);
    assert(d.scan()==Admission::Yes);
    d.step();
    assert(!hw.recalls && d.access.searches==searches);
    hw.tuned=149;
    assert(!r.readyVisit(id+1,149,d.now,d.now+20000));
    assert(r.readyVisit(id,149,d.now+5000,d.now+20000));
    assert(!r.readyVisit(id,149,d.now,d.now+30000));
    d.step(4999);
    assert(r.pull(video,false,id)==Pull::Stop);
    d.step(1);
    assert(r.pull(peer,false,id)==Pull::All && r.pull(video,false,id)==Pull::All);
    assert(r.pull(other,false,id)==Pull::Stop && r.pull(sta,false,id)==Pull::Stop);
    assert(r.pull(peer,false)==Pull::Stop && direct(r,d.now,peer,0)!=Offer::Queued);
    assert(direct(r,d.now,video,id+1)==Offer::Drop);
    assert(direct(r,d.now-1,video,id)!=Offer::Queued);
    assert(direct(r,d.now,video,id)==Offer::Queued);
    d.step(14999);
    assert(direct(r,d.now,peer,id)==Offer::Queued && hw.sent.size()==2);
    assert(hw.frameDeadline==d.now+1);
    d.step(1);
    assert(r.pull(peer,false,id)==Pull::Stop && hw.recalls==1 && d.access.asleep);
    assert(!r.readyVisit(id,149,d.now,d.now+40000));
    d.run(2);
    assert(hw.recalls==1 && !hw.closedCount && d.access.searches==searches);
    assert(!r.returnedVisit(id+1,161));
    assert(r.finish(hw.sent[0],TxResult::Confirmed) && r.finish(hw.sent[1],TxResult::Confirmed));
    hw.hold=true;
    assert(hw.home(r));
    d.run(2);
    assert(d.access.wakeFrames==1 && !d.access.asleep && r.pull(sta,false)==Pull::Stop);
    hw.confirm(r,true);
    d.step(1);
    // A queued scan can take over in the same processing cycle as PM0 acknowledgement.
    assert(hw.lastClosed==id && d.access.searches==searches+1);
    d.run(18);
    assert(d.ui.trace.completed==1 && d.access.searches==searches+2 && hw.closedCount==1);
    network(d);
}

// A future window cannot change AP power state early or block host requests already received.
template<class Backend> void futureVisit() {
    for (bool scan:{false,true}) {
        VirtualVisit hw;
        hw.tuned=161;
        auto host=std::make_unique<Desktop<Backend>>();
        auto &d=*host;
        associatedBudget(d);
        hw.ap=&d.access;
        auto &r=*d.machine;
        const Flow peer{21,{Interface::Direct,1,0}},sta{d.link};
        assert(r.attach(peer,161,hw));
        const auto normalWait=r.waitMs();
        const auto starts=d.now+500000;
        const auto id=r.requestVisit(visiting(peer,starts),hw);
        assert(id && r.pull(sta,false)==Pull::All && r.waitMs()==normalWait);
        const auto packet=echo(d.localMac,false);
        assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
        d.run(2);
        assert(d.access.outbound==1 && !hw.submitted && !d.access.asleep &&
               !d.access.dozeFrames && !hw.closedCount);
        if (scan) {
            assert(d.scan()==Admission::Yes);
            d.run(16);
            assert(d.ui.trace.completed && !hw.submitted && hw.lastClosed==id);
            d.step(500000);
            assert(!hw.submitted && !r.cancelVisit(id));
        } else {
            d.step(unsigned(starts-d.now-1));
            assert(!d.access.dozeFrames && r.pull(sta,false)==Pull::All && r.waitMs()==1);
            d.step(1);
            assert(d.access.dozeFrames==1 && r.pull(sta,false)==Pull::Stop);
            d.step();
            assert(hw.submitted==1 && hw.work.id==id);
            assert(!r.readyVisit(id,{},d.now,d.now+16000));
            d.step();
            assert(hw.recalls==1 && hw.home(r));
            d.run(7);
            assert(d.access.wakeFrames==1 && r.available());
        }
    }
}

template<class Backend> void drainVisit() {
    for (bool fail:{false,true}) {
        VirtualVisit hw;
        hw.tuned=161;
        auto host=std::make_unique<Desktop<Backend>>();
        auto &d=*host;
        associatedBudget(d);
        hw.ap=&d.access;
        auto &r=*d.machine;
        const Flow peer{29,{Interface::Direct,1,0}};
        assert(r.attach(peer,161,hw));
        hw.defer=true;
        d.radio.holdNext();
        const auto packet=echo(d.localMac,false);
        assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
        d.run(2);
        assert(d.access.outbound==1);
        const auto id=r.requestVisit(visiting(peer,d.now),hw);
        assert(id);
        d.run(2);
        assert(!d.access.dozeFrames && !hw.submitted && !r.available());
        d.radio.receipt(true);
        d.step();
        hw.hold=true;
        hw.drained();
        d.run(2);
        assert(d.access.asleep && !hw.submitted);
        hw.confirm(r,!fail);
        d.run(3);
        if (fail) {
            assert(!hw.submitted && !hw.recalls && d.access.wakeFrames==1);
        } else {
            assert(hw.submitted==1 && !d.access.wakeFrames);
            assert(r.cancelVisit(id));
            d.step();
            assert(hw.recalls==1 && hw.home(r));
        }
        d.run(7);
        assert(hw.closedCount==1 && !d.access.asleep && r.available());
    }
}

template<class Backend> void interruptedVisit() {
    for (unsigned mode=0;mode<9;++mode) {
        VirtualVisit hw;
        hw.tuned=161;
        auto host=std::make_unique<Desktop<Backend>>();
        auto &d=*host;
        associatedBudget(d);
        hw.ap=&d.access;
        auto &r=*d.machine;
        const Flow peer{41,{Interface::Direct,1,0}};
        assert(r.attach(peer,161,hw));
        if (mode==0) hw.hold=true;
        if (mode==1) hw.answer=Submission::Refused;
        const auto id=r.requestVisit(visiting(peer,d.now),hw);
        assert(id);
        d.run(mode==1 ? 1 : 3);
        if (mode==0) {
            assert(d.access.asleep && !hw.submitted && r.cancelVisit(id));
            d.step();
            assert(hw.recalled && !r.available());
            hw.confirm(r,true);
            d.run(8);
            assert(!hw.submitted && !hw.recalls);
        } else if (mode==1) {
            // A refused visit never left home and can be requested again in the same cycle.
            assert(hw.submitted==1 && !hw.recalls);
            assert(r.available() && hw.lastClosed==id && !r.returnedVisit(id,161));
            assert(!r.readyVisit(id,149,d.now,d.now+50000));
        } else {
            assert(hw.submitted==1 && !hw.closedCount);
            if (mode==2) {
                d.step(90000); // No readiness event.
                assert(!r.readyVisit(id,149,d.now,d.now+50000));
                assert(!r.readyVisit(id+1,149,d.now,d.now+50000));
            } else if (mode==3) {
                assert(!r.readyVisit(id,157,d.now,d.now+20000));
            } else {
                hw.tuned=149;
                assert(r.readyVisit(id,149,d.now,d.now+20000));
                d.step(1500);
                assert(direct(r,d.now,peer,id)==Offer::Queued);
                if (mode==4) {
                    d.stop();
                    assert(hw.closedCount==1 && hw.receipts.empty());
                    continue;
                }
                assert(!r.cancelVisit(id+1));
                if (mode==5) assert(r.detach(peer));
                else assert(r.cancelVisit(id));
                assert(r.pull(peer,false,id)==Pull::Stop && direct(r,d.now,peer,id)!=Offer::Queued);
            }
            d.step();
            assert(hw.recalls==1 && !hw.closedCount && !r.available());
            if (mode==6 || mode==7) {
                if (mode==6) {
                    assert(!r.returnedVisit(id,157) && !r.update(d.now+=100));
                } else {
                    assert(!r.update(d.now+=5000000));
                }
                assert(!r.available() && r.pull({d.link},false)==Pull::Stop);
                d.stop(Cause::Hardware);
                assert(hw.closedCount==1);
                continue;
            }
            if (mode==8) {
                assert(r.leave(Cause::Requested));
                d.step();
            }
            assert(hw.home(r) && !r.returnedVisit(id,161));
            d.run(7);
            if (!hw.sent.empty()) {
                assert(r.finish(hw.sent.back(),TxResult::Failed) && !r.finish(hw.sent.back(),TxResult::Confirmed));
                assert(hw.receipts.empty()); // A detached or departing interface receives no new callbacks.
            }
            if (mode==8) {
                d.run(6);
                assert(!d.link && hw.closedCount==1);
                continue;
            }
        }
        assert(d.link && !d.access.asleep && d.access.wakeFrames==unsigned(mode!=1));
        assert(hw.closedCount==1 && hw.lastClosed==id && r.available());
        network(d);
    }
}

// Firmware protection needs no extra host PM notifications. Readiness on the wrong bandwidth or AP cannot enable TX.
template<class Backend> void managedVisit() {
    VirtualVisit hw;
    hw.tuned=161;
    hw.managed=true;
    auto host=std::make_unique<Desktop<Backend>>();
    auto &d=*host;
    associatedBudget(d);
    hw.ap=&d.access;
    auto &r=*d.machine;
    const Flow peer{13,{Interface::Direct,2,0}};
    assert(r.attach(peer,161,hw));
    const auto id=r.requestVisit(visiting(peer,d.now),hw);
    assert(id);
    d.run(2);
    assert(!d.access.dozeFrames && hw.submitted==1);
    hw.tuned=149;
    assert(r.readyVisit(id,149,d.now,d.now+200000));
    d.step(1000);
    assert(r.pull(peer,false,id)==Pull::All);
    const auto until=hw.work.plan.returnBy;
    assert(direct(r,until,peer,id)!=Offer::Queued); // The final clock sample in this task is past the deadline.
    assert(hw.sent.empty());
    d.step(unsigned(until-d.now));
    assert(hw.recalls==1 && !r.available() && hw.home(r));
    d.step();
    assert(!d.access.wakeFrames && hw.lastClosed==id && r.pull({d.link},false)==Pull::All);
    assert(r.available());
    // The device may return without ever granting a visit. Devices requiring PM0 must wait for acknowledgement.
    auto retry=visiting(peer,d.now);
    const auto next=r.requestVisit(retry,hw);
    assert(next && next!=id);
    d.run(2);
    assert(hw.submitted==2 && !d.access.dozeFrames);
    hw.hold=true;
    hw.wakeOnly=true;
    assert(!r.returnedVisit(id,161));
    assert(hw.home(r));
    d.run(3);
    assert(d.access.wakeFrames==1 && r.pull({d.link},false)==Pull::Stop && hw.lastClosed==id);
    hw.confirm(r,true);
    d.run(2);
    assert(hw.lastClosed==next && r.pull({d.link},false)==Pull::All && r.available());
}

// Discovery starts without a BSS or peer. Only actual residence permits announcements, and it does not authorize direct data.
template<class Backend> void discoveryVisit() {
    VirtualVisit hw;
    auto host=std::make_unique<Desktop<Backend>>();
    auto &d=*host;
    auto &r=*d.machine;
    const Flow peer{7,{Interface::Direct,1,0}};
    VisitPlan plan=visiting({},d.now);
    assert(!r.requestVisit(plan,hw));
    plan.scope={7,0};
    assert(!r.requestVisit(plan,hw));
    plan.scope={0,1};
    assert(!r.requestVisit(plan,hw));
    plan.scope={7,16};
    assert(!r.requestVisit(plan,hw));
    plan.scope={7,1};
    plan.peer=peer;
    assert(!r.requestVisit(plan,hw));
    plan.peer={};
    const auto id=r.requestVisit(plan,hw);
    assert(id && !r.canAnnounce(id,7,d.now,149));
    d.step();
    assert(hw.submitted==1 && hw.work.plan.scope.session==7 && !hw.work.home.primary);
    hw.tuned=149;
    assert(!r.canAnnounce(id,7,d.now,hw.tuned));
    assert(r.readyVisit(id,hw.tuned,d.now+1000,d.now+20000));
    d.step(999);
    assert(!r.canAnnounce(id,7,d.now,hw.tuned));
    d.step(1);
    assert(!r.canAnnounce(id+1,7,d.now,hw.tuned));
    assert(!r.canAnnounce(id,8,d.now,hw.tuned));
    assert(!r.canAnnounce(id,7,d.now,6));
    assert(r.canAnnounce(id,7,d.now,hw.tuned));
    assert(direct(r,d.now,peer,id)==Offer::Drop);
    assert(r.cancelVisit(id) && !r.canAnnounce(id,7,d.now,hw.tuned));
    d.step();
    assert(hw.recalls==1 && hw.home(r));
    d.step();
    assert(hw.closedCount==1 && r.idle() && !r.canAnnounce(id,7,d.now,149));
    assert(!d.access.dozeFrames && !d.access.wakeFrames);
}

template<class Backend> void standaloneVisit() {
    VirtualVisit hw;
    hw.managed=true;
    auto host=std::make_unique<Desktop<Backend>>();
    auto &d=*host;
    auto &r=*d.machine;
    const Flow old{13,{Interface::Direct,1,0}},fresh{14,old.path};
    assert(r.idle() && r.attach(old,{},hw));
    const auto first=r.requestVisit(visiting(old,d.now),hw);
    d.step();
    assert(first && hw.submitted==1 && !hw.work.home.packed() && !r.idle());
    hw.tuned=149;
    assert(r.readyVisit(first,149,d.now,d.now+30000));
    d.step(1000);
    assert(direct(r,d.now,old,first)==Offer::Queued && r.detach(old));
    d.step();
    assert(hw.recalls==1 && !r.attach(fresh,{},hw));
    assert(hw.home(r));
    d.step();
    assert(hw.closedCount==1 && !r.readyVisit(first,149,d.now,d.now+30000));
    // The radio confirmed its return, but the final completion can arrive late. New requests cannot claim results from an older generation.
    assert(r.finish(hw.sent.front(),TxResult::Confirmed) && hw.receipts.empty());
    assert(r.idle() && r.attach(fresh,{},hw));
    const auto again=r.requestVisit(visiting(fresh,d.now),hw);
    assert(again && again!=first);
    d.step();
    hw.tuned=149;
    assert(!r.returnedVisit(first,{}) && !r.cancelVisit(first));
    assert(r.readyVisit(again,149,d.now,d.now+20000));
    d.step(1000);
    assert(direct(r,d.now,old,again)==Offer::Drop && direct(r,d.now,fresh,first)==Offer::Drop);
    assert(direct(r,d.now,fresh,again)==Offer::Queued);
    assert(!r.finish(hw.sent.front(),TxResult::Confirmed) && hw.receipts.empty());
    assert(r.finish(hw.sent.back(),TxResult::Confirmed) && hw.receipts.size()==1);
    assert(r.cancelVisit(again));
    d.step();
    assert(hw.home(r));
    d.step();
    assert(!d.access.dozeFrames && !d.access.wakeFrames && hw.closedCount==2 && r.idle());
}
}
