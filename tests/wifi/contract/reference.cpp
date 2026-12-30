#include "bridge/backend.hpp"
#include <type_traits>
#include "recovery.hpp"
#include "desktop_cases.hpp"
#include "software_radio.hpp"
#ifdef WA_AWDL
#include "managed_awdl.hpp"
#endif

namespace {
// Build options control direct role publication. Enabled builds require a working port. Ordinary builds need none.
using Station=std::is_constructible<Coordinator,RadioBackend &,Control &,Counters &,RadioState &,Host &,Authenticator &>;
#ifdef WA_AWDL
static_assert(!Station::value);
static_assert(std::is_constructible_v<Coordinator,RadioBackend &,Control &,Counters &,RadioState &,Host &,
                                      Authenticator &,DiscoveryPort &>);
#else
static_assert(Station::value);
#endif
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_HT20)
// Firmware BA refusal preserves both identities. Check fallback through peer-observed management and data frames.
void refuseLocalAgreement() {
    {
        auto host=networkHost<SoftwareRadio<>>();
        auto &s=*host;
        auto &ap=s.access;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
        s.connect();
        s.dropRequest=true;
        s.queuePacket(numberedEcho(s.localMac,1));
        s.tick(4);
        assert(!s.dropRequest && ap.actions.empty() && linkUp && ap.joins==1);
        s.queuePacket(numberedEcho(s.localMac,2));
        s.tick(4);
        assert(ap.actions.size()==1 && !ap.actions[0][25] && ap.actions[0][31]==32);
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,ap.actions[0][26],64,0));
        s.tick(2);
        s.queuePacket(numberedEcho(s.localMac,3));
        s.tick(3);
        assert(ap.lastAggregate && ap.joins==1);
        s.sleep();
    }
    {
        auto host=networkHost<SoftwareRadio<>>();
        auto &s=*host;
        auto &ap=s.access;
        ap.advertisedQos=ap.acceptedQos=wmmParams();
        ap.advertisedHt=ap.acceptedHt=ht20(ap.channel);
        s.connect();
        s.refuseBa=true;
        s.queuePacket(numberedEcho(s.localMac,1));
        s.tick(5);
        assert(ap.actions.size()==1 && ap.actions[0][25]==0);
        s.injectFrame(blockAction(ap.address,s.localMac,1,0,ap.actions[0][26],16,0));
        s.tick(4);
        assert(ap.actions.size()==2 && ap.actions.back()[25]==2 && (ap.actions.back()[27]&8));
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,21,32,100));
        s.tick(4);
        assert(ap.actions.size()==3 && ap.actions.back()[25]==1 && ap.actions.back()[27]==37);
        s.queuePacket(numberedEcho(s.localMac,2));
        s.tick(5);
        assert(!ap.lastAggregate && ap.actions.size()==3 && ap.joins==1);
        s.refuseBa=false;
        s.injectFrame(blockAction(ap.address,s.localMac,0,0,22,32,100));
        s.tick(4);
        assert(ap.actions.size()==4 && ap.actions.back()[26]==22 && !ap.actions.back()[27]);
        s.sleep();
    }
#ifdef WA_AWDL
    {
        using namespace discovery_tests;
        using direct_speed::directBaAction;
        auto host=networkHost<SoftwareRadio<>>();
        auto &s=*host;
        Skywalk h(s.e);
        h.setup(s,false,true);
        const auto *bssid=reinterpret_cast<const uint8_t *>(h.bssid)+4;
        auto send=[&] {
            Skywalk::Packet pkt{h.ethernet(true)};
            auto *p=&pkt;
            s.request([&]{ assert(h.offer(&p,1)==1); });
            for (unsigned i=0;!pkt.disposed;++i) { assert(i<200); s.tick(); }
            assert(pkt.completed && pkt.success);
        };
        s.refuseBa=true;
        send(); send(); s.tick(2);
        const auto &actions=s.access.directActions;
        assert(actions.size()==1 && actions.front().bytes[25]==0);
        s.injectAt(directBaAction(h.other,h.mine,bssid,1,0,actions[0].bytes[26],64,0),6);
        s.tick(4);
        assert(actions.size()==2 && actions.back().bytes[25]==2 && (actions.back().bytes[27]&8));
        for (uint8_t dialog=1;dialog<=6;++dialog) {
            s.refuseBa=dialog<6;
            s.injectAt(directBaAction(h.other,h.mine,bssid,0,0,dialog,32,100),6);
            s.tick(4);
            const auto &last=actions.back().bytes;
            assert(last[25]==1 && last[26]==dialog && last[27]==(dialog<6 ? 37 : 0));
        }
        send(); send(); s.tick(2);
        assert(actions.size()==8 && s.access.directFrames.size()==4 && s.directBaRemoves==0);
        s.sleep();
    }
#endif
}
#endif
// The minimal polling backend provides six methods. Parse the beacon and deliver auth, association and data to the AP.
void stationOnly() {
    struct Basic final : RadioBackend {
        WirelessAp ap;
        Client *client=nullptr;
        Ticket ticket{};
        Bytes packet;
        ChannelSpec channel{};
        bool prepare(Flow f,const Profile &p,ChannelSpec ch) override {
            channel=ch;
            return f.valid() && ch==ap.channel && !memcmp(p.bssid,ap.address,6);
        }
        bool bind(uint16_t aid,const Wmm &w,const LinkPhy &phy) override {
            return aid==32 && !w.active && phy.operating()==channel;
        }
        Offer send(Ticket t,uint64_t,ChannelSpec ch,const uint8_t *p,unsigned n) override {
            assert(ch==channel);
            if (!empty()) return Offer::Busy;
            packet.assign(p,p+n);
            ticket=t;
            return Offer::Queued;
        }
        bool empty() const override { return packet.empty(); }
        bool clear() override { channel={}; return empty(); }
        bool poll(uint64_t now) override {
            if (empty()) return true;
            auto reply=ap.receive(channel.primary,packet.data(),unsigned(packet.size()));
            packet.clear();
            if (!client->complete(ticket,TxResult::Confirmed)) return false;
            if (!reply.empty()) client->receive(reply.data(),unsigned(reply.size()),channel.primary,{},now);
            return true;
        }
    } card;
    Receiver host;
    Control core;
    Counters ids;
    NoCredentials auth;
    const RadioDescription info{{"Simulation","Open","1"},{2,1,false},{2,20,1,false,false,false}};
    assert(info.valid() && core.apply(Step::Init,1));
    Client link(core,card,auth,host,ids,testBand,info,wlan::local);
    card.client=&link;
    auto frame=card.ap.advertisement();
    Profile ap{};
    assert(wa_wifi_profile(frame.data(),frame.size(),card.ap.channel,card.ap.signal,&ap));
    Join join{};
    memcpy(join.name,"test",4);
    join.length=4;
    join.protection=Protection::Open;
    auto blocked=ap;
    blocked.channel=6;
    assert(!link.start(1,blocked,join) && !card.channel.primary && !host.endedCount);
    assert(link.start(1,ap,join));
    for (unsigned t=1;t<=5;++t) assert(card.poll(t) && link.tick(t));
    assert(!host.link && card.ap.authRequests==1 && card.ap.joins==1);
    link.beacon(6,ap,frame.data(),unsigned(frame.size()));
    assert(link.tick(6) && host.link==1);
    const auto packet=arp(wlan::local,false);
    assert(link.send({1},7,packet.data(),unsigned(packet.size()))==Offer::Queued);
    assert(card.poll(8) && card.ap.outbound==1);
    link.close(Cause::Requested,false);
    assert(link.tick(9) && !host.link && !card.channel.primary);
    assert(!card.changeAddress({},{}) && !card.install(false,0,nullptr));
    assert(card.nextPollUs()==UINT64_MAX);
}

// The device may choose any monotonic time. Earlier protocol deadlines take precedence.
void backendTimer() {
    struct Timer : SoftwareRadio<> {
        using SoftwareRadio<>::SoftwareRadio;
        uint64_t next=UINT64_MAX;
        uint64_t nextPollUs() const override { return next; }
    };
    Desktop<Timer> d;
    d.step();
    const auto wait=d.machine->waitMs();
    assert(wait>6);
    d.radio.next=d.now+5001;
    assert(d.machine->waitMs()==6);
    d.radio.next=d.now;
    assert(!d.machine->waitMs());
    d.radio.next=0;
    assert(!d.machine->waitMs());
    d.radio.next=UINT64_MAX-1;
    assert(d.machine->waitMs()==wait);
}

// Firmware returns cursors by band. Authenticate only on second-slice hit without an external scan completion.
void splitJoin() {
    enum Case { Finish, Cancel, Timeout };
    for (auto mode:{Finish,Cancel,Timeout}) {
        Receiver host;
        SoftwareRadio<> radio;
        radio.access.channel=161;
        radio.returnBands=true;
        auto *r=radio.boot(host);
        Join join{};
        memcpy(join.name,"test",4);
        join.length=4;
        join.protection=Protection::Open;
        uint64_t now=100;
        assert(r && r->join(1,join,now) && radio.scanDeadline==30000100);
        radio.holdReturn();
        assert(r->update(++now) && !r->idle() && !host.terminals && radio.access.searches==1);
        if (mode==Cancel) assert(r->leave(Cause::Aborted));
        if (mode==Timeout) { now=30000100; assert(r->update(now)); }
        assert(!r->idle() && !radio.access.authRequests && radio.access.searches==1);
        assert(host.endedCount==unsigned(mode!=Finish) && !host.terminals);
        radio.finishReturn();
        for (unsigned i=0;i<8;++i) assert(r->update(++now));
        if (mode==Finish) {
            assert(radio.access.searches==2 && radio.scanDeadline==30000100);
            assert(radio.access.authRequests==1 && radio.access.joins==1);
            assert(!host.failed && !host.link);
        } else {
            assert(r->idle() && radio.access.searches==1 && !radio.access.authRequests);
            assert(host.endedCount==1 && host.cause==(mode==Cancel ? Cause::Aborted : Cause::NoMatch));
        }
        assert(!host.terminals && !host.replies && radio.stop(Cause::Sleep));
    }
}

// Two single-band software cards share dual-band regional input. Derive expectations from fixture hardware and rules,
// never from driver channel lists when constructing scans or peer announcements.
constexpr Region dualRules{"00",true,
    {{1,0,true,true,false},{149,0,true,true,false},{5,0,true,true,false},{153,0,true,true,false},
     {6,0,true,true,false},{157,0,true,true,false},{11,0,false,false,false},{161,0,true,true,false},
     {52,0,true,true,true}},9,{{2,1,3,40},{5,161,155,80}},2};

template<uint8_t band> void singleBand() {
    struct Card : SoftwareRadio<> {
        Card() : SoftwareRadio<>(dualRules) { bands=band; }
    };
    auto model=networkHost<Card>();
    auto &s=*model;
    constexpr bool low=band==RadioDescription::Ghz2;
    constexpr uint8_t allowed=low ? 6 : 149,blocked=low ? 149 : 6;
    const Bytes expected=low ? Bytes{1,5,6,11} : Bytes{149,153,157,161,52};
    const auto verify=[&] {
        assert(!(s.wcl.caps[3]&0x20));
        WclChannels w{};
        SystemChannels sys{};
        s.request([&] {
            describe(w,s.e.map());
            describe(sys,s.e.map());
#ifdef WA_VHT80
            uint8_t vht[20]{};
            assert(s.e.localPhy(214,vht,sizeof vht)==(low ? kIOReturnUnsupported : kIOReturnSuccess));
#endif
        });
        assert(w.count==expected.size() && sys.count==w.count);
        for (unsigned i=0;i<w.count;++i) {
            const bool passive=i+1==w.count;
            assert(w.entry[i].primary==expected[i] && sys.primary[i]==expected[i]);
            assert(bool(w.entry[i].flags&4)==passive && sys.passive[i]==passive);
            assert(sys.dfs[i]==(!low && passive));
#ifdef WA_VHT80
            assert(sys.wide40[i]==(expected[i]==1) && sys.wide80[i]==(expected[i]==161));
#else
            assert(!sys.wide40[i] && !sys.wide80[i]);
#endif
        }
    };
    verify();
    auto &ap=s.access;
    ap.channel=blocked;
    WirelessAp::ObservedScan seen{};
    ap.observed=&seen;
    s.requestScan();
    s.tick(20);
    ap.observed=nullptr;
    assert(s.scanStatus.size()==1 && !s.scanStatus[0] && ap.searches==1);
    for (unsigned ch=0;ch<sizeof seen.mode;++ch) {
        const bool present=std::find(expected.begin(),expected.end(),ch)!=expected.end();
        assert(seen.mode[ch]==(!present ? 0 : ch==expected.back() ? 1 : 2));
    }
    s.requestScan({blocked});
    s.tick(6);
    assert(s.scanStatus.size()==2 && !s.scanStatus[1] && ap.searches==1);
    s.request([&]{ assert(!s.requestJoin(commandFor(ap.address))); });
    s.tick(20);
    assert(!ap.authRequests && !ap.joins && !s.e.menu.pending() && !linkUp);
    ap.channel=allowed;
    s.connect();
    assert(ap.joins==1 && s.e.menu.trace.channel==allowed);
    s.sleep();
    s.wake();
    verify();
#ifdef WA_AWDL
    using namespace discovery_tests;
    Observer manager;
    for (unsigned i=0;i<16;++i) manager.slot(i,allowed);
    manager.install(s,false,allowed);
    Manager wrong;
    for (unsigned i=0;i<16;++i) wrong.slot(i,i==15 ? blocked : allowed);
    uint32_t primary[]={1,blocked};
    s.request([&] {
        assert(s.e.directRequest(true,129,wrong.sequence)==kIOReturnBadArgument);
        assert(s.e.directRequest(true,132,primary)==kIOReturnBadArgument);
    });
    manager.activate(s);
    for (unsigned i=0;i<120 && manager.ends.empty();++i) s.tick();
    assert(!manager.ends.empty() && !manager.windows.empty());
    for (auto &window:manager.windows) assert(window.channel==allowed);
    assert(!ap.broadcasts.empty());
    for (auto &packet:ap.broadcasts) assert(packet.channel==allowed);
#endif
    s.sleep();
}

void effectiveChannels() {
    using D=RadioDescription;
    D enabled{{"Simulation","1SS","1"},{D::Ghz2,1,false},{3,20,1,false,false,false}};
    RadioState card(dualRules);
    assert(card.identify(enabled) && card.identify(enabled) && card.description().enabled.bands==D::Ghz2);
    assert(card.region.count==4 && !card.region.wideCount && !card.region.find(149));
    assert(dualRules.count==9 && dualRules.wideCount==2);
    enabled.hardware.bands=D::Ghz5;
    assert(!card.identify(enabled) && card.region.find(1) && !card.region.find(149));
    const Region highOnly{"00",true,{{149,0,true,true,false}},1};
    RadioState empty(highOnly);
    enabled.enabled.bands=D::Ghz2;
    assert(!empty.identify(enabled) && !empty.description().valid());
    enabled.hardware.bands=3;
    assert(!empty.identify(enabled));
    enabled.enabled.bands=3;
    assert(empty.identify(enabled) && empty.description().enabled.bands==D::Ghz5);
    enabled.enabled.bands|=D::Ghz6;
    assert(!empty.identify(enabled));
    auto invalid=dualRules;
    invalid.count=65;
    enabled.enabled.bands=3;
    assert(!RadioState(invalid).identify(enabled));
    invalid=dualRules;
    invalid.wideCount=Region::maxWide+1;
    assert(!RadioState(invalid).identify(enabled));
    // Narrow direct common-port requests independently of Tahoe filtering.
    {
        Receiver host;
        SoftwareRadio<> radio(dualRules);
        radio.bands=D::Ghz5;
        auto *runtime=radio.boot(host);
        assert(runtime);
        ScanPlan plan{};
        assert(!runtime->scan(1,plan,100));
        plan.method=ScanMethod::Active;
        plan.specified=1;
        plan.channels[1]=2;
        host.request=1;
        assert(runtime->scan(1,plan,100));
        assert(host.terminals==1 && host.result==Result::Complete && !radio.access.searches);
        WirelessAp::ObservedScan active{};
        radio.access.observed=&active;
        plan.channels[149]=plan.channels[52]=2;
        host.request=2;
        assert(runtime->scan(2,plan,110));
        for (unsigned i=1;i<=6;++i) assert(runtime->update(110+i*1000));
        assert(host.terminals==2 && host.result==Result::Complete && !active.mode[1] &&
               active.mode[149]==2 && active.mode[52]==1);
        assert(radio.stop(Cause::Sleep));
    }
    singleBand<D::Ghz2>();
    singleBand<D::Ghz5>();
    puts("Single-band software radio passed both system channel queries, full scan, empty set, restricted association and wake revalidation");
}

#ifdef WA_HE80
// Same AP and region, different optional capabilities. Check system replies and AP reception independently.
void localOffers() {
    struct Asymmetric : SoftwareRadio<> {
        Asymmetric() { capabilities=asymmetricPhy; }
    };
    auto check=[](auto &s,bool stbc,uint8_t tx) {
        auto &a=s.access;
        a.channel=161;
        a.advertisedQos=a.acceptedQos=wmmParams();
        a.advertisedHt=a.acceptedHt=he80(161,155,27);
        const auto expectedHeTx=uint16_t(0xff00|tx);
        auto query=[&] {
            s.request([&] {
                uint8_t ht[32]{},vht[20]{},he[40]{};
                assert(!s.e.localPhy(154,ht,sizeof ht) && bool(ht[6]&128)==stbc);
                assert(!s.e.localPhy(214,vht,sizeof vht) && bool(vht[6]&128)==stbc);
                assert(vht[10]==0xfa && vht[14]==tx);
                assert(!s.e.localPhy(570,he,sizeof he) && bool(he[16]&4)==stbc);
                assert(he[26]==0xfa && he[28]==tx && he[27]==255 && he[29]==255);
            });
        };
        query();
        s.connect();
        assert(a.requestedHe && a.requestedWidth==80 && a.requestedStreams==2);
        assert(a.requestedHtTxStbc==stbc && a.requestedVhtTxStbc==stbc && a.requestedHeTxStbc==stbc);
        assert(a.requestedHeRx==0xfffa && a.requestedHeTx==expectedHeTx && a.requestedAmpdu==3);
        const auto &link=s.binding();
        assert((link.vhtCap&0x780)==(stbc ? 0x180u : 0x80u) && (link.hePhy[2]&12)==(stbc ? 12 : 4));
        assert(bool(link.heMac[3]&2)==stbc && !link.heMac[4] && !link.hePhy[6]);
        query();
        s.observe();
        assert(s.metrics.link.heRxMcs==0xfffa && s.metrics.link.heTxMcs==expectedHeTx);
        s.sleep();
    };
    check(*networkHost<SoftwareRadio<>>(),true,0xfa);
    check(*networkHost<Asymmetric>(),false,0xf5);
    struct Narrow : SoftwareRadio<> {
        Narrow() {
            enabledWidth=40;
            enabledStreams=1;
            capabilities=asymmetricPhy;
            capabilities.heRx=capabilities.heTx=0xfffc;
            capabilities.hePhy[9]=0;
        }
    };
    auto narrow=networkHost<Narrow>();
    auto &ap=narrow->access;
    ap.channel=161;
    ap.advertisedQos=ap.acceptedQos=wmmParams();
    ap.advertisedHt=ap.acceptedHt=he80(161,155,27);
    ap.advertisedHt[2]|=128;
    ap.acceptedHt[2]|=128;
    auto narrowQuery=[&] {
        narrow->request([&] {
            uint8_t he[40]{};
            assert(!narrow->e.localPhy(570,he,sizeof he));
            // Retain RU242 on both bands and 40 MHz on 2.4 GHz. Clear combined 40/80 capability on 5 GHz.
            assert(he[14]==0x31 && he[26]==0xfc && he[28]==0xfc);
        });
    };
    narrowQuery();
    narrow->connect();
    assert(ap.requestedWidth==40 && ap.requestedStreams==1 && ap.requestedHeWidth==0x40);
    assert(ap.requestedHeRx==0xfffc && ap.requestedHeTx==0xfffc);
    const auto &bound=narrow->binding();
    assert(bound.he() && bound.operating().widthMHz==20 && !(bound.hePhy[0]&4));
    assert((bound.htCap&0x380)==0x80 && (bound.vhtCap&0x780)==0x80 && (bound.hePhy[2]&12)==4);
    narrowQuery();
    narrow->sleep();
    narrow.reset();
    struct Basic : SoftwareRadio<> {
        Basic() {
            enabledWidth=40;
            enableHe=false;
            capabilities={};
            capabilities.htEnabled=1;
            capabilities.ht40[1]=2;
        }
    };
    auto basic=networkHost<Basic>();
    basic->io.runtime->mode=StationMode::Ht;
    auto &b=basic->access;
    b.channel=161;
    b.advertisedQos=b.acceptedQos=wmmParams();
    b.advertisedHt=b.acceptedHt=ht20(161);
    basic->request([&] {
        uint8_t ht[32]{};
        assert(!basic->e.localPhy(154,ht,sizeof ht) && ht[6]==2 && ht[7]==0 && !ht[8] && ht[10]==255);
    });
    basic->connect();
    assert(b.requestedHtFlags==2 && b.requestedWidth==40 && !b.requestedAmpdu &&
           b.requestedStreams==2 && !b.requestedVht && !b.requestedHe);
    assert(basic->binding().mode==PhyMode::Ht && basic->binding().operating().widthMHz==40 &&
           basic->binding().streams==2 && basic->binding().htCap==0x0e);
    basic->sleep();
}
#endif
// Schedule firmware reports at deadline, missing returns and late callbacks after restart. Never supply expected results.
void firmwareTiming() {
    Receiver host;
    SoftwareRadio<> radio;
    auto *r=radio.boot(host);
    assert(r);
    const auto &info=radio.description();
    assert(!strcmp(info.identity.vendor,"Software") && !strcmp(info.identity.model,"Reference") &&
           !strcmp(info.identity.hardwareVersion,"Virtual radio"));
#ifdef WA_HE80
    assert(info.hardware.bands==3 && info.hardware.streams==2 && info.hardware.he && info.enabled.he);
#elif defined(WA_VHT80)
    assert(info.hardware.bands==3 && info.hardware.streams==2 && !info.hardware.he && !info.enabled.he);
#else
    assert(info.hardware.bands==3 && info.hardware.streams==1 && !info.hardware.he && !info.enabled.he);
#endif
    ScanPlan request{};
    request.method=ScanMethod::Active;
    assert(request.select(radio.region));
    uint64_t now=10;
    auto start=[&](uint64_t id) {
        assert(r->available() && !host.request);
        host.request=id;
        assert(r->scan(id,request,now));
    };
    radio.refuseScan();
    start(1);
    assert(host.terminals==1 && host.result==Result::Failed && r->idle());
    radio.holdScan();
    radio.holdReturn();
    start(2);
    now+=29999999;
    assert(r->update(now) && !r->available() && host.terminals==1);
    radio.finishScan();
    assert(r->update(++now) && !r->available());
    assert(host.terminals==2 && host.result==Result::TimedOut && !host.replies);
    assert(r->cancel(2) && r->update(++now) && !r->idle());
    radio.finishReturn();
    assert(r->update(++now) && r->idle() && host.terminals==2);
    radio.holdScan();
    start(3);
    radio.duplicateScan();
    assert(r->update(++now) && host.terminals==2 && !host.replies && !r->idle());
    radio.finishScan();
    radio.holdReturn();
    assert(r->update(++now) && host.terminals==3 && host.result==Result::Complete);
    assert(host.replies==1 && !r->idle() && !r->available());
    radio.finishReturn();
    assert(r->update(++now) && r->idle());
    assert(radio.stop(Cause::Sleep));
    r=radio.boot(host);
    radio.holdScan();
    start(4);
    radio.duplicateScan();
    assert(r->update(++now) && host.terminals==3 && host.replies==1 && !r->idle());
    assert(r->cancel(4) && r->cancel(4));
    radio.finishScan();
    assert(r->update(++now) && host.terminals==4 && host.replies==1 && r->idle());
    assert(host.result==Result::Cancelled);
    start(5);
    radio.missHome();
    assert(!r->update(++now) && !r->available());
    assert(radio.stop(Cause::Hardware) && host.terminals==5);
    puts("Managed scan passed submission refusal, deadlines, delayed return, stale callbacks across restarts and return errors");
}

// Firmware owns both original packets. Inject a wrong completion and check system success and failure accounting.
void stationReceipts() {
    Desktop<SoftwareRadio<>> d;
    d.associate(commandFor(d.access.address));
    d.run(12);
    d.announce();
    auto &device=d.radio;
    device.observe();
    const auto start=device.metrics.station;
    // Firmware can become busy after dequeue. Repeated refusal cannot consume tickets or inflate TX count.
    const auto retry=numberedEcho(d.localMac,1);
    assert(d.machine->pull({d.link},false)==Pull::All);
    device.stallRing();
    for (unsigned i=0;i<1024;++i)
        assert(d.machine->send({d.link},d.now,retry.data(),retry.size())==Offer::Busy);
    device.observe();
    assert(device.metrics.station.send==start.send);
    device.freeRing();
    device.holdData();
    for (unsigned i=1;i<=2;++i) {
        const auto p=numberedEcho(d.localMac,i);
        assert(d.machine->send({d.link},d.now,p.data(),p.size())==Offer::Queued);
    }
    const auto original=device.heldTicket();
    auto altered=original;
    ++altered.owner;
    device.injectReturn(altered,TxResult::Confirmed);
    altered=original;
    altered.path.tid=3;
    device.injectReturn(altered,TxResult::Confirmed);
    altered=original;
    altered.kind=Kind::Address;
    device.injectReturn(altered,TxResult::Failed);
    altered=original;
    altered.withoutTid=!altered.withoutTid;
    device.injectReturn(altered,TxResult::Failed);
    altered=original;
    altered.serial+=100;
    device.injectReturn(altered,TxResult::Confirmed);
    auto check=[&](unsigned good,unsigned failed) {
        device.observe();
        const auto &seen=device.metrics.station;
        assert(seen.send==start.send+2 && seen.good==start.good+good && seen.failed==start.failed+failed);
    };
    check(0,0);
    device.completeOne();
    d.run(2);
    check(1,0);
    const auto second=device.heldTicket();
    device.injectReturn(original,TxResult::Failed);
    check(1,0);
    device.completeOne(TxResult::Failed);
    device.resumeData();
    d.run(2);
    device.injectReturn(second,TxResult::Confirmed);
    check(1,1);

    // Hold an old frame across two local registry wraps. Its late completion settles only its original submission.
    device.holdNext();
    for (unsigned i=0;i<=1024;++i) {
        const auto p=numberedEcho(d.localMac,i+10);
        assert(d.machine->send({d.link},d.now,p.data(),p.size())==Offer::Queued);
        d.step(100);
    }
    device.observe();
    assert(device.metrics.station.good==start.good+1025 && device.metrics.station.failed==start.failed+1);
    device.receipt(false);
    d.step();
    device.observe();
    assert(device.metrics.station.good==start.good+1025 && device.metrics.station.failed==start.failed+2);
    network(d);
}

// Results reached the system but firmware still owns RF. Neither send nor pull the next packet.
void managedReturn() {
    Desktop<SoftwareRadio<>> d;
    d.radio.firmwarePm=true; // Firmware handles return notification independently of scan slicing.
    d.associate(commandFor(d.access.address));
    d.run(12);
    d.announce();
    d.worker.linkPolicy.owner=d.link;
    d.worker.linkPolicy.rts=912;
    const auto frame=arp(d.localMac,false);
    d.radio.holdReturn();
    assert(d.scan()==Admission::Yes);
    d.run(4);
    assert(d.ui.trace.completed==1 && d.ui.trace.scanAcks==1 && d.link);
    assert(d.packets.put(d.link,frame.data(),unsigned(frame.size())));
    d.run(4);
    assert(d.packets.size()==1 && !d.access.outbound && !d.access.wakeFrames);
    assert(d.radio.radioRts()==d.radio.departureRts);
    d.radio.finishReturn();
    d.step();
    // With zero rest, restore link preferences on confirmed return and record the actual scan.
    assert(d.machine->available() && d.radio.radioRts()==912);
#ifdef WA_EVENT_PROBE
    const auto &meter=d.worker.probes().timing.scan;
    assert(meter.started==1 && meter.completed==1 && meter.returned==1);
#ifdef WA_AWDL
    assert(!d.radio.proximity.data.step.home.since);
#endif
#endif
    assert(!d.packets.size() && d.access.outbound==1 && !d.access.wakeFrames);
    // Firmware scan refusal requires no wake frame. Preserve the current link and traffic.
    d.radio.refuseScan();
    assert(d.scan()==Admission::Yes);
    d.run(2);
    assert(d.ui.trace.scanFailures==1 && !d.access.wakeFrames && d.link);
    network(d);
}
}

int main() {
    stationOnly();
    splitJoin();
    effectiveChannels();
    backendTimer();
    {
        Desktop<SoftwareRadio<>> d;
        d.radio.firmwarePm=true;
        associatedBudget(d);
        const auto searches=d.access.searches;
        d.radio.holdReturn();
        assert(d.scan()==Admission::Yes);
        d.run(4);
        const auto frame=arp(d.localMac,false);
        assert(d.packets.put(d.link,frame.data(),unsigned(frame.size())));
        d.run(2);
        assert(!d.ui.trace.scanAcks && !d.access.outbound && !d.access.dozeFrames);
        d.radio.finishReturn();
        d.step();
        assert(d.access.outbound==1 && !d.access.wakeFrames);
        d.run(10);
        assert(d.access.searches==searches+2 && d.ui.trace.completed==1 && d.link);
        assert(!d.access.dozeFrames && !d.access.wakeFrames);
    }
    {
        Desktop<SoftwareRadio<>> d;
        d.radio.firmwarePm=true;
        associatedBudget(d);
        d.radio.holdReturn();
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(!d.ui.trace.scanAcks && !d.machine->available());
        // An intermediate slice returns results before RF. Resume cannot reset the original absolute deadline.
        d.step(30000000);
        assert(d.ui.trace.scanFailures==1 && d.ui.trace.scanAcks==1);
        assert(!d.machine->available() && d.machine->pull({d.link},false)==Pull::Stop);
        d.injectFrame(d.access.advertisement());
        d.radio.finishReturn();
        d.run(6);
        assert(d.machine->available() && d.ui.trace.scanAcks==1);
        d.announce();
        network(d);
    }
    {
        // Scan completion may precede hardware return. Early TX release on completion or a stale return misses this interval.
        Desktop<SoftwareRadio<>> d;
        associatedBudget(d);
        d.request[0x54]=1;
        d.radio.refuseScan();
        assert(d.scan()==Admission::Yes);
        d.step();
        assert(d.ui.trace.scanFailures==1 && d.ui.trace.scanAcks==1 && !d.access.wakeFrames);
        assert(d.machine->available() && d.machine->pull({d.link},false)==Pull::All);
#ifdef WA_EVENT_PROBE
        const auto &meter=d.worker.probes().timing.scan;
        assert(!meter.started && !meter.returned);
#ifdef WA_AWDL
        assert(!d.radio.proximity.data.step.home.since);
#endif
#endif
        d.radio.holdReturn();
        assert(d.scan()==Admission::Yes);
        d.run(3);
        assert(d.ui.trace.completed==1 && !d.access.wakeFrames);
        const auto frame=arp(d.localMac,false);
        assert(d.packets.put(d.link,frame.data(),unsigned(frame.size())));
        d.radio.stallRing();
        d.radio.finishReturn();
        d.run(3);
        assert(!d.access.outbound && !d.access.wakeFrames && d.packets.size()==1);
        d.radio.freeRing();
        d.radio.duplicateScan();
        d.run(6);
        assert(d.access.wakeFrames==1 && d.access.outbound==1 && d.ui.trace.scanAcks==2);
        network(d);
    }
    managedReturn();
    stationReceipts();
#if defined(WA_TX_BA) && defined(WA_RX_BA) && defined(WA_HT20)
    refuseLocalAgreement();
#endif
    firmwareTiming();
#ifdef WA_HE80
    localOffers();
#endif
    using Backend=SoftwareRadio<>;
    {
        struct FailedDomain : Backend {
            bool updateRegion(const Region &) override { return false; }
        };
        auto s=networkHost<FailedDomain>();
        const char jp[]={'J','P'};
        s->request([&] { assert(!s->e.setCountry(1,jp)); });
        s->tick(3);
        apple80211_country_code_data reply{};
        assert(!s->e.countryCode(&reply) && !memcmp(reply.cc,"XZ",2) && !s->countryEvents);
        s->sleep();
    }
#ifdef WA_AWDL
    managed_awdl::scenarios();
    discovery_tests::direct_speed::directContextResetSoftware<Backend>();
    discovery_tests::phone::withdrawBeforeRequest<Backend>(Offer::Busy);
    discovery_tests::phone::withdrawBeforeRequest<Backend>(Offer::Drop);
    {
        struct RxDisabled : SoftwareRadio<> {
            RxDisabled() { directOwners.rx=BlockAckPolicy::Disabled; }
        };
        struct RxDevice : SoftwareRadio<> {
            RxDevice() { directOwners.rx=BlockAckPolicy::Device; }
        };
        discovery_tests::direct_speed::directReviewBoundarySoftware<Backend,RxDisabled,RxDevice>();
    }
#endif
    sharedScenarios<Backend>();
    desktopScenarios<Backend>(network<Desktop<Backend>>);
    // Managed scan end and return are separate events. Either may be late.
    {
        Desktop<Backend> d;
        d.radio.holdScan();
        d.radio.holdReturn();
        assert(d.scan()==Admission::Yes);
        d.step();
        assert(d.ui.cancel());
        d.run(2);
        d.radio.finishScan();
        d.associate(commandFor(d.access.address));
        d.run(5);
        assert(d.ui.trace.cancelled==1 && !d.access.authRequests);
        d.radio.finishReturn();
        d.run(12);
        assert(d.access.authRequests==1 && d.ui.aid==32);
    }
    recovery<Backend>([](auto &,RecoveryPoint) {});
#ifdef WA_AWDL
    return discovery_tests::phone::result();
#endif
}
