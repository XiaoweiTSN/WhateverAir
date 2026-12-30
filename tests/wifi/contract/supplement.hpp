#pragma once
#include "network_task.hpp"

namespace {
// Share scan address across 5 GHz and 2.4 GHz slices. System observes STA address via BSD and AP only.
template<class Backend> void scanIdentity() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
    auto &ap=s.access;
    auto &heard=ap.probeSources;
    const auto factory=s.cached;
    assert(factory.valid());
    const MacAddress network{{2,14,1,1,6,1}};
    auto scan=[&](bool refresh,bool passive=false) {
        const auto before=s.scanStatus.size();
        heard.clear();
        apple80211ScanRequest req{};
        assert(s.wcl.makeScan(req,{1,6,161},passive ? 2 : 1,linkUp));
        req.data[4]=refresh;
        s.request([&] { assert(!s.e.scan(&req)); });
        for (unsigned i=0;i<1000 && before==s.scanStatus.size();++i) s.tick();
        assert(before+1==s.scanStatus.size() && !s.scanStatus.back());
        if (passive) { assert(heard.empty()); return MacAddress{}; }
        assert(heard.size()==3);
        bool one=false,six=false,high=false;
        for (const auto &h:heard) {
            one|=h.channel==1; six|=h.channel==6; high|=h.channel==161;
            assert(h.from==heard.front().from && h.from.valid());
        }
        assert(one && six && high);
        return heard.front().from;
    };
    const auto first=scan(true);
    assert((first.bytes[0]&3)==2 && !(first==factory));
    assert(scan(false)==first);
    auto blob=commandFor(ap.address);
    s.request([&] { assert(!s.requestJoin(blob,network.bytes)); });
    s.tick(24); s.announce(); s.tick();
    assert(linkUp && s.net.cached==network && ap.station==network);
    s.exercise();
    const auto completed=s.e.linkDone.read().calls;
    const auto connected=scan(false);
    assert(!(connected==first) && !(connected==network) && !(connected==factory));
    const auto next=scan(true);
    assert(!(next==connected));
    assert((next.bytes[0]&3)==2 && !(next==factory) && !(next==first) && !(next==network));
    scan(true,true);
    assert(scan(false)==next);
    assert(ap.station==network && s.net.cached==network && s.cached==factory && linkUp);
    s.transmit(echo(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==echo(network.bytes,true) && s.e.linkDone.read().calls==completed);
    uint32_t p[7]={1};
    auto configure=[&](unsigned on) {
        p[1]=on;
        s.request([&] { assert(!s.e.setScanPrivacy(p,sizeof p)); });
    };
    configure(0);
    assert(scan(true)==network && s.cached==factory);
    configure(1);
    const auto changed=scan(false);
    assert(changed.valid() && !(changed==next) && !(changed==network) && !(changed==factory));
    p[4]=123;
    p[1]=0;
    s.request([&] {
        assert(s.e.setScanPrivacy(p,27)==kIOReturnBadArgument);
        assert(s.e.setScanPrivacy(p,28)==kIOReturnUnsupported);
    });
    assert(scan(false)==changed);
    s.sleep(); s.wake();
    const auto restored=scan(false);
    assert(restored.valid() && !(restored==changed) && !(restored==factory));
    // No candidates after startup. Direct join needs an internal scan. Only the association address can authenticate.
    s.sleep(); s.wake();
    heard.clear();
    s.request([&] { assert(!s.joinFromCache(blob)); });
    s.tick(24); s.announce(); s.tick();
    assert(!heard.empty());
    assert(linkUp && ap.station==factory && s.net.cached==factory);
    for (const auto &p:heard)
        assert(p.from==heard.front().from && (p.from.bytes[0]&3)==2 && !(p.from==factory));
    s.exercise();
    s.sleep();
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v[53]==1 && v[54]==1 && v[55]==8);
#endif
}

// 25G332 request 85 stores element ID and payload from +20, omitting the on-air length byte.
// Verify actual probe and association elements separately at the AP.
template<class Backend> void advertisedElements() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
    auto &ap=s.access;
    auto change=[&](unsigned flags,unsigned add,unsigned signature,Bytes item,
                    unsigned n=2068,unsigned forced=0) {
        Bytes raw(2069);
        uint8_t *p=raw.data()+1;
        const uint32_t words[]={1,flags,add,signature,forced ? forced : uint32_t(item.size())};
        memcpy(p,words,sizeof words);
        assert(item.size()<=2048);
        memcpy(p+20,item.data(),item.size());
        IOReturn status=kIOReturnError;
        s.request([&] { status=s.e.changeElement(p,n); });
        return status;
    };
    const Bytes both{221,0x12,0x34,0x56,1,3,5}, probe{221,0x12,0x34,0x56,2,4};
    const Bytes assoc{221,0x12,0x34,0x56,1,7};
    auto scan=[&](Bytes expected) {
        const auto before=s.scanStatus.size(), seen=size_t(ap.probesSeen);
        s.requestScan({161});
        for (unsigned i=0;i<1000 && before==s.scanStatus.size();++i) s.tick();
        assert(s.scanStatus.size()==before+1 && !s.scanStatus.back());
        assert(ap.probesSeen>seen && ap.probeElements==expected);
    };
    assert(!change(5,1,5,both));
    assert(!change(1,1,5,probe));
    assert(!change(4,1,5,assoc));
    assert(!change(4,1,5,assoc));
    assert(change(5,1,5,both,2067)==kIOReturnBadArgument);
    assert(change(4,1,8,both)==kIOReturnBadArgument);
    assert(change(5,1,0,both)==kIOReturnBadArgument);
    assert(change(1,1,5,both,2068,2049)==kIOReturnBadArgument);
    assert(change(1,1,5,both,2068,257)==kIOReturnBadArgument);
    assert(change(2,1,5,both)==kIOReturnUnsupported);
    assert(change(4,1,1,{48,1,0})==kIOReturnUnsupported);
    assert(change(4,1,1,{68,1,0})==kIOReturnUnsupported);
    assert(change(4,1,5,{221,0,80,242,2,0,1,0})==kIOReturnUnsupported);
    assert(change(4,1,5,{221,0,80,242,1,1,0})==kIOReturnUnsupported);
    scan({221,6,0x12,0x34,0x56,1,3,5,221,5,0x12,0x34,0x56,2,4});
    // Snapshot on acceptance. A later delete cannot change this async join or leak old state into the next.
    const auto command=commandFor(ap.address);
    s.request([&] { assert(!s.requestJoin(command)); });
    assert(!change(5,0,5,{221,0x12,0x34,0x56,1}));
    s.tick(16);
    assert(ap.joins==1 && ap.associationElements==Bytes({221,5,0x12,0x34,0x56,1,7}));
    s.announce(); s.tick(4);
    assert(linkUp);
    scan({221,5,0x12,0x34,0x56,2,4});
    assert(!change(1,0,1,{221}));
    scan({});
    s.request([&] { assert(!s.e.leave(false)); });
    s.tick(12);
    s.connect();
    assert(ap.joins==2 && ap.associationElements.empty());
    // Two maximum elements need 514 B. Updating both frames with insufficient probe space preserves both originals.
    Bytes huge(256,0x67),onAir;
    huge[0]=221;
    for (unsigned i=0;i<2;++i) {
        huge[4]=uint8_t(i);
        assert(!change(1,1,5,huge));
        onAir.insert(onAir.end(),{221,255});
        onAir.insert(onAir.end(),huge.begin()+1,huge.end());
    }
    huge[4]=2;
    assert(change(5,1,5,huge)==kIOReturnNoResources);
    scan(onAir);
    s.request([&] { assert(!s.e.leave(false)); });
    s.tick(12);
    s.connect();
    assert(ap.joins==3 && ap.associationElements.empty());
    assert(!change(1,0,1,{221}));
    assert(!change(5,1,5,both));
    s.sleep(); s.wake();
    scan({});
    s.connect();
    assert(ap.joins==4 && ap.associationElements.empty());
    s.sleep();
#ifdef WA_EVENT_PROBE
    const auto &v=s.owner.policies;
    assert(v[51]==10 && v[52]==11); // Five format errors, five unsupported and one capacity failure.
#endif
}

// 25G332 AutoJoin active scans set just band and 20 MHz (0x12), omitting ACTIVE (0x80).
// Both backends must probe and receive 0x50 without 0x80. DFS (0x100) or passive mode only listens.
template<class Backend> void autoJoinActiveScan() {
    auto host=networkHost<Backend>(false,true);
    auto &s=*host;
    auto &ap=s.access;
    WirelessAp low;
    low.address=router;
    low.channel=36;
    ap.probeOnly=true;
    ap.neighbour=&low;
    auto run=[&](uint8_t mode,uint16_t flags161,uint16_t flags36) {
        apple80211ScanRequest req{};
        auto *p=req.data;
        p[4]=1;
        p[8]=110;
        p[0x40]=mode;
        p[0x48]=40;
        p[0x4c]=110;
        p[0x50]=45;
        p[0x54]=2;
        const struct { uint8_t ch; uint16_t flags; } list[2]={{161,flags161},{36,flags36}};
        for (unsigned i=0;i<2;++i) {
            auto *e=p+0x58+12*i;
            e[0]=1;
            e[4]=list[i].ch;
            e[8]=uint8_t(list[i].flags);
            e[9]=uint8_t(list[i].flags>>8);
        }
        WirelessAp::ObservedScan seen{};
        ap.observed=&seen;
        ap.probeSources.clear();
        const auto done=s.scanStatus.size();
        const auto from=s.beacons.size();
        s.request([&] { assert(!s.e.scan(&req)); });
        for (unsigned i=0;i<1000 && done==s.scanStatus.size();++i) s.tick();
        ap.observed=nullptr;
        assert(done+1==s.scanStatus.size() && !s.scanStatus.back());
        bool saw161=false,saw36=false;
        for (size_t i=from;i<s.beacons.size();++i) {
            const auto &bss=s.beacons[i];
            if (bss.size()>=0x44 && bss[0x27]==161 && !memcmp(bss.data()+0x29,ap.address,6)) saw161=true;
            if (bss.size()>=0x44 && bss[0x27]==36 && !memcmp(bss.data()+0x29,router,6)) saw36=true;
        }
        return std::tuple{seen,saw161,saw36};
    };
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto aliases0=s.owner.policies[55];
    const auto beacons0=s.owner.slices[31], probes0=s.owner.slices[32];
#endif
    // 1. Two-channel AutoJoin without 0x80 actively discovers 36 and 161.
    const auto [activeSeen,active161,active36]=run(1,0x12,0x12);
    assert(activeSeen.mode[161]==2 && activeSeen.mode[36]==2 && active161 && active36);
    assert(ap.probeSources.size()==2);
    for (const auto &pr:ap.probeSources)
        assert((pr.from.bytes[0]&3)==2 && !(pr.from==s.cached));
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto beacons1=s.owner.slices[31];
    assert(s.owner.policies[55]==aliases0+1);
    assert(beacons1>beacons0 && s.owner.slices[32]==probes0+1);
#endif
    // 2. Explicit DFS (0x100) makes 161 passive. No probe or discovery of a probeOnly AP.
    const auto [dfsSeen,dfs161,dfs36]=run(1,0x112,0x12);
    assert(dfsSeen.mode[161]==1 && dfsSeen.mode[36]==2 && !dfs161 && dfs36);
    assert(ap.probeSources.size()==1 && ap.probeSources.front().channel==36);
#ifdef WA_EVENT_PROBE
    s.e.observe();
    const auto beacons2=s.owner.slices[31];
    assert(s.owner.policies[55]==aliases0+2);
    assert(beacons2>beacons1 && s.owner.slices[32]==probes0+1);
#endif
    // 3. Request-wide mode 2 disables probes on both channels without allocating a probe address.
    const auto [passiveSeen,passive161,passive36]=run(2,0x12,0x12);
    assert(passiveSeen.mode[161]==1 && passiveSeen.mode[36]==1 && !passive161 && passive36);
    assert(ap.probeSources.empty());
#ifdef WA_EVENT_PROBE
    s.e.observe();
    assert(s.owner.policies[55]==aliases0+2);
    assert(s.owner.slices[31]>beacons2 && s.owner.slices[32]==probes0+1);
#endif
    ap.neighbour=nullptr;
    s.sleep();
}
}
