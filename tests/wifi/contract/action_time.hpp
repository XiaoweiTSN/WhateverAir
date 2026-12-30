#pragma once
// Use only the big-endian 41 clock, the 72-byte native RX descriptor and the peer's own bytes.
// 25G332 allows buffer handoff while actionFrameReport is queued. Advance these times independently.
namespace discovery_tests {
struct ClockManager : Observer {
    IOWorkLoop *gate=nullptr;
    IO80211Controller *controller=nullptr;
    static bool monitor(void *obj,uint64_t (&values)[5],uint64_t (&bytes)[5],uint64_t (&rates)[3]) {
        auto &a=*static_cast<ClockManager *>(static_cast<Observer *>(obj));
        assert(a.gate->inGate());
        auto *primary=static_cast<IO80211InfraProtocol *>(a.controller->getPrimarySkywalkInterface());
        if (!primary || !primary->meter.available) return false;
        memcpy(values,primary->meter.packets,sizeof values);
        memcpy(bytes,primary->meter.bytes,sizeof bytes);
        rates[0]=229;
        rates[1]=390;
        rates[2]=240;
        return true;
    }
    SyncReport pending{};
    bool delay=false;
    unsigned reports=0;
    uint64_t processed=0;
    uint32_t number=0,down=0;
    uint32_t fw=0;
    int32_t lastDiff=0;
    void process() {
        assert(gate->inGate() && !windows.empty() && pending.presence);
        const auto &a=windows.back();
        const auto &r=pending;
        lastDiff=r.difference(a);
        fw=__builtin_bswap32(r.us);
        number=r.counter;
        down=r.down;
        processed=timer/1000;
        ++reports;
        pending={};
    }
    static bool deliver(void *object,const uint8_t *p,size_t n,const ActionMetadata &meta) {
        auto &m=*static_cast<ClockManager *>(static_cast<Observer *>(object));
        const auto before=m.heard.size();
        if (!Observer::action(&m,p,n,meta)) return false;
        if (before==m.heard.size()) return true;
        assert(!m.pending.presence);
        m.pending=SyncReport::parse(m.heard.back(),meta);
        if (!m.delay) m.process();
        return true;
    }
    static void readback(void *object,MacAddress peer,PeerClock &out) {
        auto &m=*static_cast<ClockManager *>(static_cast<Observer *>(object));
        assert(m.gate->inGate() && peer==m.other && !m.windows.empty());
        out.number=m.windows.back().number;
        out.start=m.windows.back().start;
        out.flags=PeerClock::Manager;
        // Create peers solely from received announcements, without 143 or association.
        if (m.reports) {
            out.flags|=PeerClock::Found;
            out.raw=m.fw;
            out.diff=m.lastDiff;
            out.sync=m.processed;
            out.counter=m.number;
            out.down=m.down;
        }
    }
};

template<class Backend> void actionTimestamps() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    ClockManager m;
    m.gate=&s.controller.queue;
    for (unsigned i=0;i<16;++i) m.slot(i,6);
    m.install(s);
    s.e.direct.sink.action=ClockManager::deliver;
    s.e.direct.sink.clock=ClockManager::readback;
    m.activate(s);
    s.tick(4);
    assert(!m.windows.empty());
    auto frame=m.neighbour(m.localTree.counter(timer/1000));
    // The old build has zeroes at +0x30. Verify this layout independently on the same simulator.
    s.request([&] {
        ActionMetadata legacy(frame.data(),6,-46,0);
        legacy.words[12]=0; // Use fixed legacy inputs independent of the new encoder.
        assert(ClockManager::deliver(&m,frame.data(),frame.size(),legacy));
        assert(m.reports==1 && m.fw==0);
    });
    timer+=5000000;
    const uint32_t anchor=uint32_t(timer/1000);
    s.injectTimed(frame,6);
    s.tick();
    assert(m.reports==2 && __builtin_bswap32(m.fw)==anchor);
    timer+=6103000;
    const auto received=timer/1000;
    const uint32_t arrival=uint32_t(received);
    // RX time excludes queue delay. Give the two air timestamps distinct nonzero values.
    frame[32]=117;
    frame[36]=16;
    frame[44]=54; // After about 6 TU, 229 must distinguish two announcements by countdown within one window.
    m.delay=true;
    s.injectTimed(frame,6);
    timer+=2617000;
    s.tick();
    assert(m.reports==2 && m.pending.us==arrival);
    const auto start=m.windows.back().start;
    const auto previous=m.fw;
    s.request([&] { m.process(); });
    assert(__builtin_bswap32(m.fw)==arrival);
    const uint32_t local=start-3500+65536;
    const uint32_t remote=arrival-101+54*1024;
    assert(m.lastDiff==int32_t(local>remote ? local-remote : remote-local));
    timer+=120000000;
    s.tick(4);
    m.elect(s,1,m.fw);
    s.tick(3);
    s.e.observe();
    const auto report=readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    const auto &log=report.stamps;
    assert(log.posts==2 && log.reads>=3 && log.masters==1);
    const auto &p=log.post[1];
    assert(p.received==received && p.meta==arrival && p.arrived>=p.received+2617 && p.source>=RxMoment::Mapped);
    assert(p.before==previous && p.issued==117 && p.transmitted==16 && p.start==start);
    bool late=false,stale=false;
    for (unsigned i=0;i<log.reads;++i) {
        const auto &r=log.read[i];
        if (r.peer!=p.peer || r.session!=p.session || r.after!=2) continue;
        if (r.raw==previous) stale=true;
        if (r.raw==m.fw && r.diff==m.lastDiff && r.sync==m.processed &&
            r.counter==p.counter && r.down==p.down) late=true;
    }
    assert(stale && late && log.master[0].peer==p.peer && log.master[0].stamp==arrival && log.master[0].selected);
    m.delay=false;
    timer+=5000000;
    const auto at=uint32_t(timer/1000);
    s.injectAt(m.neighbour(),6);
    s.tick();
    assert(m.reports==4 && __builtin_bswap32(m.fw)==at);
    s.e.observe();
    auto fallback=readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    assert(fallback.stamps.posts==3 && fallback.stamps.post[2].source==RxMoment::Arrival);
    s.sleep();
}

// One system consumes both inputs. Between handoff and processing, interleave traffic,
// schedule retries and monitor outages. Use manager callbacks for time and BSD/AP delivery for traffic.
template<class Backend> void combinedMonitor() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    ClockManager m;
    m.gate=&s.controller.queue;
    m.controller=&s.controller;
    m.install(s,true);
    auto &sink=s.e.direct.sink;
    sink.action=ClockManager::deliver;
    sink.clock=ClockManager::readback;
    sink.monitor=ClockManager::monitor;
    for (unsigned i=0;i<16;++i) m.slot(i,161);
    auto plan=[&]{ s.request([&]{ assert(!s.e.directRequest(true,129,m.sequence)); }); };
    auto observe=[&] {
        timer+=120000000;
        s.announce();
        s.tick(6);
        s.e.observe();
        return readProbe<MonitorTrace>(s.owner.monitorReport,s.owner.discovery[1]);
    };
    plan();
    m.activate(s);
    s.tick(4);
    const auto before=observe();
    assert(before.available && !m.windows.empty() && !before.stamps.posts);
    const auto stamp=uint32_t(timer/1000);
    m.delay=true;
    s.injectTimed(m.neighbour(40),161);
    s.tick();
    assert(!m.reports && m.pending.us==stamp);
    const auto up=echo(s.net.cached.bytes,false),down=arp(s.net.cached.bytes,true);
    s.transmit(up);
    s.receive(down);
    plan();
    s.request([&]{ m.process(); });
    m.elect(s,1,m.fw);
    const auto both=observe();
    assert(both.version==6 && both.available && both.schedule.accepted==before.schedule.accepted+1);
    assert(!both.schedule.options && both.schedule.encoding==1 && both.schedule.flags[15]==16);
    assert(both.stamps.posts==1 && both.stamps.post[0].meta==stamp && both.stamps.masters==1);
    const auto &master=both.stamps.master[0];
    assert(master.selected && master.stamp==stamp && master.peer && master.peer==both.stamps.post[0].peer);
    bool read=false;
    for (unsigned i=0;i<both.stamps.reads && i<96;++i)
        read|=both.stamps.read[i].raw==m.fw && both.stamps.read[i].sync==m.processed;
    assert(read && __builtin_bswap32(m.fw)==stamp);
    for (unsigned i=0;i<5;++i) {
        const auto bytes=i==0 ? up.size() : i==4 ? down.size() : 0;
        assert(both.packets[i]==before.packets[i]+(bytes!=0) && both.bytes[i]==before.bytes[i]+bytes);
        assert(both.infra.eligible.bytes[i]==before.infra.eligible.bytes[i]+bytes &&
               both.infra.submitted.bytes[i]==before.infra.submitted.bytes[i]+bytes);
    }
    s.infra.meter.available=false;
    m.delay=false;
    const auto next=uint32_t(timer/1000);
    s.injectTimed(m.neighbour(44),161);
    s.tick(2);
    const auto unavailable=observe();
    assert(!unavailable.available && !unavailable.bytes[0] && unavailable.stamps.posts==2 &&
           unavailable.stamps.post[1].meta==next && __builtin_bswap32(m.fw)==next);
    s.sleep();
}
}
