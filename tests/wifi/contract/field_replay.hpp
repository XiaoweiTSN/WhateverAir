#pragma once
#include "awdl_replay.hpp"
#include "iphone_replay.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace discovery_tests::field {
// Historical us values. Use command times and programmed channel only to cross-check grouping.
struct Receipt {
    unsigned submit,free,status,attempts;
    unsigned elapsed() const { return free-submit; }
};
struct Span {
    unsigned slot,ch,logical;
    int programmed;
    unsigned reuse,rlm,remove,submitted,posted,drain,empty,restored,targetRx,homeRx;
};
struct Visit {
    Span span;
    const Receipt *tx;
    unsigned count;
    const Receipt &last() const { return tx[count-1]; }
};
template<size_t N> constexpr Visit visit(Span span,const Receipt (&rows)[N]) {
    return {span,rows,N};
}
struct ScanTimes { unsigned start1,end1,start2,end2,sample,next; };
#include "../protocols/awdl/replay/field/air.inc"

// Check event order independently. Neither historical latency nor policy settings constrain other backends.
inline void historical() {
#ifdef WA_EVENT_PROBE
    // A gated observer may see old sync first and this announcement next. Keep the snapshots separate.
    {
        using T=wa::tahoe::SequenceTrace;
        T::Record row{};
        row.previousSync=100;
        row.previousRaw=0x64000000;
        row.flags=T::Inspect|T::Fresh;
        row.received=200;
        row.submit=208;
        row.counter=4;
        row.down=8;
        PeerReading reading{};
        PeerClock stamp{};
        stamp.flags=PeerClock::Found|PeerClock::Manager;
        stamp.raw=0x64000000;
        stamp.sync=100;
        wa::tahoe::SequenceWatch::observe(row,stamp,reading,210,false);
        assert((row.flags&T::Previous) && !(row.flags&T::Paired));
        stamp.raw=0xc8000000;
        stamp.sync=214;
        stamp.counter=4;
        stamp.down=8;
        assert(!wa::tahoe::SequenceWatch::ready(row,stamp,210));
        assert(wa::tahoe::SequenceWatch::ready(row,stamp,230));
        ++stamp.down;
        assert(!wa::tahoe::SequenceWatch::ready(row,stamp,230));
        --stamp.down;
        wa::tahoe::SequenceWatch::observe(row,stamp,reading,230,true);
        assert(!(row.flags&T::Previous) && (row.flags&T::Paired) && (row.flags&T::Deferred));
        assert(!wa::tahoe::SequenceWatch::ready(row,stamp,240));
    }
#endif
    for (auto v:{b_938,b_1074,prime_718,prime_2373,prime_2190,prime_2191,prime_2193,prime_2273,
                 c3_390,c3_531,c3_556,c3_1588,c3_1600,c3_2269}) {
        auto t=v.span;
        assert(t.submitted<t.posted && t.posted<=t.drain && t.drain<=t.empty && t.empty<t.restored);
        unsigned latest=0;
        for (unsigned i=0;i<v.count;++i) {
            const auto &r=v.tx[i];
            assert(r.attempts && t.submitted<=r.submit && r.submit<t.drain && r.submit<r.free);
            latest=std::max(latest,r.free);
        }
        assert(latest<=t.empty && (!t.reuse || (!t.rlm && !t.remove)));
        if (t.empty>t.drain) assert(t.empty-latest<100);
    }
    for (auto v:{b_938,b_1074}) {
        assert(v.span.slot==2 && v.span.programmed<0 && v.span.rlm && !v.span.targetRx);
        assert(v.last().elapsed()>40000);
    }
    assert(b_938.span.homeRx && b_938.last().status && !b_1074.last().status);
    for (auto v:{prime_718,prime_2373,c3_390}) {
        assert(v.span.logical==161 && v.span.programmed==161 && v.span.ch==149 && v.span.reuse);
        assert(!v.span.homeRx && !v.last().status && v.last().elapsed()<40000);
    }
    assert(c3_390.span.targetRx && prime_718.span.targetRx);
    for (auto v:{prime_2190,prime_2191,prime_2193}) {
        assert(prime_2190Cached[v.span.slot]==v.span.ch && prime_2190Live[v.span.slot]!=v.span.ch);
        assert(!v.span.rlm && !v.span.homeRx && v.last().elapsed()>100000);
    }
    assert(!prime_2190.last().status && prime_2191.last().status && prime_2193.last().status);
    // Counterexamples in both directions. Failure can be fast and a long drain can succeed.
    assert(c3_1588.tx[1].status && c3_1588.tx[1].elapsed()<40000);
    for (unsigned i=0;i<c3_2269.count;++i) assert(!c3_2269.tx[i].status);
    assert(c3_2269.last().elapsed()>100000 && c3_2269.span.targetRx);
    assert(c3_1600.span.programmed==161 && c3_2269.span.programmed==149);
    assert(c3_1600.span.remove>c3_2269.span.remove && c3_1600.last().status);
    assert(c3_531.span.logical!=unsigned(c3_531.span.programmed));
}

template<class S,class F> void until(S &s,F done) {
    const auto start=timer;
    for (unsigned i=0;!done();++i) {
        assert(i<6000 && timer-start<3500000000ULL);
        s.tick();
    }
}
inline unsigned slot(const Skywalk &a) {
    assert(a.open);
    return (a.windows.back().number/4)%16;
}
template<class S> void cache(S &s,Skywalk &a,const uint8_t (&slots)[16]) {
    a.advertise(s,true,slots);
    Skywalk::Packet first{a.ethernet(true)};
    s.request([&]{ assert(a.createFlow(first)); });
    until(s,[&]{ return a.cached; });
    assert(!a.waiting && !memcmp(a.current.requested,slots,16));
}

// Synthetic IPv6 flow labels correlate packets without changing ICMPv6 checksums or driver tokens.
// Sample only after callbacks or worker returns. Never drive dequeue, firmware completion or channel expectations from observations.
struct Trail {
    Skywalk::Packet packet;
    uint8_t id;
    uint64_t token=0,lifetime=0,seenOnAir=0;
    unsigned enqueued=0,emitted=16,window=0;
    explicit Trail(Skywalk &a,unsigned number) : packet{a.ethernet(true)},id(uint8_t(number)) {
        assert(number && number==id);
        packet.bytes[17]=id;
    }
    void observe(const Endpoint &e,DirectState phase) {
        unsigned found=0;
        for (const auto &v:e.port->radio.proximity.data.outgoing.items) {
            if (v.state()==DirectState::Free || v.kind!=DirectKind::Data ||
                v.size<DirectPacket::header+4 || v.bytes[DirectPacket::header+3]!=id) continue;
            assert(v.state()==phase && v.token && v.lifetime);
            if (!token) { token=v.token; lifetime=v.lifetime; }
            assert(v.token==token && v.lifetime==lifetime);
            ++found;
        }
        assert(found==(phase==DirectState::Free ? 0u : 1u));
    }
    template<class S> bool take(S &s,Skywalk &a) {
        bool accepted=false;
        s.request([&]{ accepted=a.pullCurrent(&packet); });
        assert(packet.submitted==accepted && bool(packet.queuedAt)==accepted);
        if (accepted) {
            enqueued=slot(a);
            window=a.windows.back().number;
            observe(s.e,DirectState::Staged);
        }
        return accepted;
    }
    template<class AirFrame> void submitted(const Skywalk &a,const AirFrame &frame) {
        assert(!frame.bytes.empty() && (frame.bytes[0]==0x08 || frame.bytes[0]==0x88));
        const unsigned hdr=frame.bytes[0]==0x88 ? 42u : 40u;
        assert(frame.bytes.size()==packet.bytes.size()+hdr-14 && frame.bytes[hdr+3]==id);
        assert(frame.channel==a.windows.back().channel && emitted==16);
        emitted=slot(a);
        seenOnAir=mach_absolute_time();
        observe(a.e,DirectState::Sent);
    }
    void returned(const Skywalk &a,bool success) {
        assert(packet.disposed && packet.completed && packet.success==success && emitted<16);
        assert(packet.queuedAt<=seenOnAir && seenOnAir<=packet.completedAt && packet.completedAt<=packet.disposedAt);
        observe(a.e,DirectState::Free);
    }
};

// After valid handoff, rejecting the next 41 delays delivery until another real opening even on the same channel.
template<class Backend> void refusedWindow() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    a.setup(s,false,false);
    cache(s,a,{6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6});
    assert(a.open && a.current.shares(a.windows.back()));
    const auto first=a.windows.back().number;
    const auto starts=a.received41.size();
    auto &air=s.access.directFrames;
    Trail item(a,91);
    s.holdDirect();
    assert(item.take(s,a));
    a.refuse=true;
    timer+=65536000;
    s.tick(4);
    assert(a.lost==1 && !a.open && a.received41.size()==starts && a.received43.size()==starts);
    assert(air.empty() && !item.packet.disposed);
    until(s,[&]{ assert(air.empty()); return a.open; });
    // Only old backlog remains. After 41, require no enqueue, interrupt or millisecond timer.
    assert(task.deadline && task.deadline<=timer);
    until(s,[&]{ return !air.empty(); });
    assert(a.open && a.windows.back().number==first+8 && a.received41.size()==starts+1);
    assert(a.received43.size()==starts && air.size()==1);
    item.submitted(a,air.back());
    s.completeDirect(true);
    s.releaseDirect();
    until(s,[&]{ return item.packet.disposed; });
    item.returned(a,true);
    s.sleep();
}

// Isolate slot 2 -> 3 on one 149 residence. The system submits a batch in slot 2.
// Delay completions past the boundary. Check peer overlap solely via air and received 41s.
struct Overlap {
    unsigned first,queued,acked,outside=0,conflictMask=0;
    bool allShared() const { return queued && !outside; }
};
enum class Route { Solo, Linked, Delayed };
template<class Backend> Overlap acrossSlot(bool changed,Route route) {
    const bool linked=route!=Route::Solo;
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    if (linked) s.connect();
    a.setup(s,linked,false);
#ifdef WA_EVENT_PROBE
    // Read the system's schedule learned in action callbacks. Report cache misses without driver lookup.
    s.e.direct.sink.lookup=[](void *ctx,MacAddress mac,PeerReading &r) {
        auto &m=*static_cast<Skywalk *>(ctx);
        assert(m.watch->inGate());
        if (!m.current.matches(mac.bytes)) return;
        if (!m.cached) { r.status=PeerReading::Uncached; return; }
        r.status=PeerReading::Valid;
        r.count=16;
        for (unsigned i=0;i<16;++i) r.slots[i]=m.current.slots[6+2*i];
    };
    s.e.direct.sink.clock=[](void *ctx,MacAddress mac,PeerClock &r) {
        auto &m=*static_cast<Skywalk *>(ctx);
        assert(m.watch->inGate());
        if (!m.current.matches(mac.bytes) || !m.current.measured) return;
        r.flags=PeerClock::Found|PeerClock::Manager;
        r.raw=m.current.fw;
        r.sync=m.current.processed;
        r.counter=m.current.counter;
        r.down=m.current.down;
    };
#endif
    cache(s,a,prime_2190Cached);
    const auto &live=changed ? prime_2190Live : prime_2190Cached;
    a.advertise(s,true,live,a.mine);
    assert(a.asking==1 && !memcmp(a.current.requested,prime_2190Cached,16));
    // Start with contact only on 6, then restore the data schedule to check cross-window completions.
    if (linked) appleSlots(s,a,{0,0,0,0,0,0,0,0,6});
    else appleSlots(s,a,dataPlan);
    auto &air=s.access.directFrames;
    const unsigned start=linked ? 8 : 2;
    until(s,[&]{ return a.open && slot(a)==start && a.windows.back().channel==dataPlan[start]; });
    // Infer TX credits from on-air backpressure independently of driver or backend parameters.
    std::vector<Trail> batch;
    const unsigned count=linked ? 6 : 24;
    batch.reserve(count);
    s.holdDirect();
    for (unsigned i=1;i<=count;++i) {
        batch.emplace_back(a,i);
        assert(batch.back().take(s,a));
    }
    until(s,[&]{ return !air.empty(); });
    const auto onAir=timer/1000;
    s.tick(3);
    const auto inFlight=unsigned(air.size());
    assert(inFlight && inFlight<batch.size() && slot(a)==start && s.heldDirectCount()==inFlight);
    for (unsigned i=0;i<inFlight;++i) batch[i].submitted(a,air[i]);
    for (unsigned i=inFlight;i<batch.size();++i) batch[i].observe(s.e,DirectState::Queued);
    if (linked) {
        // Associated visit ends in slot 8. The AP sees PM1 and cannot report wake before batch completion.
        until(s,[&]{ return !a.open; });
        assert(s.access.asleep);
        if (route==Route::Delayed) {
            // Vary only batch return time using the measured last successful ACK delay in slot 8.
            const auto wakes=s.access.wakeFrames;
            until(s,[&]{
                assert(s.access.asleep && s.access.wakeFrames==wakes && !a.open);
                return timer/1000>=onAir+c3_2269.last().elapsed();
            });
        }
    } else {
        until(s,[&]{ return a.open && slot(a)==3; });
        assert(a.windows.back().channel==149);
    }
    assert(air.size()==inFlight && !a.returned);
    if (changed && !linked) {
        Trail fresh(a,99);
        assert(!fresh.take(s,a) && !fresh.packet.submitted && a.logged==batch.size());
    }
    // Completions in a new window still belong to the original transmission window.
    for (unsigned i=0;i<inFlight;++i) s.completeDirect(true);
    if (linked) appleSlots(s,a,dataPlan);
    Overlap seen{inFlight,count-inFlight,inFlight};
    unsigned received=inFlight;
    until(s,[&]{
        while (received<air.size()) {
            assert(received<batch.size());
            auto &item=batch[received];
            item.submitted(a,air[received]);
            assert(item.enqueued==start && item.window!=a.windows.back().number);
            const bool listening=live[slot(a)]==air[received].channel;
            if (listening) ++seen.acked;
            else {
                ++seen.outside;
                seen.conflictMask|=1u<<item.emitted;
            }
            s.completeDirect(listening);
            ++received;
        }
        return a.returned==batch.size();
    });
    s.releaseDirect();
    assert(air.size()==batch.size() && a.reports.size()==batch.size());
    assert(std::count(a.reports.begin(),a.reports.end(),1u)==seen.acked);
    for (auto &v:batch) {
        assert(v.emitted<16);
        v.returned(a,live[v.emitted]==dataPlan[v.emitted]);
    }
    assert(a.logged==a.returned && a.asking==1);
#ifdef WA_EVENT_PROBE
    // Use only Skywalk completions and air observations as expectations. Compare exported records to them.
    s.e.observe();
    const auto &trace=s.e.port->radio.proximity.data.step.log;
    using Seq=wa::tahoe::SequenceTrace;
    const auto &log=s.io.sequences.log;
    assert(s.owner.stepReport.size()==sizeof trace && !memcmp(s.owner.stepReport.data(),&trace,sizeof trace));
    assert(s.owner.sequenceReport.size()==sizeof log && !memcmp(s.owner.sequenceReport.data(),&log,sizeof log));
    assert(log.count==a.heard.size() && log.count>=2 && !trace.lostPost);
    const auto &v=log.row[log.count-1];
    assert(log.cache.count==2 && log.cache.row[0].kind==wa::tahoe::CacheEdges::Add &&
           log.cache.row[1].kind==wa::tahoe::CacheEdges::Posted);
    assert(log.cache.row[0].priorSample==log.row[0].sample && log.cache.row[0].priorPeer==v.peer &&
           log.cache.row[0].lifetime==v.lifetime && log.cache.row[1].key==v.key);
    assert(!log.row[0].lifetime && v.previousSample==log.row[0].sample && (v.flags&Seq::BeforeCache));
    assert((v.flags&Seq::Paired) && (v.flags&Seq::Inspect) && v.wire.count==16 && v.wire.state==1);
    assert(!memcmp(v.wire.channel,live,16) && !memcmp(v.after,live,16) && !memcmp(v.before,prime_2190Cached,16));
    assert(trace.packets>=count && trace.packets<=wa::StepTrace::packetCount);
    unsigned posted=0,acks=0,outside=0;
    for (unsigned i=trace.packets-count;i<trace.packets;++i) {
        const auto &row=trace.packet[i];
        assert(row.id && row.submit>=row.pull && row.complete>=row.submit &&
               row.deliver>=row.complete && row.post>=row.deliver);
        assert(row.boot && row.lifetime && row.sample && row.pullSlot && row.sendSlot);
        assert(row.pullSample==v.sample && row.pullKey==v.key && (row.pullFlags&31)==31);
        for (unsigned j=trace.packets-count;j<i;++j) assert(trace.packet[j].id!=row.id);
        ++posted;
        acks+=(row.flags&wa::StepTrace::Ack)!=0;
        assert((row.flags&wa::StepTrace::Known) && (row.flags&wa::StepTrace::Wire));
        if (!changed) assert(row.flags&wa::StepTrace::Cached);
        assert(row.flags&wa::StepTrace::After41);
        assert((row.flags&wa::StepTrace::Logged) && (row.flags&wa::StepTrace::Reported));
        assert(row.sample==v.sample && row.lifetime==v.lifetime);
        outside+=!(row.flags&wa::StepTrace::Wire);
    }
    assert(posted==a.returned && acks==seen.acked && outside==seen.outside);
#endif
    if (linked) {
        until(s,[&]{ return !s.access.asleep; });
        assert(s.access.dozeFrames==s.access.wakeFrames && linkUp);
    }
    s.sleep();
    return seen;
}

// Test stale schedules both ways. Associated mode may miss windows. Verify Apple dequeue separately when standalone.
// Try only on actual 41. A new announcement does not imply macOS has reissued 143.
template<class Backend> void liveSlots(bool wideSnapshot,bool sameRoot=true) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    a.setup(s,false,false);
    cache(s,a,wideSnapshot ? c3_1600Live : c3_1600Cached);
    a.advertise(s,true,prime_2190Live);
    appleSlots(s,a,dataPlan);
    auto &air=s.access.directFrames;
    Trail packet(a,33);
    for (auto index:{0u,3u,11u}) {
        until(s,[&]{ return a.open && slot(a)==index && a.windows.back().channel==149; });
        assert(a.current.requested[index]==149 && !packet.take(s,a));
    }
    assert(air.empty() && !a.logged);
    until(s,[&]{ return a.open && slot(a)==2; });
    s.holdDirect();
    assert(packet.take(s,a));
    until(s,[&]{ return air.size()==1; });
    packet.submitted(a,air.front());
    assert(prime_2190Live[packet.emitted]==air.front().channel);
    s.completeDirect(true);
    until(s,[&]{ return packet.packet.disposed; });
    packet.returned(a,true);
    assert(air.size()==1 && air.back().channel==149 && a.reports==std::vector<unsigned>{1});
    // The same peer now advertises new 149 windows in slots 4, 5, 12 and 13.
    a.expectedChannel=149;
    a.advertise(s,true,c3_1600Live,sameRoot ? a.mine : a.other);
    // Changing the template preserves the observed schedule for comparison without changing Apple's 143 admission.
    s.request([&]{ a.syncTemplate(s); });
    until(s,[&]{ return a.open && slot(a)==4; });
    Trail added(a,34);
    assert(a.current.requested[4]==(wideSnapshot ? 149 : 0) && added.take(s,a) && a.asking==1);
    // With different roots only cached slots apply. Make 6 the only next overlap to exclude deferral to 149.
    if (!wideSnapshot && !sameRoot) appleSlots(s,a,{0,0,0,0,149,0,0,0,6});
    until(s,[&]{ return air.size()==2; });
    added.submitted(a,air.back());
    assert(added.enqueued==4 && c3_1600Live[added.emitted]==air.back().channel);
    if (wideSnapshot || sameRoot) assert(added.emitted==4 && added.window==a.windows.back().number);
    else assert(added.emitted==8);
#ifdef WA_EVENT_PROBE
    // The system learns the live schedule independently. Compare only for matching root and timing domain.
    bool projected=false;
    for (const auto &r:s.e.port->radio.proximity.data.step.log.decision) {
        if (r.event!=wa::StepTrace::Admission || r.index!=added.enqueued || !r.queuedPeers) continue;
        assert(bool((r.flags>>8)&r.queuedPeers)==sameRoot);
        assert(bool(r.flags&r.queuedPeers)==(sameRoot && a.current.slots[6+2*r.index]==r.channel));
        assert(bool(r.limit&r.queuedPeers)==(wideSnapshot || sameRoot));
        projected=true;
    }
    assert(projected);
#endif
    printf("AWDL live window added, 143 slot 4 channel %u, system dequeue slot %u, over-the-air slot %u\n",
           unsigned(a.current.requested[4]),added.enqueued,added.emitted);
    s.completeDirect(true);
    s.releaseDirect();
    until(s,[&]{ return added.packet.disposed; });
    added.returned(a,true);
    const auto &last=air.back().bytes;
    assert(a.returned==2 && air.size()==2 && !last.empty() &&
           (last[0]==0x08 || last[0]==0x88) && last[(last[0]==0x88 ? 42u : 40u)+3]==34);
    s.sleep();
}

// Worker runs a slot late after dequeue in 2. A new 41 covers this channel, but phone marks slot 3 absent.
// Use on-air TLV 18 to block TX in the wrong slot until actual overlap.
template<class Backend> void queuedProjection() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    a.setup(s,false,false);
    cache(s,a,prime_2190Cached);
    appleSlots(s,a,dataPlan);
    until(s,[&]{ return a.open && slot(a)==2; });
    a.expectedChannel=149;
    a.advertise(s,true,prime_2190Live,a.mine);
    Trail item(a,71);
    s.holdDirect();
    assert(item.take(s,a));
    timer+=65536000;
    s.tick(4);
    assert(a.open && slot(a)==3 && !a.current.shares(a.windows.back()));
    assert(!s.heldDirectCount() && s.access.directFrames.empty());
#ifdef WA_EVENT_PROBE
    bool found=false;
    for (const auto &r:s.e.port->radio.proximity.data.step.log.decision) {
        if (r.event!=wa::StepTrace::Admission || r.index!=3 || !r.queuedPeers) continue;
        assert(!(r.limit&r.queuedPeers) && ((r.flags>>8)&r.queuedPeers));
        assert(!(r.flags&r.queuedPeers));
        found=true;
    }
    assert(found);
#endif
    until(s,[&]{ return !s.access.directFrames.empty(); });
    item.submitted(a,s.access.directFrames.back());
    assert(prime_2190Live[item.emitted]==s.access.directFrames.back().channel);
    s.completeDirect(true);
    s.releaseDirect();
    until(s,[&]{ return item.packet.disposed; });
    item.returned(a,true);
    s.sleep();
}

// After accepting a live schedule, expiry or peer departure from this tree must never restore stale 143 unicast.
// Keep listening and resume TX on fresh same-tree announcements.
template<class Backend> void liveExpiryNoResurrect() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk a(s.e);
    a.setup(s,true,false);
    s.request([&]{ a.automatic(s.e,0); }); // Disable periodic announcements to expose missed listening opportunities.
    constexpr uint8_t cached[16]={0,0,149,149,0,0,0,0,6,0,149,149,0,0,0,0};
    cache(s,a,cached);
    a.advertise(s,true,prime_2190Live,a.mine);
    appleSlots(s,a,dataPlan);
    // After four cycles without announcements, still listen in slot 2 and withhold blind TX.
    const auto expire=timer+4500000000ULL;
    auto beacon=timer;
    for (unsigned step=0;timer<expire;++step) {
        assert(step<12000 && linkUp);
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        s.tick();
    }
    until(s,[&]{
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        assert(linkUp);
        return a.open && slot(a)==2 && a.windows.back().channel==149;
    });
    Trail stale(a,75);
    s.holdDirect();
    assert(stale.take(s,a));
    s.tick(1);
    assert(a.open && slot(a)==2 && s.access.directFrames.empty() && !stale.packet.disposed);
    a.expectedChannel=149;
    a.advertise(s,true,prime_2190Live,a.mine);
    until(s,[&]{
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        return s.access.directFrames.size()==1;
    });
    assert(s.access.directFrames.back().channel==149);
    stale.submitted(a,s.access.directFrames.back());
    s.completeDirect(true);
    s.releaseDirect();
    until(s,[&]{ return stale.packet.disposed; });
    stale.returned(a,true);
    // When the peer changes tree and remains unheard next slot, stale 143 cannot authorize TX.
    until(s,[&]{
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        return a.open && slot(a)==7 && a.windows.back().channel==161;
    });
    a.expectedChannel=161;
    a.advertise(s,true,prime_2190Live,a.other);
    until(s,[&]{
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        return a.open && slot(a)==8 && a.windows.back().channel==6;
    });
    Trail split(a,76);
    s.holdDirect();
    assert(split.take(s,a));
    s.tick(1);
    assert(a.open && slot(a)==8 && s.access.directFrames.size()==1 && !split.packet.disposed);
    // A cross-tree background PSF (kind=0) on 6 cannot establish presence for unicast.
    a.expectedChannel=6;
    auto strayPsf=a.neighbour(a.localTree.counter(timer/1000));
    strayPsf[22]=0x50;
    strayPsf[30]=0;
    memcpy(strayPsf.data()+64,a.other.bytes,6);
    s.injectAt(strayPsf,6);
    s.tick(2);
    assert(a.open && slot(a)==8 && s.access.directFrames.size()==1 && !split.packet.disposed);
    a.advertise(s,true,prime_2190Live,a.mine);
    until(s,[&]{
        if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        return s.access.directFrames.size()==2;
    });
    assert(s.access.directFrames.back().channel==6);
    split.submitted(a,s.access.directFrames.back());
    s.completeDirect(true);
    s.releaseDirect();
    until(s,[&]{ return split.packet.disposed; });
    split.returned(a,true);
    s.sleep();
}

// Ignore one late sample but follow two consistent shifts. The phone keeps its own clock.
// The app sees only 41/43. Never reopen a slot number. Allow slight worker lateness.
template<class Backend> void phaseDriftNoDoubleOpen() {
    using namespace phone;
    for (unsigned kind=0;kind<4;++kind) {
        Replay<Backend> r(9728);
        memset(r.phone.wire,161,16);
        memset(r.phone.op,128,16);
        r.anchor();
        r.plan(r.phone.wire);
        auto &a=r.a;
        const auto t=r.start;
        const auto n=a.windows.size();
        r.at(t+8000);
        assert(a.open && a.windows.size()==n+1 && a.windows.back().number==r.base);
        if (kind==0) {
            const Sample smaller{0,uint16_t(r.base+1),38};
            const Sample larger{0,uint16_t(r.base+2),22};
            r.announce(t+26*tu-448,&smaller);
            r.announce(t+42*tu+161,&larger);
        } else if (kind==1) {
            const Sample delayed{0,uint16_t(r.base+1),48};
            r.announce(t+16*tu+24603,&delayed);
        } else if (kind==2) {
            r.phone.clock.epoch+=24*tu;
            r.announce(t+32*tu);
            r.announce(t+48*tu);
        } else {
            // The same parent follows another root. Derive 229/134/155 from received MI.
            r.phone.root={{2,0,20,21,22,23}};
            r.phone.clock.first+=8;
            r.announce(t+24*tu);
            a.elect(r.s,2,a.current.fw);
            r.at(t+32*tu);
            check(a.open && a.windows.back().number==r.base+8u,"phaseDrift.root","The first announcement received after a root change must reanchor the clock");
            r.announce(t+40*tu);
            r.at(t+slotUs+8000);
            assert(a.open && a.windows.back().root==r.phone.root && a.windows.back().parent==r.phone.address &&
                   a.windows.back().number==r.base+12 && a.ends.size()+1==a.windows.size());
            continue;
        }
        assert(r.heard==(kind==1 ? 2u : 3u));
        r.at(t+slotUs+8000);
        if (kind==2) {
            // Stay within the new boundary while inside the phone's original EAW. Allow normal TU quantization.
            r.at(t+slotUs+23*tu);
            check(a.windows.size()==n+1,"phaseDrift.coherent","A sustained phase shift must replace the old boundary");
        } else if (kind==1)
            check(a.windows.size()==n+2,"phaseDrift.single","One late frame must not postpone the next window");
        else assert(a.windows.size()==n+2);
        r.at(t+slotUs+32*tu);
        assert(a.windows.size()==n+2 && a.windows.back().number==uint16_t(r.base+4));
        assert(a.ends.size()==n+1 && a.received43[n]<=a.received41[n+1]);
    }
    // Two agreeing samples shorten the slot. Emit 43 at the boundary. A swing back cannot repeat 41.
    Replay<Backend> r(9728);
    auto &a=r.a;
    memset(r.phone.wire,161,16);
    memset(r.phone.op,128,16);
    r.anchor();
    constexpr uint8_t alternate[16]={161,0,161,0,161,0,161,0,161,0,161,0,161,0,161,0};
    const auto t=r.start;
    r.plan(alternate);
    r.at(t+10*tu);
    assert(a.open && a.windows.back().number==r.base);
    const auto n=a.windows.size();
    r.phone.clock.epoch-=8*tu;
    r.announce(t+22*tu);
    r.announce(t+40*tu);
    r.at(t+59*tu);
    assert(!a.open && a.ends.size()==n);
    r.phone.clock.epoch+=8*tu;
    r.announce(t+60*tu);
    r.announce(t+62*tu);
    r.at(t+70*tu);
    assert(!a.open && a.windows.size()==n);
    r.at(t+2*slotUs+8000);
    assert(a.open && a.windows.size()==n+1 && a.windows.back().number==r.base+8);
}

// Replay actual pending completions at closure, limited to the control run's first batch observed on air.
// Preserve delays from first submission and success bits without copying hardware ticks or assuming queue depth.
template<class Backend> void drain(unsigned capacity,const Visit &sample,const uint8_t (&cached)[16],const uint8_t (&live)[16]) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    s.connect();
    Skywalk a(s.e);
    a.setup(s,true,false);
    cache(s,a,cached);
    a.advertise(s,true,live);
    if (sample.span.ch==6) appleSlots(s,a,{0,0,0,0,0,0,0,0,6});
    else appleSlots(s,a,dataPlan);
    const auto index=sample.span.slot;
    assert(capacity && live[index]==cached[index] && live[index]==sample.span.ch);
    until(s,[&]{ return a.open && slot(a)==index && a.windows.back().channel==live[index]; });
    auto &ap=s.access;
    const auto wake=ap.wakeFrames;
    assert(ap.asleep && ap.directFrames.empty());
    s.holdDirect();
    std::vector<Receipt> tail;
    for (unsigned i=0;i<sample.count;++i)
        if (sample.tx[i].free>sample.span.drain) tail.push_back(sample.tx[i]);
    assert(!tail.empty());
    if (tail.size()>capacity) tail.erase(tail.begin(),tail.end()-capacity);
    std::vector<Trail> batch;
    batch.reserve(tail.size());
    for (unsigned i=0;i<tail.size();++i) {
        batch.emplace_back(a,41+i);
        assert(batch.back().take(s,a));
    }
    until(s,[&]{ return !ap.directFrames.empty(); });
    const auto start=timer/1000;
    until(s,[&]{ return ap.directFrames.size()==batch.size() || !a.open; });
    assert(a.open && s.heldDirectCount()==batch.size());
    for (unsigned i=0;i<batch.size();++i) batch[i].submitted(a,ap.directFrames[i]);
    until(s,[&]{ return !a.open; });
    // Start a competing scan only after actual 43. Neither closure nor cancellation proves drain.
    const auto scans=s.scanStatus.size();
    const auto searches=ap.searches;
    appleSlots(s,a,{});
    s.requestScan({161});
    for (unsigned i=0;i<tail.size();++i) {
        const auto &r=tail[i];
        assert(!i || r.free>tail[i-1].free);
        until(s,[&]{
            assert(!a.open && ap.asleep && ap.wakeFrames==wake && ap.searches==searches);
            assert(s.scanStatus.size()==scans && !batch[i].packet.disposed);
            return timer/1000>=start+r.free-tail.front().submit;
        });
        s.completeDirect(r.status==0);
    }
    s.releaseDirect();
    until(s,[&]{ return ap.wakeFrames>wake; });
    assert(ap.searches==searches);
    until(s,[&]{ return s.scanStatus.size()>scans; });
    assert(ap.searches==searches+1 && !s.scanStatus.back() && s.scanStatus.size()==scans+1);
    assert(a.returned==batch.size() && a.reports.size()==batch.size());
    assert(ap.directFrames.size()==batch.size() && !ap.asleep && linkUp);
    for (unsigned i=0;i<batch.size();++i) batch[i].returned(a,tail[i].status==0);
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}

// Replay two scan starts, manager check times and 129 sequences. Each backend scans at its own pace.
// Avoid a synthetic six-second firmware stall. Vary only whether one RX succeeds between requests.
template<class Backend> void scanRecovery(bool refresh) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    s.connect();
    Skywalk a(s.e);
    a.setup(s,true,false);
    cache(s,a,c3_1600Cached);
    a.advertise(s,true,c3_1600Live);
    appleSlots(s,a,dataPlan);
    const auto terminal=s.scanStatus.size();
    auto beacon=timer;
    auto advance=[&](uint64_t us) {
        until(s,[&]{
            if (!ap.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
            assert(linkUp);
            return timer/1000>=us;
        });
    };
    unsigned sequence=0;
    auto receive=[&] {
        until(s,[&]{ return a.open && slot(a)==8 && a.current.shares(a.windows.back()); });
        auto eth=a.ethernet(false,false,++sequence);
        auto rx=a.airData(eth);
        rx[22]=uint8_t(sequence<<4);
        s.injectAt(rx,a.windows.back().channel);
        s.tick(3);
        assert(a.delivered.size()==sequence && a.delivered.back()==eth);
    };
    receive();
    const auto origin=a.received41.back();
    auto request=[&](std::initializer_list<uint8_t> group,unsigned begin,unsigned end) {
        advance(origin+begin);
        const auto results=s.scanStatus.size();
        const auto searches=ap.searches;
        appleSlots(s,a,scanPlan);
        s.requestScan(group);
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(s.scanStatus.size()==results+1 && !s.scanStatus.back() && ap.searches>searches);
        assert(timer/1000<origin+end && a.cached && !a.removing);
    };
    request({1,2,3,4,5,6,7,8,9,10,11,12,13},scan.start1,scan.end1);
    assert(!a.sampleActivity(s));
    if (refresh) receive();
    advance(origin+scan.end1);
    appleSlots(s,a,dataPlan);
    request({36,40,44,48,52,56,60,64,149,153,157,161,165},scan.start2,scan.end2);
    advance(origin+scan.sample);
    assert(a.sampleActivity(s)==!refresh);
    if (!refresh) {
        assert(a.removing && a.cached && !a.sampleActivity(s));
        until(s,[&]{ return !a.cached; });
        assert(!a.removing && (a.notifications==std::vector<unsigned>{1,3}));
    }
    advance(origin+scan.end2);
    appleSlots(s,a,dataPlan);
    advance(origin+scan.next);
    // Reconstruct the cache from received announcements and 51 operations only.
    until(s,[&]{ return a.open && a.windows.back().channel==161; });
    a.expectedChannel=161;
    a.advertise(s,true,c3_1600Live);
    Trail resumed(a,87);
    s.request([&]{ assert(a.createFlow(resumed.packet)); });
    until(s,[&]{ return a.cached; });
    assert(a.asking==(refresh ? 1u : 2u));
    receive();
    assert(resumed.take(s,a));
    until(s,[&]{ return resumed.packet.disposed; });
    assert(resumed.packet.success && a.reports==std::vector<unsigned>{1});
    // Idle is observed Apple input. Check its effects without inferring the downgrade algorithm.
    const auto before=a.received41.size();
    appleSlots(s,a,idlePlan);
    until(s,[&]{ return a.received41.size()>before; });
    assert(a.cached && !a.sampleActivity(s) && a.windows.back().channel==idlePlan[slot(a)]);
    assert(a.notifications==(refresh ? std::vector<unsigned>{1} : std::vector<unsigned>{1,3,1}));
    assert(s.scanStatus.size()==terminal+2 && a.received41.size()==a.received43.size()+unsigned(a.open));
    assert(linkUp && !a.wrongState);
    s.sleep();
}

// Scan both bands, completing by band or channel. Observe only 41, 43, 237 and delivered packets.
enum class GapCase { Complete, Cancel, Timeout, NoWindow, Shared, SharedTimeout, Refresh, Replaced };
template<class Backend> void linkedSlices(GapCase mode) {
    auto host=networkHost<Backend>();
    auto &s=*host;
    auto &ap=s.access;
    s.connect();
    Skywalk a(s.e);
    a.setup(s,true,false);
    constexpr uint8_t onHome[16]={161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161};
    const bool shared=mode==GapCase::Shared || mode==GapCase::SharedTimeout;
    const bool timed=mode==GapCase::Timeout || mode==GapCase::SharedTimeout;
    cache(s,a,shared ? onHome : c3_1600Live);
    s.request([&]{ a.automatic(s.e,0); });
    if (mode==GapCase::NoWindow) appleSlots(s,a,{});
    else appleSlots(s,a,shared ? onHome : scanPlan);
    const auto searches=ap.searches;
    const auto results=s.scanStatus.size();
    const auto start=timer;
    s.holdScan();
    s.beacons.clear();
    s.requestScan({1,6,161});
    // Delay processing within the scan gap until the original 441 deadline falls inside a real 41.
    if (timed) {
        timer+=18500000000ull;
        s.announce();
    }
    until(s,[&]{ return ap.searches>searches; });
    assert(!a.open && ap.searches==searches+1 && a.cached);
    const auto before=a.received41.size();
    s.tick(4);
    assert(!a.open && a.received41.size()==before && s.scanStatus.size()==results);
    s.finishScan();
    until(s,[&]{ return a.open || ap.searches>searches+1; });
    if (mode!=GapCase::NoWindow) {
        assert(a.open && a.current.shares(a.windows.back()) && a.received41.size()==before+1);
        assert(ap.searches==searches+1 && s.scanStatus.size()==results && ap.asleep==!shared);
        assert(a.windows.back().channel==(shared ? 161 : scanPlan[slot(a)]));
        if (shared || mode==GapCase::Refresh) {
            // Apple changed only the template. With 129 unchanged, keep 41 valid until window end.
            const auto ends=a.received43.size();
            assert(a.requestPeer(s,6,uint8_t(a.windows.back().channel)));
            s.request([&]{ a.syncTemplate(s); a.automatic(s.e,0); });
            s.tick(2);
            assert(a.open && a.received43.size()==ends && a.received41.size()==before+1);
            assert(ap.searches==searches+1 && s.scanStatus.size()==results);
        }
        const auto rx=a.ethernet(false);
        s.injectAt(a.airData(rx),a.windows.back().channel);
        until(s,[&]{ return !a.delivered.empty(); });
        assert(a.delivered.back()==rx && a.open && linkUp);
        if (shared) {
            s.transmit(arp(s.localMac,false));
            s.receive(gatewayReply(ap));
            assert(!ap.asleep && s.bsd.last==arp(s.localMac,true) && a.open);
        } else if (mode==GapCase::Replaced) {
            appleSlots(s,a,{});
            until(s,[&]{ return !a.open; });
        }
    }
    if (mode==GapCase::SharedTimeout) {
        timer=start+20000000000ull;
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(s.scanStatus.back()==0xe00002d6u && !ap.asleep && ap.searches==searches+1);
    } else if (mode==GapCase::Cancel || mode==GapCase::Timeout) {
        // Cancel or expire the scan alone. A visit awaiting direct ACKs must still drain.
        Trail packet(a,38);
        s.holdDirect();
        assert(packet.take(s,a));
        until(s,[&]{ return s.heldDirectCount()!=0; });
        packet.submitted(a,ap.directFrames.back());
        if (timed) timer=start+20000000000ull;
        else s.request([&]{ assert(!s.e.cancel()); });
        until(s,[&]{ return s.scanStatus.size()>results; });
        s.tick(5);
        assert(!a.open && ap.asleep && !packet.packet.disposed && ap.searches==searches+1);
        s.releaseDirect();
        until(s,[&]{ return !ap.asleep && packet.packet.disposed; });
        packet.returned(a,true);
        assert(s.scanStatus.back()==(timed ? 0xe00002d6u : 0xe00002ebu) && ap.searches==searches+1);
    } else {
        until(s,[&]{ return s.scanStatus.size()>results; });
        assert(!s.scanStatus.back() && ap.searches>=searches+2);
        if (mode==GapCase::NoWindow) assert(a.received41.size()==before);
        else if (mode==GapCase::Replaced) assert(a.received41.size()==before+1);
        else assert(a.received41.size()>before);
        assert(std::any_of(s.beacons.begin(),s.beacons.end(),[](const auto &b){ return b[0x27]==161; }));
    }
    assert((timer-start>=20000000000ULL)==timed && s.scanStatus.size()==results+1);
    assert(a.received41.size()==a.received43.size()+unsigned(a.open) && !a.wrongState && linkUp);
    a.activate(s,false);
    until(s,[&]{ return !ap.asleep; });
    s.transmit(arp(s.localMac,false));
    s.receive(gatewayReply(ap));
    assert(s.bsd.last==arp(s.localMac,true));
    s.sleep();
}

// Reproduce round 3 menu scan starvation with 129 scheduling 149 immediately after home 161 (slots 0/1 then 2).
// The first slice returns during 161 including home protection. Sharing 161 must leave a chance for 149.
// Require timely scan resumption without link loss. Observe only system receipt of 41/43/237.
template<class Backend> void menuScanStarvation() {
    for (unsigned targetSlot:{0u,1u}) {
        auto host=networkHost<Backend>();
        auto &s=*host;
        auto &ap=s.access;
        s.connect();
        Skywalk a(s.e);
        a.setup(s,true,false);
        constexpr uint8_t r3Scan[16]={161,161,149,0,0,0,0,0,6,161,149,161,0,0,0,0};
        cache(s,a,r3Scan);
        a.advertise(s,true,r3Scan,a.mine);
        appleSlots(s,a,r3Scan);
        s.io.runtime->background.minHomeUs=30000;
        auto beacon=timer;
        const auto keepAlive=[&]{
            if (!ap.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        };
        // Project 5/6 slots from slot 11's 41 on 161 to slot 0/1 (about 332/398 ms).
        // Start scanning midway through 11 to allow return during the first half of the 161 slot.
        until(s,[&]{ keepAlive(); return a.open && slot(a)==11 && a.windows.back().channel==161; });
        const auto nextSlot=uint64_t(a.received41.back())*1000ULL+
                            uint64_t(5+targetSlot)*65536000ULL+5000000ULL;
        until(s,[&]{ keepAlive(); return timer>=uint64_t(a.received41.back())*1000+30000000; });
        const auto searches=ap.searches;
        const auto results=s.scanStatus.size();
        s.holdScan();
        s.requestScan({1,6,161});
        until(s,[&]{ keepAlive(); return ap.searches>searches; });
        assert(!a.open && ap.searches==searches+1);
        until(s,[&]{ keepAlive(); return timer>=nextSlot; });
        const auto before=a.windows.size();
        s.finishScan();
        unsigned sawHome=0,saw149=0;
        // Count only openings between slices before the second departure.
        until(s,[&]{
            keepAlive();
            if (s.scanStatus.size()==results) {
                while (a.windows.size()>before+sawHome+saw149) {
                    const auto ch=a.windows[before+sawHome+saw149].channel;
                    if (ch==161) ++sawHome;
                    else if (ch==149) ++saw149;
                    else assert(false);
                }
            }
            return s.scanStatus.size()>results;
        });
        assert(!s.scanStatus.back() && s.scanStatus.size()==results+1 && ap.searches>=searches+2);
        assert(sawHome==1 && saw149==1);
        assert(a.received41.size()==a.received43.size()+unsigned(a.open) && !a.wrongState && linkUp);
        s.sleep();
    }
}

// Reproduce three defects observed on reverting to self-election.
// 1. Preserve time after following an external parent. Do not reset to the session epoch.
// 2. Background PSF (kind=0) cannot mark another or empty slot heard.
// 3. Changing localRoot releases the old live schedule lock so valid traffic can resume.
template<class Backend> void masterSwitchContinuityAndNoZombieLock() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    a.setup(s,false,false);
    appleSlots(s,a,dataPlan);
    // Follow an external parent (number=32, slot 8 on channel 6) and establish a live schedule.
    auto external=a.neighbour(32);
    external[30]=3;
    for (const auto start:{82u,125u}) for (unsigned i=0;i<16;++i) {
        external[start+2*i]=c3_1600Live[i];
        external[start+2*i+1]=!c3_1600Live[i] ? 0 : c3_1600Live[i]<=14 ? 81 : 124;
    }
    external.insert(external.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
    a.expectedChannel=6;
    s.injectAt(external,6);
    s.tick(3);
    assert(a.heard.size()==1);
    a.elect(s,1,a.current.fw);
    until(s,[&]{ return a.open && a.windows.back().parent==a.other && a.windows.back().number==32; });
    // Cache 143 (slot 4=0, slot 8=6) and receive another MI from that tree.
    Skywalk::Packet first{a.ethernet(true)};
    s.request([&]{ assert(a.createFlow(first)); });
    until(s,[&]{ return a.cached; });
    a.expectedChannel=6;
    a.advertise(s,true,c3_1600Live,a.other);
    // Advance about ten slots to slot 2 (number=72, channel 149), well past the original epoch.
    until(s,[&]{ return a.open && a.windows.back().number==72 && a.windows.back().channel==149; });
    const auto beforeNum=a.windows.back().number;
    const auto beforeCount=a.windows.size();
    // Return to self-election (localRoot changes from a.other to a.mine).
    memcpy(a.sync+2,a.mine.bytes,6);
    uint8_t election[56]{};
    election[8]=1;
    memcpy(election+22,a.mine.bytes,6);
    s.request([&] {
        assert(!s.e.directRequest(true,134,a.sync));
        assert(!s.e.directRequest(true,155,election));
    });
    s.tick(4);
    // Keep this slot open without repeating START. Advance consecutively without resetting the epoch.
    assert(a.open && a.windows.back().number==beforeNum);
    until(s,[&]{ return a.windows.size()>beforeCount && a.open; });
    const auto afterNum=a.windows.back().number;
    assert(a.windows.back().parent==a.mine && a.windows.back().root==a.mine && a.windows.back().state==2);
    assert(uint16_t(afterNum-beforeNum)==4 || uint16_t(afterNum-beforeNum)==8);
    // Peer remains on a.other as local root becomes a.mine. Release the old schedule lock.
    // Only slot 8 (channel 6) remains eligible. Preserve this one opportunity.
    appleSlots(s,a,{0,0,0,0,0,0,0,0,6});
    until(s,[&]{ return a.open && slot(a)==8 && a.windows.back().channel==6; });
    Trail item(a,77);
    assert(item.take(s,a));
    until(s,[&]{ return item.packet.disposed; });
    assert(item.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==6);
    s.sleep();
}

// Two transfers from 6b56a5db4693. The same peer lagged by 31 ms then led by 167 ms.
// Use peer counter, countdown and message arrival independent of driver clock and encoder.
template<class Backend> void independentPeerClock() {
    enum Case { Lag, Lead, Background, Jump, Repeat, WithoutStamp, Wrap, Replaced, Expired,
                OnlyPsf, PsfExtra, PsfEmpty };
    for (const auto mode:{Lag,Lead,Background,Jump,Repeat,WithoutStamp,Wrap,Replaced,Expired,
                          OnlyPsf,PsfExtra,PsfEmpty}) {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t old[16]={161,0,149,0,0,149,161,161,6,0,149,0,0,149,161,161};
        constexpr uint8_t sparse[16]={161,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
        constexpr uint8_t sparseLocal[16]={149,149,149,0,0,0,0,0,6,149,149,0,0,0,0,0};
        const bool onlyPsf=mode==OnlyPsf || mode==PsfExtra || mode==PsfEmpty;
        if (onlyPsf) cache(s,a,sparse);
        else cache(s,a,old);
        appleSlots(s,a,onlyPsf ? sparseLocal : dataPlan);
        auto &air=s.access.directFrames;
        const auto waitSlot=[&](unsigned idx) {
            until(s,[&]{ return a.open && slot(a)==idx && a.windows.back().channel==dataPlan[idx]; });
            assert(a.windows.back().parent==a.mine && a.windows.back().root==a.mine);
            return a.localTree.slotStart(timer/1000);
        };
        const auto receive=[&](uint64_t at,unsigned aw,unsigned down,uint8_t kind,unsigned ch) {
            assert(at>=timer/1000);
            timer=at*1000;
            a.expectedChannel=ch;
            auto m=a.neighbour(uint16_t(aw));
            m[30]=kind;
            m[44]=uint8_t(down);
            m[22]=uint8_t(a.heard.size()<<4);
            for (unsigned i=0;i<16;++i) {
                const auto choice=mode==PsfEmpty && i==2 ? 0 :
                    onlyPsf && mode!=PsfExtra ? sparse[i] : dataPlan[i];
                m[125+2*i]=uint8_t(choice);
                m[126+2*i]=!choice ? 0 : choice==6 ? 81 : 128;
            }
            const auto heard=a.heard.size();
            if (mode==WithoutStamp) s.injectAt(m,uint8_t(ch));
            else s.injectTimed(m,uint8_t(ch),at);
            until(s,[&]{ return a.heard.size()>heard; });
        };
        const bool lead=mode==Lead;
        const auto offset=lead ? 47820u : 52498u;
        const auto base=waitSlot(mode==Wrap ? 13u : 0u);
        // Anchor RX time with the first device tick. Background traffic cannot substitute for MI.
        receive(base+4096,16,60,0,149);
        if (onlyPsf) {
            // Only PSF remains late in round 2. Local 8/6 sees peer 10/149. Next overlap is local 0, peer 2.
            // Compare agreement, extra 149 on air and an empty peer slot 2.
            // Archive lt=13, RX times 403538013 and 406691184 us, three periods apart.
            receive(waitSlot(8)+17173,2219,12,0,6);
            for (unsigned i=0;i<2;++i) {
                waitSlot(9);
                waitSlot(8);
                // Nearby AP beacons maintain device time between PSFs.
                s.injectTimed(beacon(6,false),6);
                s.tick(2);
            }
            waitSlot(9);
            const auto last=waitSlot(8)+24616;
            receive(last,2411,5,0,6);
            receive(last+1024,2411,4,0,6);
            s.holdDirect();
            Trail bootstrap(a,104);
            assert(bootstrap.take(s,a));
            s.tick(2);
            assert(air.empty() && !bootstrap.packet.disposed);
            until(s,[&]{ return !air.empty() || (a.open && slot(a)==0); });
            assert(a.open && slot(a)==0 && a.windows.back().channel==149);
            s.tick(2);
            if (mode==PsfEmpty) {
                assert(air.empty() && !bootstrap.packet.disposed);
                s.releaseDirect();
                s.sleep();
                continue;
            }
            assert(air.size()==1);
            bootstrap.submitted(a,air.front());
            assert(bootstrap.emitted==0 && air.front().channel==149);
            s.completeDirect(true);
            until(s,[&]{ return bootstrap.packet.disposed; });
            bootstrap.returned(a,true);
#ifdef WA_EVENT_PROBE
            const auto &trace=s.e.port->radio.proximity.data.step.log;
            assert(trace.packets==1 && trace.packet[0].flags&wa::StepTrace::BackgroundClock &&
                   ((trace.packet[0].flags>>18)&15)==2);
#endif
            s.releaseDirect();
            s.sleep();
            continue;
        }
        const auto first=base+offset;
        const auto aw=lead ? 13u : mode==Wrap ? 65525u : 193u;
        const auto down=lead ? 46u : 43u;
        receive(first,aw,down,3,149);
        if (mode==Replaced) {
            // Evidence straddles same-address op 0 replacement. The latter alone grants nothing.
            timer+=1000000;
            assert(a.requestPeer(s,0,6));
            until(s,[&]{ return a.cached && a.notifications.size()==2; });
        }
        if (mode==Repeat) receive(first+1024,aw,down-1,3,149);
        else {
            waitSlot(mode==Wrap ? 0u : 2u);
            const auto step=mode==Wrap ? 3u : 2u;
            receive(first+step*65536u,aw+step*4u,mode==Jump ? 33 : down,mode==Background ? 0 : 3,149);
        }
        waitSlot(3);
        s.holdDirect();
        Trail item(a,101);
        assert((mode==Replaced || !a.current.requested[3]) && item.take(s,a));
        until(s,[&]{ return !air.empty(); });
        item.submitted(a,air.front());
        const bool valid=lead || mode==Lag || mode==Wrap || mode==Expired;
        // New slot 3 requires two corroborating MIs. Otherwise wait for slot 5 allowed by 143.
        assert(item.emitted==(valid ? 3u : mode==Replaced ? 8u : 5u) &&
               air.front().channel==(mode==Replaced ? 6 : 149));
        s.completeDirect(true);
        until(s,[&]{ return item.packet.disposed; });
        item.returned(a,true);
#ifdef WA_EVENT_PROBE
        const auto &trace=s.e.port->radio.proximity.data.step.log;
        assert(trace.version==6 && trace.packets==1);
        const auto flags=trace.packet[0].flags;
        assert(bool(flags&wa::StepTrace::Projected)==valid && bool(flags&wa::StepTrace::Independent)==valid);
        if (valid) assert((flags>>18)==(lead ? 5u : 2u));
#endif
        if (mode==Expired) {
            // PSF each cycle cannot renew independent synchronization or revive expired 143.
            for (unsigned i=1;i<=4;++i) {
                waitSlot(2);
                receive(first+(2+16*i)*65536u,aw+8+64*i,down,0,149);
                waitSlot(3);
            }
            const auto w5=waitSlot(5);
            Trail reply(a,105);
            assert(reply.take(s,a));
            s.tick(2);
            assert(air.size()==1 && !reply.packet.disposed);
            // In a measured announcement gap over ten seconds, the phone continued unicast. Multicast, late frames
            // from a previous slot and uncalibrated arrivals cannot replace fresh unicast in this slot.
            auto inbound=a.airData(a.ethernet(false));
            s.injectTimed(inbound,149,w5-1000);
            s.tick();
            s.injectTimed(a.airData(a.ethernet(false,true)),149);
            s.tick();
            s.injectAt(inbound,149);
            s.tick();
            // An uncalibrated sample may reanchor device time. Inject an unrelated timestamped frame first.
            s.injectTimed(beacon(149,false),149);
            s.tick();
            assert(a.open && slot(a)==5 && air.size()==1 && !reply.packet.disposed);
            inbound[22]=0x60;
            const auto rxUs=timer/1000;
            s.injectTimed(inbound,149);
            until(s,[&]{ return air.size()==2; });
            reply.submitted(a,air.back());
            assert(reply.emitted==5 && timer/1000-rxUs<16384);
            s.completeDirect(true);
            until(s,[&]{ return reply.packet.disposed; });
            reply.returned(a,true);
#ifdef WA_EVENT_PROBE
            assert(trace.packets==2 && (trace.packet[1].flags&wa::StepTrace::Reply));
#endif
            // One reply neither refreshes the schedule nor grants the next AW. Retries grant no extra reply.
            timer=(rxUs+17000)*1000;
            inbound[1]|=8;
            s.injectTimed(inbound,149);
            s.tick();
            Trail stale(a,103);
            assert(stale.take(s,a));
            s.tick(2);
            assert(a.open && slot(a)==5 && air.size()==2 && !stale.packet.disposed);
            // Two fresh MIs can restore TX.
            const auto start=waitSlot(9);
            receive(start+offset,aw+36+4*64,down,3,149);
            waitSlot(10);
            receive(start+65536+offset,aw+40+4*64,down,3,149);
            until(s,[&]{ return air.size()==3; });
            stale.submitted(a,air.back());
            s.completeDirect(true);
            until(s,[&]{ return stale.packet.disposed; });
            stale.returned(a,true);
        }
        if (mode==Lead || mode==Lag) {
            if (mode==Lag) appleSlots(s,a,{0,0,0,0,0,0,0,0,6});
            const auto started=waitSlot(8);
            // Both captures heard PSF on 6. Background frames cannot change peer schedule or authorize blind TX.
            receive(started+4096,lead ? 42 : 222,lead ? 25 : 27,0,6);
            // With reliable timing, wait for overlap even after unicast arrives in this window.
            s.injectTimed(a.airData(a.ethernet(false)),6);
            s.tick();
            Trail second(a,102);
            assert(second.take(s,a));
            s.tick();
            assert(air.size()==1);
            until(s,[&]{ return air.size()==2; });
            second.submitted(a,air.back());
            if (lead) assert(second.emitted==9 && air.back().channel==149);
            else assert(second.emitted==8 && air.back().channel==6 && timer/1000>=started+30000);
            s.completeDirect(true);
            until(s,[&]{ return second.packet.disposed; });
            second.returned(a,true);
        }
        s.releaseDirect();
        s.sleep();
    }
}

// Boundary cases for intersecting the peer's wa_awdl_phase with the local window.
// 1. Peer leads 8192 us (>6554). With 7.5 ms left locally, stop TX on 161 once the peer moves to 149.
// 2. Peer lags 4096 us on 149. Wait at local slot start, then wake and send at peer arrival.
// 3. Invalid down=0 cannot grant same-tree live unicast.
// 4. step!=presence (step=2, presence=4, AW28 index 14 -> AW32 index 0) and 16-bit wrap 65532 -> 0.
template<class Backend> void peerPhaseIntersectionCases() {
    auto makeMi=[&](Skywalk &a,uint16_t counter,uint16_t down,uint8_t seq,const uint8_t (&slots)[16],
                    MacAddress root,uint8_t stepCount=3) {
        auto mi=a.neighbour(counter);
        mi[22]=uint8_t(seq<<4);
        mi[30]=3;
        mi[44]=uint8_t(down); mi[45]=uint8_t(down>>8);
        memcpy(mi.data()+64,root.bytes,6);
        for (const auto start:{76u,119u}) mi[start+3]=stepCount;
        for (const auto start:{82u,125u}) for (unsigned i=0;i<16;++i) {
            mi[start+2*i]=slots[i];
            mi[start+2*i+1]=!slots[i] ? 0 : slots[i]<=14 ? 81 : 124;
        }
        return mi;
    };
    // Cases 1 and 3. Lead 8192 us ([S-8192, S+57344)) and invalid down=0.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t sched[16]={149,0,0,0,0,0,0,0,6,0,0,0,0,0,0,161};
        cache(s,a,sched);
        appleSlots(s,a,sched);
        until(s,[&]{ return a.open && slot(a)==15 && a.windows.back().channel==161; });
        const auto S=a.localTree.epoch+15*phone::slotUs;
        const phone::Clock peer{S-8192,60};
        // Phone leads by 8 TU with down=46. Use its independent epoch rather than 41 delivery time.
        const auto at=S+10240;
        phone::advance(s,at);
        a.expectedChannel=161;
        s.injectAt(makeMi(a,peer.counter(at),peer.down(at),2,sched,a.mine),161);
        s.tick(2);
        // At S+58000 us local slot 15 has 7536 us left (>6554), but the peer switched to slot 0 (149) at S+57344.
        timer=(S+58000ULL)*1000ULL;
        Trail pkt(a,78);
        assert(a.open && slot(a)==15 && pkt.take(s,a));
        s.tick(1);
        assert(s.access.directFrames.empty() && !pkt.packet.disposed);
        until(s,[&]{ return pkt.packet.disposed; });
        assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==149);
        s.sleep();
    }
    // 2. On associated home 161 the peer lags 4096 us (14=149, 15=161), with no home rest and 32 ms idle polling.
    //    No early TX at S15+1024. readyAt must wake exactly at S15+4096 without waiting 32 ms.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        s.connect();
        Skywalk a(s.e);
        a.setup(s,true,false);
        constexpr uint8_t localSched[16]={0,0,0,0,0,0,0,0,6,0,0,0,0,161,0,161};
        constexpr uint8_t peerSched[16]={0,0,0,0,0,0,0,0,6,0,0,0,0,161,149,161};
        cache(s,a,peerSched);
        s.request([&]{ a.automatic(s.e,0); a.syncTemplate(s,nullptr,0); });
        appleSlots(s,a,localSched);
        auto beacon=timer;
        const auto keepAlive=[&]{
            if (!s.access.asleep && timer-beacon>102400000ULL) { s.announce(); beacon=timer; }
        };
        until(s,[&]{ keepAlive(); return a.open && slot(a)==13 && a.windows.back().channel==161; });
        const auto S13=a.localTree.epoch+13*phone::slotUs;
        const auto S15=S13+2*phone::slotUs;
        const phone::Clock peer{S13+4096,52};
        // Phone lags 4 TU, returning to 161 when slot 14 on 149 ends at S15+4096.
        const auto at=S13+57344;
        phone::advance(s,at);
        a.expectedChannel=161;
        s.injectAt(makeMi(a,peer.counter(at),peer.down(at),3,peerSched,a.mine),161);
        s.tick(2);
        until(s,[&]{ keepAlive(); return a.open && slot(a)==15 && a.windows.back().channel==161; });
        timer=(S15+1024ULL)*1000ULL;
        Trail pkt(a,79);
        assert(a.open && slot(a)==15 && pkt.take(s,a));
        s.tick(1);
        assert(a.open && slot(a)==15 && s.access.directFrames.empty() && !pkt.packet.disposed);
        // With no home rest and 32 ms idle polling, readyAt must wake and send by S15+6.5 ms.
        assert(task.deadline && task.deadline<=(S15+6500ULL)*1000ULL);
        until(s,[&]{ keepAlive(); return !s.access.directFrames.empty(); });
        assert(timer/1000>=S15+4096ULL && timer/1000<S15+7000ULL);
        until(s,[&]{ keepAlive(); return pkt.packet.disposed; });
        assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==161);
        s.sleep();
    }
    // 3. inspect accepts down=0 but follow rejects it. No grant for slot 4 absent from 143.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t cached[16]={0,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
        constexpr uint8_t live[16]={0,0,149,0,149,0,0,0,6,0,149,0,0,0,0,0};
        cache(s,a,cached);
        appleSlots(s,a,dataPlan);
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        s.injectAt(makeMi(a,a.localTree.counter(timer/1000),0,4,live,a.mine),149);
        s.tick(2);
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail pkt(a,80);
        assert(a.open && slot(a)==4 && pkt.take(s,a));
        s.tick(2);
        assert(s.access.directFrames.empty() && !pkt.packet.disposed);
        s.sleep();
    }
    // 4a. With step=2, presence=4, count=16, AW28 index 14 advances to AW32 index 0 (149), skipping 15 (161).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t sched[16]={149,0,0,0,0,0,0,0,6,0,0,0,0,0,161,161};
        cache(s,a,sched);
        a.sequence[1]=0x01011000; // step_count=1 -> step=2, count=16
        appleSlots(s,a,sched);
        // AW28 maps to (28%32)/2=14 (161) and AW32 to 0 (149).
        until(s,[&]{ return a.open && a.windows.back().number==28 && a.windows.back().channel==161; });
        const auto S=a.localTree.epoch+7*phone::slotUs;
        // Peer leads by 4096 us. At S+10240, counter=29 and down=50 put the end of slot 14 at S+61440, followed by AW32 index 0 (149).
        timer=(S+10240ULL)*1000ULL;
        a.expectedChannel=161;
        s.injectAt(makeMi(a,29,50,5,sched,a.mine,1),161);
        s.tick(2);
        timer=(S+62500ULL)*1000ULL;
        Trail pkt(a,81);
        assert(a.open && a.windows.back().number==28 && pkt.take(s,a));
        s.tick(1);
        assert(s.access.directFrames.empty() && !pkt.packet.disposed);
        until(s,[&]{ return pkt.packet.disposed; });
        assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==149);
        s.sleep();
    }
    // 4b. 16-bit window wrap 65532 -> 0 from slot 15 (161) to 0 (149).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t sched[16]={149,0,0,0,0,0,0,0,6,0,0,0,0,0,0,161};
        cache(s,a,sched);
        appleSlots(s,a,sched);
        until(s,[&]{ return a.open && a.windows.back().channel==6; });
        // Elect an external master near the end of AW65528. After 4 ms enter AW65532 (slot 15 on 161) and explicitly self-elect there.
        a.expectedChannel=6;
        const auto S=timer/1000+4*phone::tu;
        s.injectAt(makeMi(a,65528,4,6,sched,a.other),6);
        s.tick(2);
        a.elect(s,1,a.current.fw);
        until(s,[&]{ return a.open && a.windows.back().number==65532 && a.windows.back().channel==161; });
        memcpy(a.sync+2,a.mine.bytes,6);
        uint8_t election[56]{};
        election[8]=1;
        memcpy(election+22,a.mine.bytes,6);
        s.request([&] {
            assert(!s.e.directRequest(true,134,a.sync));
            assert(!s.e.directRequest(true,155,election));
        });
        s.tick(2);
        assert(a.open && a.windows.back().number==65532);
        // Peer declares local root a.mine. Without following, it leads 4096 us and wraps at S+61440 to AW0 (149).
        timer=(S+10240ULL)*1000ULL;
        a.expectedChannel=161;
        s.injectAt(makeMi(a,65533,50,7,sched,a.mine),161);
        s.tick(2);
        timer=(S+62500ULL)*1000ULL;
        Trail pkt(a,82);
        assert(a.open && a.windows.back().number==65532 && pkt.take(s,a));
        s.tick(1);
        assert(a.open && a.windows.back().number==65532 && s.access.directFrames.empty() && !pkt.packet.disposed);
        until(s,[&]{ return pkt.packet.disposed; });
        assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==149);
        assert(a.windows.back().number==0);
        s.sleep();
    }
}

// Check live schedule acceptance across lifetimes.
// 1. Root change A -> B adopts B's received schedule immediately. Expiry cannot revive 143.
// 2. Cover SET 143 op=0 lifetime replacement without op=2, op=2 removal and recreation without announcements,
//    and a fresh announcement between op=2 and op=0 for the same MAC.
template<class Backend> void rootAdoptExpireAndLifetimeIsolation() {
    auto makeMi=[&](Skywalk &a,uint16_t counter,uint16_t down,uint8_t seq,const uint8_t (&slots)[16],MacAddress root) {
        auto mi=a.neighbour(counter);
        mi[22]=uint8_t(seq<<4);
        mi[30]=3;
        mi[44]=uint8_t(down); mi[45]=uint8_t(down>>8);
        memcpy(mi.data()+64,root.bytes,6);
        for (const auto start:{82u,125u}) for (unsigned i=0;i<16;++i) {
            mi[start+2*i]=slots[i];
            mi[start+2*i+1]=!slots[i] ? 0 : slots[i]<=14 ? 81 : 124;
        }
        mi.insert(mi.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
        return mi;
    };
    // 1. Adopt B on root change. After 4.5 s expiry, stale 143 (slot 8=6) remains invalid.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t old143[16]={0,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
        constexpr uint8_t liveB[16]={0,0,149,0,0,0,0,0,0,0,149,0,0,0,0,0}; // Slot 8 empty.
        cache(s,a,old143);
        appleSlots(s,a,dataPlan);
        until(s,[&]{ return a.open && slot(a)==8 && a.windows.back().channel==6; });
        // Receive valid root B MI (slot 8=0) under local A. Select B via 229/134/155.
        a.expectedChannel=6;
        s.injectAt(makeMi(a,32,60,2,liveB,a.other),6);
        s.tick(2);
        a.elect(s,1,a.current.fw);
        until(s,[&]{ return a.open && a.windows.back().root==a.other; });
        // After four TTL cycles without updates, block TX under stale 143 in slot 8 on 6.
        const auto expire=timer+4500000000ULL;
        for (unsigned step=0;timer<expire;++step) { assert(step<12000); s.tick(); }
        until(s,[&]{ return a.open && slot(a)==8 && a.windows.back().channel==6; });
        Trail pkt(a,83);
        s.holdDirect();
        // Manager's old 143 still allows 8=6. Bypass pullCurrent via direct offer to test the driver gate.
        Skywalk::Packet *list[]={&pkt.packet};
        s.request([&]{ assert(a.offer(list,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==8 && s.access.directFrames.empty() && !pkt.packet.disposed);
        s.releaseDirect();
        s.sleep();
    }
    // 2. Same-address replacement without op 2, recreation after op 2 and fresh announcement before recreation.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t allow6[16]={0,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
        constexpr uint8_t block6[16]={0,0,149,0,149,0,0,0,0,0,149,0,0,0,0,0}; // Slot 4=149, slot 8=0.
        cache(s,a,allow6);
        appleSlots(s,a,dataPlan);
        // Establish same-tree block6 (8=0) in L1.
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        a.advertise(s,true,block6,a.mine);
        // 2a. Direct op 0 creates L2 (allow6, 8=6). L1 block6 must not override it.
        assert(a.requestPeer(s,0,6));
        until(s,[&]{ return a.cached && a.notifications.size()==2; });
        until(s,[&]{ return a.open && slot(a)==8 && a.windows.back().channel==6; });
        Trail p1(a,84);
        Skywalk::Packet *l1[]={&p1.packet};
        s.request([&]{ assert(a.offer(l1,1)==1); });
        until(s,[&]{ return p1.packet.disposed; });
        assert(p1.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==6);
        // 2b. After removal inject unbound block6 (forLifetime=0), then op 0 and immediate op 2 before binding. Recreate L3 (allow6).
        // Invalidate unclaimed samples at op 2 so they cannot override L3.
        assert(a.requestPeer(s,2));
        until(s,[&]{ return !a.cached; });
        a.expectedChannel=6;
        a.advertise(s,true,block6,a.mine);
        assert(a.requestPeer(s,0,6) && a.requestPeer(s,2));
        until(s,[&]{ return !a.cached && !a.waiting; });
        assert(a.requestPeer(s,0,6));
        until(s,[&]{ return a.cached; });
        until(s,[&]{ return a.open && slot(a)==8 && a.windows.back().channel==6; });
        Trail p2(a,85);
        Skywalk::Packet *l2[]={&p2.packet};
        s.request([&]{ assert(a.offer(l2,1)==1); });
        until(s,[&]{ return p2.packet.disposed; });
        assert(p2.packet.success && s.access.directFrames.size()==2 && s.access.directFrames.back().channel==6);
        // 2c. After deleting L3 with op 2 receive fresh same-tree block6 (4=149), then create L4 with op 0 (143 slot 4=0).
        // Accept the fresh post-removal announcement in L4 and send in slot 4 on 149.
        assert(a.requestPeer(s,2));
        until(s,[&]{ return !a.cached; });
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        a.advertise(s,true,block6,a.mine);
        assert(a.requestPeer(s,0,6,1)); // Only 0=6, slot 4=0.
        until(s,[&]{ return a.cached; });
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail p3(a,86);
        Skywalk::Packet *l3[]={&p3.packet};
        s.request([&]{ assert(a.offer(l3,1)==1); });
        until(s,[&]{ return p3.packet.disposed; });
        assert(p3.packet.success && s.access.directFrames.size()==3 && s.access.directFrames.back().channel==149);
        s.sleep();
    }
}

// MI and data arrived 1 ms before the end of one window and were dequeued 200 us into the next on the same channel.
// Deliver to the system without marking the peer heard for unscheduled unicast in the new window.
template<class Backend> void lateDequeuedRxNotHeardInNewWindow() {
    auto host=networkHost<Backend>();
    auto &s=*host;
    Skywalk a(s.e);
    a.setup(s,false,false);
    constexpr uint8_t allSix[16]={6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6};
    appleSlots(s,a,allSix);
    // Inject a cross-root MI with device time in slot 0 to calibrate rxClock and create a count=0 cache.
    until(s,[&]{ return a.open && slot(a)==0 && a.windows.back().channel==6; });
    auto mi0=a.neighbour(16);
    mi0[22]=0x10; mi0[30]=3;
    mi0.insert(mi0.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
    a.expectedChannel=6;
    s.injectTimed(mi0,6);
    s.tick(2);
    assert(a.heard.size()==1);
    assert(a.requestPeer(s,0,6,0)); // count=0 requires heard in this window for unicast.
    until(s,[&]{ return a.cached; });
    // 1. Open slot 1. Dequeue MI at +200 us with RX time 1 ms before slot 0 ended.
    const auto s0End=uint64_t(a.received41.back())+65536ULL;
    until(s,[&]{ return a.open && slot(a)==1; });
    const auto s1Start=uint64_t(a.received41.back());
    timer=(s1Start+200ULL)*1000ULL;
    auto lateMi=mi0;
    lateMi[22]=0x20;
    s.injectTimed(lateMi,6,s1Start-1000ULL);
    s.tick(2);
    assert(a.open && slot(a)==1 && a.heard.size()==2);
    Trail pkt(a,87);
    Skywalk::Packet *list[]={&pkt.packet};
    s.request([&]{ assert(a.offer(list,1)==1); });
    s.tick(2);
    assert(a.open && slot(a)==1 && s.access.directFrames.empty() && !pkt.packet.disposed);
    // 2. Open slot 2. Dequeue data at +200 us with RX time 1 ms before slot 1 ended.
    until(s,[&]{ return a.open && slot(a)==2; });
    const auto s2Start=uint64_t(a.received41.back());
    timer=(s2Start+200ULL)*1000ULL;
    const auto rxEth=a.ethernet(false);
    auto lateData=a.airData(rxEth);
    lateData[22]=0x30;
    s.injectTimed(lateData,6,s2Start-1000ULL);
    s.tick(2);
    assert(a.open && slot(a)==2 && a.delivered.size()==1 && a.delivered.back()==rxEth);
    assert(s.access.directFrames.empty() && !pkt.packet.disposed);
    // 3. A genuine MI in slot 2 immediately marks heard and enables unicast.
    timer=(s2Start+5000ULL)*1000ULL;
    auto freshMi=mi0;
    freshMi[22]=0x40;
    s.injectTimed(freshMi,6);
    until(s,[&]{ return pkt.packet.disposed; });
    assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==6);
    (void)s0End;
    s.sleep();
}

// Apply the same since fence to async RX and 143 lifetime changes.
// 1. Dequeue pre-removal TLV 18 after L2, between 51 and L2, or after direct op 0 replacement.
//    Deliver passively without authorizing unicast for the new lifetime.
// 2. Reverse race. Submit op 2 at T, then poll a fresh announcement from T+1 ms before first retireDirect.
//    Keep it through this tick so L2 can transmit in slot 4.
// 3. Within one 41 window, op 2 -> 0 or direct op 0 must invalidate old heard for count=0.
//    Keep heard on op 6. Accept fresh MI or data immediately in this window.
template<class Backend> void asyncPeerFenceAndSameWindowHeard() {
    auto syncedMi=[&](Skywalk &a,uint64_t atUs,uint8_t seq,const uint8_t (&slots)[16]) {
        const auto &w=a.windows.back();
        const uint32_t elapsed=uint32_t(atUs-w.start);
        const uint32_t within=elapsed%65536u;
        const uint16_t counter=uint16_t(w.number+(elapsed/65536u)*4u+within/16384u);
        const uint16_t down=uint16_t(std::max(1u,(65536u-within)/1024u));
        auto mi=a.neighbour(counter);
        mi[22]=uint8_t(seq<<4);
        mi[30]=3;
        mi[44]=uint8_t(down); mi[45]=uint8_t(down>>8);
        memcpy(mi.data()+64,a.mine.bytes,6);
        for (const auto start:{82u,125u}) for (unsigned i=0;i<16;++i) {
            mi[start+2*i]=slots[i];
            mi[start+2*i+1]=!slots[i] ? 0 : slots[i]<=14 ? 81 : 124;
        }
        mi.insert(mi.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
        return mi;
    };
    constexpr uint8_t only2[16]={0,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
    constexpr uint8_t allow4[16]={0,0,149,0,149,0,0,0,6,0,149,0,0,0,0,0};
    // 1a. Dequeue an old T-1 ms announcement after op 2 -> 51 -> 0 (L2, slot 4=0). Deliver passively but block slot 4.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        cache(s,a,only2);
        appleSlots(s,a,dataPlan);
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        // Calibrate backend RX clock.
        s.injectTimed(syncedMi(a,timer/1000,1,only2),149);
        s.tick(2);
        const auto heardBefore=a.heard.size();
        const auto oldAt=timer/1000;
        const auto oldMi=syncedMi(a,oldAt,2,allow4);
        timer=(oldAt+1000ULL)*1000ULL;
        assert(a.requestPeer(s,2));
        until(s,[&]{ return !a.cached; });
        assert(a.requestPeer(s,0,6,1)); // L2 allows only 0=6, slot 4=0.
        until(s,[&]{ return a.cached; });
        assert(a.open && slot(a)==2);
        s.injectTimed(oldMi,149,oldAt);
        s.tick(2);
        assert(a.heard.size()==heardBefore+1);
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail pkt(a,88);
        Skywalk::Packet *list[]={&pkt.packet};
        s.request([&]{ assert(a.offer(list,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==4 && s.access.directFrames.empty() && !pkt.packet.disposed);
        s.sleep();
    }
    // 1b and 1c. No slot 4 TX via stale announcements dequeued between 51 and L2 or after direct op 0 replacement.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        cache(s,a,only2);
        appleSlots(s,a,dataPlan);
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        s.injectTimed(syncedMi(a,timer/1000,1,only2),149);
        s.tick(2);
        // 1b. Dequeue between 51 and L2 (oldAt before op 2).
        const auto old1=timer/1000;
        const auto mi1=syncedMi(a,old1,2,allow4);
        timer=(old1+1000ULL)*1000ULL;
        assert(a.requestPeer(s,2));
        until(s,[&]{ return !a.cached; });
        assert(a.open && slot(a)==2);
        s.injectTimed(mi1,149,old1);
        s.tick(2);
        assert(a.requestPeer(s,0,6,1));
        until(s,[&]{ return a.cached; });
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail p1(a,89);
        Skywalk::Packet *l1[]={&p1.packet};
        s.request([&]{ assert(a.offer(l1,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==4 && s.access.directFrames.empty() && !p1.packet.disposed);
        // 1c. Next slot 2, dequeue after direct op 0 replacement (old2 before op 0).
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        const auto old2=timer/1000;
        const auto mi2=syncedMi(a,old2,3,allow4);
        timer=(old2+1000ULL)*1000ULL;
        const auto priorNotifs=a.notifications.size();
        assert(a.requestPeer(s,0,6,1));
        until(s,[&]{ return a.cached && a.notifications.size()>priorNotifs; });
        assert(a.open && slot(a)==2);
        s.injectTimed(mi2,149,old2);
        s.tick(2);
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail p2(a,90);
        Skywalk::Packet *l2[]={&p2.packet};
        s.request([&]{ assert(a.offer(l2,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==4 && s.access.directFrames.empty() && !p2.packet.disposed);
        s.sleep();
    }
    // 2. Reverse race. Poll a fresh T+1 ms announcement before first retireDirect in the same tick as op 2 at T.
    //    Preserve it for slot 4 TX after rebuilding L2 (slot 4=0).
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        cache(s,a,only2);
        appleSlots(s,a,dataPlan);
        until(s,[&]{ return a.open && slot(a)==2 && a.windows.back().channel==149; });
        a.expectedChannel=149;
        s.injectTimed(syncedMi(a,timer/1000,1,only2),149);
        s.tick(2);
        const auto delAt=timer/1000;
        assert(a.requestPeer(s,2)); // Before tick, retireDirect has yet to see op 2.
        const auto freshAt=delAt+1000ULL;
        timer=freshAt*1000ULL;
        const auto freshMi=syncedMi(a,freshAt,2,allow4);
        s.injectTimed(freshMi,149,freshAt);
        // engine::cycle polls freshMi before discovery/retireDirect handles op 2.
        until(s,[&]{ return !a.cached; });
        assert(a.requestPeer(s,0,6,1)); // L2 has 143 slot 4=0.
        until(s,[&]{ return a.cached; });
        until(s,[&]{ return a.open && slot(a)==4 && a.windows.back().channel==149; });
        Trail pkt(a,91);
        Skywalk::Packet *list[]={&pkt.packet};
        s.request([&]{ assert(a.offer(list,1)==1); });
        until(s,[&]{ return pkt.packet.disposed; });
        assert(pkt.packet.success && s.access.directFrames.size()==1 && s.access.directFrames.back().channel==149);
        s.sleep();
    }
    // 3. Within one 41, replacing via op 2 -> 0 or direct op 0 invalidates heard. Op 6 preserves it.
    {
        auto host=networkHost<Backend>();
        auto &s=*host;
        Skywalk a(s.e);
        a.setup(s,false,false);
        constexpr uint8_t allSix[16]={6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6};
        appleSlots(s,a,allSix);
        until(s,[&]{ return a.open && slot(a)==0 && a.windows.back().channel==6; });
        auto makeForeignMi=[&](uint8_t seq) {
            auto mi=a.neighbour(16);
            mi[22]=uint8_t(seq<<4); mi[30]=3;
            mi.insert(mi.end(),{7,8,0,0,0,0xce,0x11,0x1b,0xff,0,0});
            return mi;
        };
        a.expectedChannel=6;
        s.injectTimed(makeForeignMi(1),6);
        s.tick(2);
        assert(a.requestPeer(s,0,6,0)); // L1: count=0
        until(s,[&]{ return a.cached; });
        // Slot 1. L1 hears MI, then op 2 -> 51 -> 0 creates L2 with count=0. Discard old heard.
        // A delayed pre-removal MI cannot help. Fresh data grants TX immediately.
        until(s,[&]{ return a.open && slot(a)==1; });
        const auto s1=uint64_t(a.received41.back());
        timer=(s1+2000ULL)*1000ULL;
        s.injectTimed(makeForeignMi(2),6,s1+2000ULL);
        s.tick(2);
        const auto delAt=timer/1000;
        assert(a.requestPeer(s,2));
        until(s,[&]{ return !a.cached; });
        assert(a.requestPeer(s,0,6,0)); // L2: count=0
        until(s,[&]{ return a.cached; });
        assert(a.open && slot(a)==1);
        Trail p1(a,92);
        Skywalk::Packet *l1[]={&p1.packet};
        s.request([&]{ assert(a.offer(l1,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==1 && s.access.directFrames.empty() && !p1.packet.disposed);
        // Dequeue MI and data from 500 and 400 us before removal in the same slot. Deliver passively without granting TX.
        s.injectTimed(makeForeignMi(3),6,delAt-500ULL);
        s.tick(2);
        assert(a.open && slot(a)==1 && s.access.directFrames.empty() && !p1.packet.disposed);
        const auto rxEth=a.ethernet(false);
        auto staleData=a.airData(rxEth);
        staleData[22]=0x30;
        const auto deliveredBefore=a.delivered.size();
        s.injectTimed(staleData,6,delAt-400ULL);
        s.tick(2);
        assert(a.open && slot(a)==1 && a.delivered.size()==deliveredBefore+1 &&
               s.access.directFrames.empty() && !p1.packet.disposed);
        // Fresh direct data (rxAt >= delAt) immediately grants L2.
        auto rxData=a.airData(rxEth);
        rxData[22]=0x40;
        s.injectTimed(rxData,6);
        until(s,[&]{ return p1.packet.disposed; });
        assert(a.open && slot(a)==1 && p1.packet.success && s.access.directFrames.size()==1);
        // Slot 2. First retain heard across op 6, then invalidate it on direct op 0 (L3, count=0).
        until(s,[&]{ return a.open && slot(a)==2; });
        const auto s2=uint64_t(a.received41.back());
        timer=(s2+2000ULL)*1000ULL;
        auto rxData2=a.airData(rxEth);
        rxData2[22]=0x50;
        s.injectTimed(rxData2,6,s2+2000ULL);
        s.tick(2);
        const auto nBefore6=a.notifications.size();
        assert(a.requestPeer(s,6,6,0)); // Same lifetime update.
        until(s,[&]{ return a.cached && a.notifications.size()>nBefore6; });
        assert(a.open && slot(a)==2);
        Trail pOp6(a,93);
        Skywalk::Packet *l6[]={&pOp6.packet};
        s.request([&]{ assert(a.offer(l6,1)==1); });
        until(s,[&]{ return pOp6.packet.disposed; });
        assert(a.open && slot(a)==2 && pOp6.packet.success && s.access.directFrames.size()==2);
        // Direct op 0 replacement in the same window (L3, count=0).
        const auto nBefore0=a.notifications.size();
        assert(a.requestPeer(s,0,6,0));
        until(s,[&]{ return a.cached && a.notifications.size()>nBefore0; });
        assert(a.open && slot(a)==2);
        Trail pL3(a,94);
        Skywalk::Packet *l3[]={&pL3.packet};
        s.request([&]{ assert(a.offer(l3,1)==1); });
        s.tick(2);
        assert(a.open && slot(a)==2 && s.access.directFrames.size()==2 && !pL3.packet.disposed);
        // Fresh MI in this window immediately grants L3.
        s.injectTimed(makeForeignMi(4),6);
        until(s,[&]{ return pL3.packet.disposed; });
        assert(a.open && slot(a)==2 && pL3.packet.success && s.access.directFrames.size()==3);
        s.sleep();
    }
}

template<class Backend> void replay() {
    historical();
    refusedWindow<Backend>();
    liveSlots<Backend>(true);
    liveSlots<Backend>(false);
    liveSlots<Backend>(false,false);
    queuedProjection<Backend>();
    liveExpiryNoResurrect<Backend>();
    phaseDriftNoDoubleOpen<Backend>();
    masterSwitchContinuityAndNoZombieLock<Backend>();
    independentPeerClock<Backend>();
    peerPhaseIntersectionCases<Backend>();
    rootAdoptExpireAndLifetimeIsolation<Backend>();
    lateDequeuedRxNotHeardInNewWindow<Backend>();
    asyncPeerFenceAndSameWindowHeard<Backend>();
    bool allShared=true;
    scanRecovery<Backend>(false);
    scanRecovery<Backend>(true);
    for (auto mode:{GapCase::Complete,GapCase::Cancel,GapCase::Timeout,GapCase::NoWindow,
                   GapCase::Shared,GapCase::SharedTimeout,GapCase::Refresh,GapCase::Replaced})
        linkedSlices<Backend>(mode);
    menuScanStarvation<Backend>();
    for (auto route:{Route::Solo,Route::Linked,Route::Delayed}) {
        const auto same=acrossSlot<Backend>(false,route);
        const auto moved=acrossSlot<Backend>(true,route);
        assert(same.allShared() && same.acked==(route==Route::Solo ? 24u : 6u));
        assert(moved.queued && moved.outside<=moved.queued && moved.acked+moved.outside==same.acked);
        if (route==Route::Linked) {
            drain<Backend>(same.first,c3_531,c3_531Cached,c3_531Live);
            drain<Backend>(same.first,c3_1600,c3_1600Cached,c3_1600Live);
            drain<Backend>(same.first,c3_2269,c3_2269Cached,c3_2269Live);
        }
        allShared=allShared && moved.allShared();
        // The old implementation checked only 143. Report differences separately so wrong-slot TX never defines success.
        printf("AWDL %s queued across windows %u, transmitted despite live schedule conflict %u, slot mask %04x\n",
               route==Route::Solo ? "standalone" : route==Route::Linked ? "associated" : "associated with delay",
               moved.queued,moved.outside,moved.conflictMask);
    }
    std::fflush(stdout);
    assert(allShared);
}
}
