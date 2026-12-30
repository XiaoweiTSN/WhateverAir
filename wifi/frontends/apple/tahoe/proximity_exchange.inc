#ifdef WA_EVENT_PROBE
// Sample during existing handoffs without extra timers or gate wakeups. Record updates immediately.
void sampleManager(const Proximity::Sink &sink,const DiscoveryChannel &w) {
    auto &m=direct.monitor;
    const auto stamp=now();
    const auto last=(uint64_t(m.stampHi)<<32)|m.stampLo;
    bool changed=false;
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=w.data.wanted[i];
        const auto key=q.admitted && !q.removing ? uint32_t(q.key) : 0;
        changed|=key!=m.peer[i].key;
    }
    if (!changed && last && stamp>=last && stamp-last<100000) return;
    m.clear();
    if (!w.fresh()) return;
    m.stampLo=uint32_t(stamp);
    m.stampHi=uint32_t(stamp>>32);
    ++m.samples;
    // The device task delivered this batch before synchronous handoff. Copy without system references or
    // monitor reads under the configuration lock.
    m.infra=port->engine.infraBatch.trace;
    IOLockLock(lock);
    m.schedule=direct.schedule129;
    IOLockUnlock(lock);
    m.available=sink.monitor && sink.monitor(sink.context,m.packets,m.bytes,m.rates);
    m.remember(stamp,w.plan.session);
    direct.clocks.enter(w.plan.enabled ? w.plan.session : 0);
    direct.clocks.sample(m.stamps,sink.clock,sink.context,stamp);
    if (!m.available) ++m.unavailable;
    if (!sink.lookup) return;
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=w.data.wanted[i];
        if (!q.admitted || q.removing || !q.key) continue;
        PeerReading r{};
        const auto start=now();
        sink.lookup(sink.context,q.destination,r);
        const auto end=now();
        if (!w.fresh()) { m.clear(); return; }
        m.compare(i,w.plan.session,q,r);
        port->sequences.sample(direct.clocks,w,q,r,start,end);
    }
}
#endif

// Control-queue Exchange only. Release the endpoint lock before system callbacks. The system consumes 41
// and 43 separately. Never end an undelivered window.
void exchangeDiscovery(bool ready) {
    using P=DiscoveryProbe;
    auto &d=direct;
    auto &w=port->radio.proximity;
#ifdef WA_EVENT_PROBE
    const auto entered=(w.finished || w.opening) ? uint32_t(now()) : 0;
#endif
    IOLockLock(lock);
    const auto sink=d.sink;
    const bool live=ready && sink.context && !closed() && enabled() && awake();
    if (!live) {
        if (!ready && d.settings.configured()) {
            d.settings.sleep();
            d.changed(w);
        }
        d.channel=0;
        d.channelSpec={};
        d.started=false;
        w.window.published=false;
#ifdef WA_EVENT_PROBE
        d.monitor.clear();
        d.clocks.enter(0);
        d.postedRow=0;
#endif
        IOLockUnlock(lock);
        exchangePeers(sink,false);
        w.consumed();
        return;
    }
    d.channel=w.window.channel;
    d.channelSpec=w.window.spec;
    IOLockUnlock(lock);

    const auto late=[](uint64_t observed,uint64_t planned) {
        return observed<=planned ? 0u : observed-planned>UINT32_MAX ? UINT32_MAX : uint32_t(observed-planned);
    };
    auto &traceDirect=d.probe;
    if (w.finished && d.started) {
        uint32_t end[10]{};
        end[1]=__builtin_bswap32(uint32_t(w.finished));
        traceDirect.maximum(P::EndLateUs,late(now(),w.finished));
#ifdef WA_EVENT_PROBE
        const auto lastRow=d.postedRow;
        const auto call=now();
#endif
        const bool ok=sink.event(sink.context,43,end,sizeof end);
#ifdef WA_EVENT_PROBE
        const auto done=now();
        if (auto *row=w.trace.find(lastRow)) {
            row->calls|=2;
            row->gate43=entered;
            row->call43=uint32_t(call);
            row->done43=uint32_t(done);
            if (ok) {
                row->flags|=ClockTrace::Ended;
                row->ended=uint32_t(w.finished);
            }
        }
        d.postedRow=0;
#endif
        traceDirect.add(ok ? P::Ends : P::PostFailed);
        d.started=false;
    }
    const auto &window=w.window;
    if (w.opening) {
        traceDirect.set(P::LastWindow,window.number);
        traceDirect.set(P::LastChannel,window.channel);
        const auto post=now();
        if (window.channel && w.fresh() && post<window.end && !d.started) {
            uint32_t start[9]{};
            start[0]=window.number;
            start[1]=w.locked ? 3 : 2;
            memcpy(start+2,window.master,6);
            memcpy(reinterpret_cast<uint8_t *>(start)+14,window.root,6);
            start[5]=__builtin_bswap32(uint32_t(window.start));
            start[6]=1;
            start[7]=window.channel;
            const auto spec=window.spec.primary==window.channel ? window.spec : ChannelSpec(window.channel);
            uint32_t cflags=window.channel<=14 ? 8u : 16u;
            if (spec.widthMHz==80) cflags|=0x400u;
            else if (spec.widthMHz==40) cflags|=4u|(spec.center>spec.primary ? 0x200u : 0u);
            else cflags|=2u;
            start[8]=cflags;
            traceDirect.maximum(P::StartLateUs,late(post,window.key));
#ifdef WA_EVENT_PROBE
            const auto currentRow=w.trace.slots;
            d.callingRow=currentRow;
            d.postedIndex=w.trace.latest().index;
            d.postedChannel=window.channel;
            d.postedPlan=w.trace.latest().plan;
            const auto call=now();
#endif
            d.started=sink.event(sink.context,41,start,sizeof start);
            w.window.published=d.started;
#ifdef WA_EVENT_PROBE
            const auto done=now();
            if (auto *row=w.trace.find(currentRow)) {
                row->calls|=1;
                row->gate41=entered;
                row->call41=uint32_t(call);
                row->done41=uint32_t(done);
            }
            d.callingRow=0;
#endif
            traceDirect.add(d.started ? P::Starts : P::PostFailed);
            // Receive-only peers and older queued packets may have no new enqueue notification.
            if (d.started && w.data.needsWindowService(window.session)) kick(8);
#ifdef WA_EVENT_PROBE
            if (d.started) {
                ++w.data.step.evidence.posted;
                d.postedRow=currentRow;
                if (auto *row=w.trace.find(d.postedRow)) {
                    row->flags|=ClockTrace::Posted;
                    row->posted=uint32_t(post);
                }
                if (w.locked) traceDirect.add(P::SyncedStarts);
                if (traceDirect.lastSession==window.session && post>=traceDirect.lastStart) {
                    const auto gap=post-traceDirect.lastStart;
                    traceDirect.maximum(P::StartGapUs,gap>UINT32_MAX ? UINT32_MAX : uint32_t(gap));
                    // The first 25G332 monitorAWEvents check compares whole milliseconds. Measure only
                    // submission intervals here.
                    if (gap>=1025000) traceDirect.add(P::LongGaps);
                }
                traceDirect.lastStart=post;
                traceDirect.lastSession=window.session;
            }
#endif
        } else traceDirect.add(P::Stale);
    }
    for (unsigned i=0;i<w.count;++i) {
        const auto &v=w.batch[i];
        // The manager can rewrite templates synchronously on the first frame. Continue only while the
        // interface session remains valid.
        IOLockLock(lock);
        const bool valid=d.sink.context==sink.context && d.settings.accepts(v.session);
#ifdef WA_EVENT_PROBE
        // 143 can run synchronously inside action. Record the observed announcement without inferring
        // acceptance.
        if (valid) d.cache.heard(w,v);
#endif
        IOLockUnlock(lock);
        if (!valid || closed() || !awake() || !enabled()) {
            traceDirect.add(P::Stale);
            continue;
        }
        const ActionMetadata meta(v.frame,v.channel,v.signal,v.moment.us);
#ifdef WA_EVENT_PROBE
        MacAddress mac{};
        memcpy(mac.bytes,v.frame+10,6);
        PeerClock prior{};
        if (sink.clock) sink.clock(sink.context,mac,prior);
        auto &sequence=port->sequences.begin(w,v,mac,sink.lookup,sink.context,now,prior);
        const auto submitted=now();
        sequence.submit=submitted;
#endif
        const bool ok=sink.action(sink.context,v.frame,v.size,meta);
        traceDirect.add(ok ? P::RxPosted : P::RxRefused);
#ifdef WA_EVENT_PROBE
        auto &stats=w.data.step.evidence;
        auto &candidate=stats.candidate[stats.candidates++%64];
        candidate={v.moment.us,submitted,w.data.step.log.boot,uint32_t(v.session),v.sample,sequence.peer,
                   v.frame[30],v.channel,v.signal,unsigned(ok),0,0};
        for (unsigned pos=40;pos+3<=v.size;) {
            const auto *tag=v.frame+pos;
            const unsigned bytes=tag[1]+256u*tag[2];
            if (pos+3+bytes>v.size) break;
            if (*tag==24 && v.size>=70)
                DirectEvidence::election(tag+3,bytes,v.frame+10,v.frame+64,candidate.electionLength,candidate.roles);
            pos+=3+bytes;
        }
        if (ok) {
            PeerClock after{};
            IOLockLock(lock);
            const bool same=d.sink.context==sink.context && d.settings.accepts(v.session);
            IOLockUnlock(lock);
            if (same && !closed() && awake() && enabled() && sink.clock)
                sink.clock(sink.context,mac,after);
            d.clocks.submitted(d.monitor.stamps,w,v,submitted,mac,meta.words[12],prior,now(),after);
            port->sequences.finish(sequence,w,mac,sink.lookup,sink.context,now,after,
                               same && !closed() && awake() && enabled());
        }
#endif
    }
    exchangePeers(sink,true);
    w.consumed();
    IOLockLock(lock);
    if (d.sink.context==sink.context && d.settings.publish(w.plan)) {
        traceDirect.set(P::Plan,uint32_t(w.plan.generation));
        traceDirect.set(P::Bitmap,w.plan.bitmap);
        traceDirect.set(P::Offset,w.plan.offset);
    }
#ifdef WA_EVENT_PROBE
    const bool current=d.sink.context==sink.context && !closed() && enabled() && awake();
#endif
    IOLockUnlock(lock);
#ifdef WA_EVENT_PROBE
    if (current) sampleManager(sink,w);
    else d.monitor.clear();
#endif
}
