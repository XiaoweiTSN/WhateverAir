bool queueIndication(const uint8_t *raw,const TemplateView &view,uint64_t stamp) {
    auto &d=direct;
    MacAddress to;
    memcpy(to.bytes,raw+4,6);
    const auto *peer=d.peers.find(to);
    if (d.halted || !to.valid() || to==d.settings.local() || !d.settings.enabled() || !d.settings.network(raw+22) ||
        !view.length || !wa_awdl_template(view.bytes,view.length) ||
        (peer && peer->removing) || d.issued==UINT64_MAX) return false;
    for (const auto &v:d.awaiting) if (v.token && v.address==to) return false;
    for (auto &v:d.awaiting) if (!v.token) {
        const auto token=++d.issued;
        if (!port->radio.proximity.data.outgoing.push(DirectKind::Indication,to,token,d.settings.session(),
                peer ? peer->lifetime : 0,token,stamp+1000000,view.bytes,view.length)) return false;
        v={to,token};
        d.probe.add(DiscoveryProbe::UmiQueued);
        return true;
    }
    return false;
}

// Inside the native gate, release the endpoint lock for manager lookup. Cancel only the matching request on
// return. Check new packets too so stale requests cannot block the same address.
bool cacheExpected(const Proximity::Sink &sink,MacAddress destination,uint64_t key) {
    if (sink.context && sink.expects && sink.expects(sink.context,destination)) return true;
    auto &d=direct;
    IOLockLock(lock);
#ifdef WA_EVENT_PROBE
    CacheEdges::Entry abandoned{};
    for (unsigned i=0;i<Counters::peers;++i)
        if (d.peers.at(i).key==key) abandoned=CacheWatch::capture(cacheBoot(),d.settings,d.peers,i);
#endif
    if (port && d.sink.context==sink.context && d.peers.abandon(key)) {
#ifdef WA_EVENT_PROBE
        d.cache.note(now(),abandoned,CacheEdges::Abandoned);
#endif
        d.probe.add(DiscoveryProbe::CacheAbandoned);
        d.settings.touch();
        d.changed(port->radio.proximity);
    }
    IOLockUnlock(lock);
    return false;
}

// Pass only demand, activation intent and events 51/69. Events may synchronously trigger SET. Confirm
// against original request IDs after each unlocked system call.
void exchangePeers(const Proximity::Sink &sink,bool live) {
    auto &d=direct;
    auto &w=port->radio.proximity;
    auto &data=w.data;
    data.changed=false;
    IOLockLock(lock);
    bool enabled=live && d.settings.enabled() && d.sink.context==sink.context;
    const bool transition=enabled!=d.running;
    d.running=enabled;
    data.transition|=transition;
    data.enabled=enabled && sink.input && sink.complete;
    d.probe.set(DiscoveryProbe::DataUp,data.enabled);
    // Revoke the old session once. Empty handoffs must preserve 143 accepted just before 117 enablement.
    if (!live || (transition && !enabled)) {
#ifdef WA_EVENT_PROBE
        traceCacheClear();
#endif
        d.forget();
    }
    if (!enabled) data.nextPost=0;
    IOLockUnlock(lock);
    if (enabled && now()>=data.nextPost) {
        data.nextPost=0;
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto key=data.ready[i];
            if (!key) continue;
            IOLockLock(lock);
            const bool send=d.settings.enabled() && d.sink.context==sink.context &&
                d.peers.event(i,key,d.response);
            const auto destination=d.peers.at(i).destination;
            const bool removing=d.peers.at(i).removing;
#ifdef WA_EVENT_PROBE
            const auto requestedAt=d.peers.requested(i);
            const auto event=CacheWatch::capture(cacheBoot(),d.settings,d.peers,i);
#endif
            IOLockUnlock(lock);
            if (!send) { data.ready[i]=0; continue; }
            // Verify pending additions and updates with the manager. Report deletion even after flags
            // clear. Borrow under the gate without holding the endpoint lock across system calls.
            if (!removing && !cacheExpected(sink,destination,key)) {
                data.ready[i]=0;
                continue;
            }
            if (!sink.event(sink.context,51,d.response,sizeof d.response)) {
#ifdef WA_EVENT_PROBE
                IOLockLock(lock);
                d.cache.note(now(),event,CacheEdges::PostFailed,d.peers.at(i).key!=key);
                IOLockUnlock(lock);
#endif
                d.probe.add(DiscoveryProbe::CachePostFailed);
                data.nextPost=now()+10000;
                w.schedule(data.nextPost);
                continue;
            }
            data.ready[i]=0;
            d.probe.add(DiscoveryProbe::CachePosted);
#ifdef WA_EVENT_PROBE
            // Event 51 can synchronously trigger 143. Measure with the saved request and count deletions
            // separately.
            const auto posted=now();
            if (!removing && posted>=requestedAt) {
                const auto elapsed=posted-requestedAt;
                const auto us=elapsed>UINT32_MAX ? UINT32_MAX : uint32_t(elapsed);
                d.probe.set(DiscoveryProbe::CacheLastUs,us);
                d.probe.maximum(DiscoveryProbe::CacheMaxUs,us);
            }
#endif
            IOLockLock(lock);
#ifdef WA_EVENT_PROBE
            d.cache.note(posted,event,CacheEdges::Posted,d.peers.at(i).key!=key);
#endif
            d.peers.posted(i,key);
            IOLockUnlock(lock);
            // Event 51 may satisfy the final listening condition. Revalidate the latest snapshot next pass.
            if (!removing && w.window.published && w.window.channel) kick(8);
        }
    }
    for (auto &v:data.outgoing.items) {
        if (v.state()!=DirectState::Finished || v.kind!=DirectKind::Indication) continue;
        const auto to=v.destination;
        IOLockLock(lock);
        bool notify=false;
        for (auto &a:d.awaiting) if (a.token==v.token && a.address==to) {
            a={};
            notify=v.reportable && currentPacket(v,sink,enabled);
        }
        const bool ok=v.ok;
        v.release();
        IOLockUnlock(lock);
        if (notify) {
            uint8_t event[7];
            memcpy(event,to.bytes,6);
            event[6]=ok ? 0 : 1;
            d.probe.add(sink.event(sink.context,69,event,sizeof event) ?
                        DiscoveryProbe::UmiPosted : DiscoveryProbe::UmiPostFailed);
        }
    }
    IOLockLock(lock);
    for (unsigned i=0;i<Counters::peers;++i)
        data.wanted[i]=enabled && d.settings.enabled() && d.sink.context==sink.context ?
            d.peers.at(i) : DirectPeer{};
    IOLockUnlock(lock);
}
