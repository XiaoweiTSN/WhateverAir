// Include in Endpoint only with role 6 enabled. Configuration, events and packet delivery use separate
// entries.
Proximity direct;
#ifdef WA_EVENT_PROBE
// 143 may precede first hardware startup. Keep zero instead of backfilling a later boot ID.
uint32_t cacheBoot() const {
    return port ? port->radio.proximity.data.step.observedBoot() : 0;
}
void traceCacheClear() {
    for (unsigned i=0;i<Counters::peers;++i)
        if (direct.peers.at(i).key)
            direct.cache.note(now(),CacheWatch::capture(cacheBoot(),direct.settings,direct.peers,i),
                              CacheEdges::Cleared);
}
#endif
#include "direct_delivery.inc"
#include "direct_exchange.inc"
#include "proximity_exchange.inc"
bool directAddress(const MacAddress &mac,MacAddress *visible=nullptr) {
    if (!mac.valid() || !lock || !port) return false;
    IOLockLock(lock);
    if (visible) *visible=mac;
    if (!(direct.settings.local()==mac)) {
#ifdef WA_EVENT_PROBE
        traceCacheClear();
#endif
        direct.forget();
    }
    direct.settings.address(mac);
    direct.changed(port->radio.proximity);
    direct.probe.add(DiscoveryProbe::Addresses);
    IOLockUnlock(lock);
    schedule();
    return true;
}
IOReturn directRequest(bool setter,unsigned id,void *p,const TemplateView *view=nullptr) {
    using Probe=DiscoveryProbe;
    if (!p || !open() || !port) return kIOReturnNotReady;
    auto &d=direct;
    auto &s=d.settings;
    auto &traceDirect=d.probe;
    const auto *raw=static_cast<const uint8_t *>(p);
    const auto size=s.size(id);
    const auto stamp=now();
    IOReturn result=kIOReturnUnsupported;
    IOLockLock(lock);
    if (setter && id==143) {
        if (d.peers.submit(p,size,s.local(),stamp)) {
            traceDirect.add(raw[4]==2 ? Probe::CacheDeletes : raw[4]==6 ? Probe::CacheUpdates : Probe::CacheAdds);
            s.touch();
#ifdef WA_EVENT_PROBE
            d.cache.request(stamp,cacheBoot(),s,d.peers,raw);
#endif
            result=kIOReturnSuccess;
        } else {
#ifdef WA_EVENT_PROBE
            ++d.cache.log.refused;
#endif
            traceDirect.add(Probe::CacheReject);
            result=kIOReturnBadArgument;
        }
    } else if (view && id==149 && !(raw[4]&1)) {
        result=queueIndication(raw,*view,stamp) ? kIOReturnSuccess : kIOReturnBadArgument;
    } else if (view) {
        if (s.payload(id,view->bytes,view->length,raw)) {
            traceDirect.set(id==151 ? Probe::PsfSize : id==149 ? Probe::OnceSize : Probe::AutoSize,view->length);
            result=kIOReturnSuccess;
        } else result=kIOReturnUnsupported;
    } else if (size) {
        if (setter) {
            const bool resume=id==117 && s.resumingPsf();
            const bool different=id==125 && !s.network(raw+4);
            result=s.set(id,p,size,map(),stamp) ? kIOReturnSuccess : kIOReturnBadArgument;
#ifdef WA_EVENT_PROBE
            if (id==129) d.schedule129.note(raw,stamp,result==kIOReturnSuccess);
#endif
            if (result==kIOReturnSuccess) {
                if (different) {
#ifdef WA_EVENT_PROBE
                    traceCacheClear();
#endif
                    d.forget();
                }
                if (resume && s.enabled()) traceDirect.add(Probe::PsfResumed);
                if (id==134 && !raw[4]) traceDirect.add(Probe::ZeroModes);
#ifdef WA_EVENT_PROBE
                if (id==122 || id==126 || id==229 || id==134 || id==155 || id==129 || id==132)
                    d.changedElection(id,raw,stamp);
                if (id==134 || id==155) d.requests.pair(id==134 && s.elected());
                if (id==229) {
                    d.requests.remember(stamp,s.session(),raw);
                    traceDirect.add(Probe::Advertisers);
                    traceDirect.advertisedAt=stamp;
                } else if (id==134) {
                    if (s.elected()) {
                        traceDirect.add(Probe::ParentAccepted);
                        if (stamp>=traceDirect.advertisedAt) {
                            const auto gap=stamp-traceDirect.advertisedAt;
                            traceDirect.maximum(Probe::PairUs,gap>UINT32_MAX ? UINT32_MAX : uint32_t(gap));
                        }
                    } else if (s.unmatched()) traceDirect.add(Probe::Unpaired);
                }
#endif
                if (id==129) { traceDirect.set(Probe::Slots,raw[5]); traceDirect.set(Probe::Step,1+raw[7]); }
                if (id==134 || id==136 || id==132)
                    traceDirect.set(id==134 ? Probe::Mode : id==136 ? Probe::Presence : Probe::Primary,raw[4]);
            }
        } else result=s.get(id,p,size) ? kIOReturnSuccess : kIOReturnNotReady;
    }
#ifdef WA_EVENT_PROBE
    if (view && setter && !result && (id==149 || id==151 || id==225))
        d.templateChange(id,raw,stamp,view->length);
#endif
    if (setter && !result) d.changed(port->radio.proximity);
    IOLockUnlock(lock);
    if (setter && !result) schedule();
    return result;
}

void haltDirect(bool halt) {
    // Wait for the previous producer to publish its slot. Stop accepting packets and unicast announcements
    // during shutdown.
    IOLockLock(lock);
    direct.halted=halt;
    IOLockUnlock(lock);
}

bool directEvents() const { return port->radio.proximity.pending(); }

#ifdef WA_EVENT_PROBE
void observeDirect() {
    const auto &state=port->radio.proximity;
    static_assert(DiscoveryProbe::RxPadded-DiscoveryProbe::Idle+1==unsigned(DiscoveryChannel::MetricCount));
    for (unsigned i=0;i<unsigned(DiscoveryChannel::MetricCount);++i)
        direct.probe.set(DiscoveryProbe::Field(DiscoveryProbe::Idle+i),state.counters[i]);
    direct.probe.set(DiscoveryProbe::AlignRejected,state.alignRejected);
    direct.probe.set(DiscoveryProbe::SampleAgeUs,state.sampleAgeUs);
    direct.probe.set(DiscoveryProbe::TxHtFrames,state.txRates.ht);
    direct.probe.set(DiscoveryProbe::TxVhtFrames,state.txRates.vht);
    direct.probe.set(DiscoveryProbe::TxNoPhy,state.txRates.neither);
    direct.probe.set(DiscoveryProbe::RxHtFrames,state.rxRates.ht);
    direct.probe.set(DiscoveryProbe::RxVhtFrames,state.rxRates.vht);
    direct.probe.set(DiscoveryProbe::RxNoPhy,state.rxRates.neither);
    direct.probe.set(DiscoveryProbe::Channel,state.window.channel);
    static_assert(DiscoveryProbe::TxLastChannel-DiscoveryProbe::PeerReady+1==unsigned(DirectChannel::RxRetained));
    static_assert(DiscoveryProbe::TxRequests-DiscoveryProbe::RxRetained==DirectChannel::MetricCount-DirectChannel::RxRetained);
    const auto &data=state.data;
    for (unsigned i=0;i<unsigned(DirectChannel::RxRetained);++i)
        direct.probe.set(DiscoveryProbe::Field(DiscoveryProbe::PeerReady+i),data.counters[i]);
    for (unsigned i=DirectChannel::RxRetained;i<unsigned(DirectChannel::MetricCount);++i)
        direct.probe.set(DiscoveryProbe::Field(DiscoveryProbe::RxRetained+(i-DirectChannel::RxRetained)),data.counters[i]);
    direct.probe.set(DiscoveryProbe::ContextStatus,data.contextStatus);
    direct.probe.snapshot(snapshot.generation);
    auto &timeline=port->radio.proximity.trace;
    timeline.stamp(now(),snapshot.generation);
    direct.monitor.generation=snapshot.generation;
    auto &step=port->radio.proximity.data.step.log;
    step.generation=port->sequences.log.generation=snapshot.generation;
    static_assert(sizeof step.flight / sizeof *step.flight==DirectChannel::dataSlots);
    for (unsigned i=0;i<step.outstanding;++i) step.flight[i]={};
    step.outstanding=0;
    IOLockLock(lock);
    direct.clocks.publish(direct.requests,direct.monitor.stamps);
    port->sequences.log.cache=direct.cache.log;
    auto &stats=port->radio.proximity.data.step.evidence;
    stats.generation=snapshot.generation;
    stats.controls=direct.controls;
    memcpy(stats.control,direct.history,sizeof stats.control);
    for (const auto &v:data.outgoing.items) {
        const auto phase=v.state();
        if (phase==DirectState::Free || v.kind!=DirectKind::Data || step.outstanding>=DirectChannel::dataSlots) continue;
        auto &f=step.flight[step.outstanding++];
        f={v.probe,uint32_t(phase),0};
        if (!f.packet.boot) f.packet.boot=step.boot;
        f.packet.lifetime=v.lifetime;
    }
    IOLockUnlock(lock);
    owner->setProperty("WAAwdlClock",&timeline,sizeof timeline);
    owner->setProperty("WAAwdlMonitor",&direct.monitor,sizeof direct.monitor);
    owner->setProperty("WAAwdlEvidence",&stats,sizeof stats);
    owner->setProperty("WAAwdlStep",&step,sizeof step);
    owner->setProperty("WAAwdlSequence",&port->sequences.log,sizeof port->sequences.log);
    owner->setProperty("WADiscoveryProbe",&direct.probe.published,sizeof direct.probe.published);
}
#endif
