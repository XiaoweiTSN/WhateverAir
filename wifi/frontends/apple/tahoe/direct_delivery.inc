// Copy once at submission and wake the device task without using the main Exchange.
bool offerDirect(uint64_t cookie,const uint8_t *p,unsigned n
#ifdef WA_EVENT_PROBE
                 ,bool bootstrap=false,uint64_t pulled=0
#endif
                 ) {
    if (!port || !open() || !cookie || !p || n<54 || n>1498) return false;
    MacAddress to;
    memcpy(to.bytes,p,6);
    auto &d=direct;
    const auto stamp=now();
    IOLockLock(lock);
    const auto *peer=d.peers.find(to);
#ifdef WA_EVENT_PROBE
    // Event 41 can reenter pull under this gate. Read only the last submitted window. Avoid the device
    // clock ring.
    StepTrace::Packet initial{};
    initial.pull=pulled ? pulled : stamp;
    initial.pullSlot=d.callingRow ? d.callingRow : d.postedRow;
    if (bootstrap) initial.flags|=StepTrace::Bootstrap;
    if (peer) {
        initial.pullKey=uint32_t(peer->key);
        if (peer->admitted) initial.pullFlags|=16;
    }
    if (initial.pullSlot) {
        initial.pullPlan=d.postedPlan;
        initial.pullFlags|=d.callingRow ? 32u : 1u;
        if (peer && peer->shares(d.postedIndex,uint8_t(d.postedChannel)))
            initial.pullFlags|=StepTrace::Cached;
        if (peer) port->sequences.pull(initial,peer->lifetime,peer->key,d.settings.session(),d.postedIndex,d.postedChannel);
    }
#endif
    const bool ok=!d.halted && enabled() && awake() && d.running && d.settings.enabled() && d.sink.complete && (!peer || !peer->removing) &&
        d.issued!=UINT64_MAX && port->radio.proximity.data.outgoing.push((p[0]&1) ? DirectKind::Group : DirectKind::Data,
            to,cookie,d.settings.session(),peer ? peer->lifetime : 0,++d.issued,stamp+2000000,p,n
#ifdef WA_EVENT_PROBE
            ,&initial
#endif
            );
    IOLockUnlock(lock);
    if (ok) kick(8);
    return ok;
}

void requestPacketService() {
    __atomic_store_n(&direct.serviceRequested,true,__ATOMIC_RELEASE);
    kick(8);
}

// Endpoint lock held. Return stale packets without crediting new peers.
bool currentPacket(const DirectPacket &v,const Proximity::Sink &sink,bool live) const {
    const auto *peer=direct.peers.find(v.destination);
    return live && direct.settings.accepts(v.session) && direct.sink.context==sink.context &&
           (!v.lifetime || (peer && peer->lifetime==v.lifetime && !peer->removing));
}

// Serialize manager and pool batches on the work loop shared by all four Skywalk queues. Leave station gate
// exchange, device access and radio state to their respective tasks.
static IOReturn deliverPackets(OSObject *owner,void *ctx,void *,void *,void *) {
    auto &e=*static_cast<Endpoint *>(ctx);
    if (!e.queue->inGate() || owner!=e.controller) return kIOReturnNotPermitted;
    e.deliverDirect();
    return kIOReturnSuccess;
}

void deliverDirect() {
    auto &d=direct;
    auto &data=port->radio.proximity.data;
    IOLockLock(lock);
    const auto sink=d.sink;
    const bool live=sink.context && d.running && !d.halted && enabled() && awake();
    IOLockUnlock(lock);
    if (data.transition && sink.running) sink.running(sink.context,live);
    data.transition=false;
    for (unsigned i=0;i<data.received;++i) {
        const auto &v=data.input[i];
        IOLockLock(lock);
        const bool current=live && d.settings.accepts(v.session) && d.sink.context==sink.context;
        IOLockUnlock(lock);
        if (current && sink.input && enabled() && awake()) {
            [[maybe_unused]] const auto ok=sink.input(sink.context,v.bytes,v.n);
#ifdef WA_EVENT_PROBE
            if (ok) {
                auto &stats=data.step.evidence;
                stats.released(now());
                if (!(v.bytes[0]&1)) { ++stats.delivered; stats.deliveredBytes+=v.n; }
            }
#endif
        }
    }
#ifdef WA_EVENT_PROBE
    if (data.received>data.step.evidence.peak) data.step.evidence.peak=data.received;
#endif
    data.received=0;
    data.delivery=false;
    for (auto &v:data.outgoing.items) {
        if (v.state()!=DirectState::Finished || v.kind==DirectKind::Indication) continue;
        const auto token=v.token;
        IOLockLock(lock);
        const bool current=currentPacket(v,sink,live && enabled() && awake());
        const bool ok=current && v.ok;
        const bool reported=current && v.reportable;
#ifdef WA_EVENT_PROBE
        if (v.kind==DirectKind::Data) data.step.delivered(v.probe,token,now(),current,reported);
#endif
        v.release();
        IOLockUnlock(lock);
        if (sink.complete) sink.complete(sink.context,token,ok,reported);
    }
    data.nextService=0;
    if (sink.service && !sink.service(sink.context)) data.nextService=now()+1000;
}

bool serviceDirect() {
    auto &w=port->radio.proximity;
    const bool serviceNeeded=__atomic_exchange_n(&direct.serviceRequested,false,__ATOMIC_ACQ_REL);
    if (serviceNeeded || w.data.packetsDue(now())) {
        IOWorkLoop *loop=queue;
        if (!loop || loop->inGate() || loop->onThread() ||
            loop->runAction(deliverPackets,controller,this)!=kIOReturnSuccess) return false;
    }
    if (w.data.nextService) w.schedule(w.data.nextService);
    return true;
}
