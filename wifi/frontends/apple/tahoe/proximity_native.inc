// Included only by native.cpp. Interface roles, temporary manager templates and callback signatures target
// 25G332.
class WhateverAirAWDL final : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(WhateverAirAWDL)
    using Probe=wa::tahoe::DiscoveryProbe;
    using Endpoint=wa::tahoe::Endpoint;
    using Mac=wa::MacAddress;
    WhateverAirController *parent=nullptr;
    IOWorkLoop *loop=nullptr;
    IOSkywalkPacketBufferPool *tx=nullptr,*rx=nullptr;
    IOSkywalkPacketQueue *queues[4]{};
    unsigned added=0;
    bool started=false, registration=false, retiring=false;
    Mac address{};
    IO80211AWDLPeerManager *manager() {
        auto *object=getPeerManager();
        return object && object->metaCast("IO80211AWDLPeerManager") ?
               static_cast<IO80211AWDLPeerManager *>(object) : nullptr;
    }
    void identify() {
        auto &p=parent->endpoint.direct.probe;
        p.set(Probe::Linked,parent->getAwdlInterface()==this);
        p.set(Probe::Manager,manager()!=nullptr);
#ifdef WA_EVENT_PROBE
        if (getBSDInterface()) p.set(Probe::Bound,1);
#endif
    }
    bool borrowed(unsigned id,const uint8_t *raw,wa::tahoe::TemplateView &view) {
        if (!loop || !loop->inGate()) return false;
        auto *owner=manager();
        if (!owner) return false;
        if (id==151) return view.borrow(id,raw,nullptr,0);
        // Borrow manager-owned bytes. Compare the user pointer value without dereferencing it.
        const uint8_t *state=nullptr;
        memcpy(&state,reinterpret_cast<const uint8_t *>(owner)+0x20,8);
        if (!state) return false;
        uint32_t length;
        memcpy(&length,state+0x2808,4);
        // The 25G332 template ends at its length field. Bound reads by actual storage.
        return length<=0x2808-0x2358 && view.borrow(id,raw,state+0x2358,length);
    }
    IOReturn handle(bool setter,unsigned id,void *p) {
        if (!p) return kIOReturnBadArgument;
        auto &e=parent->endpoint;
        if (!e.open() || !e.port || __atomic_load_n(&retiring,__ATOMIC_ACQUIRE))
            return kIOReturnNotReady;
        auto &d=e.direct;
        auto &s=d.settings;
        auto &probe=d.probe;
        const auto size=s.size(id);
        if (setter && id==143 && (!loop || !loop->inGate() || !manager())) {
            probe.add(Probe::BadOwner);
            return kIOReturnNotReady;
        }
        if (setter && (id==125 || id==129 || id==151)) identify();
        const bool frame=setter && (id==151 || id==225 || id==149);
        const auto *raw=static_cast<const uint8_t *>(p);
        wa::tahoe::TemplateView view;
        if (frame && !borrowed(id,raw,view)) {
            probe.add(Probe::BadOwner);
            return kIOReturnBadArgument;
        }
        static_assert(sizeof(apple80211_ssid_data)==40 && offsetof(apple80211_ssid_data,ssid_len)==4 &&
                      offsetof(apple80211_ssid_data,ssid_bytes)==8);
        static_assert(sizeof(apple80211_state_data)==8 && offsetof(apple80211_state_data,state)==4 &&
                      APPLE80211_S_RUN==4);
        if (setter && id==1) return kIOReturnUnsupported;
        if (frame || size) return e.directRequest(setter,id,p,frame ? &view : nullptr);
        IOReturn result=kIOReturnUnsupported;
        IOLockLock(e.lock);
        if (!setter && id==9) {
            uint32_t bssid[4]{};
            if (s.get(125,bssid,sizeof bssid)) {
                auto &out=*static_cast<apple80211_bssid_data *>(p);
                bzero(&out,sizeof out);
                out.version=1;
                memcpy(&out.bssid,bssid+1,6);
                result=kIOReturnSuccess;
            } else result=kIOReturnNotReady;
        } else if (!setter && id==4) {
            const unsigned ch=d.channel;
            if (ch) {
                auto &out=*static_cast<apple80211_channel_data *>(p);
                bzero(&out,sizeof out);
                out.version=out.channel.version=1;
                out.channel.channel=ch;
                const auto spec=d.channelSpec.primary==ch ? d.channelSpec : wa::ChannelSpec(ch);
                uint32_t cflags=ch<=14 ? 8u : 16u;
                if (spec.widthMHz==80) cflags|=APPLE80211_C_FLAG_80MHZ;
                else if (spec.widthMHz==40)
                    cflags|=APPLE80211_C_FLAG_40MHZ|(spec.center>spec.primary ? APPLE80211_C_FLAG_EXT_ABV : 0u);
                else cflags|=APPLE80211_C_FLAG_20MHZ;
                out.channel.flags=cflags;
                result=kIOReturnSuccess;
            } else result=kIOReturnNotReady;
        }
        IOLockUnlock(e.lock);
        return result;
    }
    IOReturn dispatch(bool setter,unsigned id,void *p,unsigned index) {
        if (!parent) return kIOReturnNotReady;
        auto &probe=parent->endpoint.direct.probe;
        probe.mark(Probe::SeenLo,index);
        auto result=handle(setter,id,p);
        if (result) {
            probe.add(Probe::Refused);
            probe.set(Probe::LastRefused,id);
            probe.set(Probe::LastCode,uint32_t(result));
        } else probe.mark(Probe::AcceptedLo,index);
        return result;
    }
#include "proximity_data.inc"
    // Allocate RX packets from this interface's pool. Leave other empty system packets untouched.
    static UInt32 deferRx(OSObject *,IOSkywalkRxSubmissionQueue *,IOSkywalkPacket *const *,UInt32,void *) {
        return 0;
    }
    // 25G332 handlePeerAddIndication accepts only pending or cached peers. The system may clear both flags
    // while waiting without immediately requesting deletion.
    static bool expects(void *receiver,Mac target) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        if (!self->loop || !self->loop->inGate() || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE)) return false;
        auto *manager=self->manager();
        auto *peer=manager ? manager->findPeer(target.bytes) : nullptr;
        return peer && (peer->isWaitingToBeCached() || peer->isCachedInFw());
    }
#ifdef WA_EVENT_PROBE
    // Copy immediately inside the same native gate. Use only on verified 25G332. No borrowed objects
    // survive callbacks.
    static bool monitor(void *receiver,uint64_t (&out)[5],uint64_t (&bytes)[5],uint64_t (&rates)[3]) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        if (!self->loop || !self->loop->inGate() || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE) ||
            !self->parent) return false;
        auto *m=self->parent->getInterfaceMonitor();
        if (!m) return false;
        out[0]=m->getOutputBEPackets(); out[1]=m->getOutputBKPackets(); out[2]=m->getOutputVIPackets(); out[3]=m->getOutputVOPackets(); out[4]=m->getInputPackets();
        // The 25G332 byte table orders labels differently from packet counts. Match the corresponding
        // getter's mapping.
        bytes[0]=m->getOutputBEBytes(); bytes[1]=m->getOutputBKBytes(); bytes[2]=m->getOutputVIBytes();
        bytes[3]=m->getOutputVOBytes(); bytes[4]=m->getInputBytes();
        rates[0]=m->getLinkRate(); rates[1]=m->getEffectiveLinkRate(); rates[2]=m->getEffectiveDataTransferRate();
        return true;
    }
    static void lookup(void *receiver,Mac target,wa::tahoe::PeerReading &out) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        if (!self->loop || !self->loop->inGate() || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE)) return;
        auto *m=self->manager();
        auto *peer=m ? m->findPeer(target.bytes) : nullptr;
        if (!peer || !peer->metaCast("IO80211AWDLPeer")) return;
        auto *direct=static_cast<IO80211AWDLPeer *>(peer);
        if (!peer->isCachedInFw()) { out.status=wa::tahoe::PeerReading::Uncached; return; }
        out.sync=direct->getLastSyncReceived();
        out.copy(direct->getChanSpecSeq(),direct->getChanSpecSeqCodedLen());
    }
    static void clockReading(void *receiver,Mac target,wa::tahoe::PeerClock &out) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        if (!self->loop || !self->loop->inGate() || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE)) return;
        auto *m=self->manager();
        if (!m) return;
        out.number=m->getCurrentAWSeqNum();
        out.start=m->getAwStartFwTimeUsec();
        out.flags=wa::tahoe::PeerClock::Manager;
        auto *peer=m->findPeer(target.bytes);
        if (!peer || !peer->metaCast("IO80211AWDLPeer")) return;
        auto *direct=static_cast<IO80211AWDLPeer *>(peer);
        out.flags|=wa::tahoe::PeerClock::Found;
        out.raw=direct->getFwAFReceiveTimeStamp(); // Preserve raw getter words. Host tools reorder them.
        out.diff=direct->getLastSeenTimeDiff();
        out.counter=direct->getAWSequenceNumber();
        out.down=direct->getDownCounter();
        uint64_t ns;
        absolutetime_to_nanoseconds(direct->getLastSyncReceived(),&ns);
        out.sync=ns/1000;
    }
#endif
    static bool event(void *receiver,unsigned id,void *payload,size_t size) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        // Mounted interfaces receive domain notifications independently of peer manager creation.
        if (__atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE) ||
            (id!=APPLE80211_M_COUNTRY_CODE_CHANGED && !self->manager())) return false;
        return self->parent->postMessage(self,id,payload,size,true)==kIOReturnSuccess;
    }
    static bool action(void *receiver,const uint8_t *p,size_t n,const wa::tahoe::ActionMetadata &meta) {
        auto *self=static_cast<WhateverAirAWDL *>(receiver);
        if (n<=24 || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE) || !self->manager()) return false;
        auto *pool=self->parent->getMgmtFramePool();
        auto *buffer=pool ? pool->getBuffer() : nullptr;
        if (!buffer) return false;
        auto *body=buffer->getBytesNoCopy();
        if (!body || n-24>buffer->getCapacity()) {
            buffer->returnBuffer();
            return false;
        }
        memcpy(body,p+24,n-24);
        buffer->setLength(n-24);
        auto input=meta;
        // Buffered bpfTapInput takes ownership even on manager rejection.
        self->bpfTapInput(buffer,12,input.words,sizeof input);
        return true;
    }
public:
    bool prepare(WhateverAirController *controller,ether_addr *ea) {
        parent=controller;
        memcpy(address.bytes,ea,6);
        if (!address.valid() || !init(parent,ea,6,"awdl")) return false;
        const auto role=getInterfaceRole();
        parent->endpoint.direct.probe.set(Probe::Role,uint32_t(role));
        return role==6;
    }
    IOReturn publish() {
        auto &e=parent->endpoint;
        auto &d=e.direct;
        auto &probe=d.probe;
        loop=e.queue;
        loop->retain();
        IOLockLock(e.lock);
        d.settings.address(address);
        d.changed(e.port->radio.proximity);
        IOLockUnlock(e.lock);
        probe.set(Probe::Stage,3);
        if (!IO80211AWDLProtocol::start(parent)) return kIOReturnError;
        started=true;
        probe.set(Probe::Stage,4);
        tx=WhateverAirPacketPool::create("wa-awdl-tx",this,4096);
        rx=WhateverAirPacketPool::create("wa-awdl-rx",this,1024);
        if (!tx || !rx) return kIOReturnNoMemory;
        probe.set(Probe::Stage,5);
        queues[0]=IOSkywalkTxSubmissionQueue::withPool(tx,txDepth,0,this,acceptTransmit,nullptr,0);
        queues[1]=IOSkywalkTxCompletionQueue::withPool(tx,txDepth,0,this,nullptr,nullptr,0);
        queues[2]=IOSkywalkRxSubmissionQueue::withPool(rx,128,1,0,this,deferRx,nullptr,0);
        queues[3]=IOSkywalkRxCompletionQueue::withPool(rx,128,0,this,nullptr,nullptr,0);
        IOSkywalkPacketQueue *q[4];
        for (unsigned i=0;i<4;++i) {
            if (!queues[i]) return kIOReturnNoMemory;
            auto result=loop->addEventSource(queues[i]);
            if (result) return result;
            ++added;
            queues[i]->disable();
            q[i]=queues[i];
        }
        probe.set(Probe::Stage,6);
        IOLockLock(e.lock);
        const Mac current=address;
        IOLockUnlock(e.lock);
        RegistrationInfo info{};
        if (!initRegistrationInfo(&info,1,sizeof info) ||
            !wa::tahoe::describeProximity(info.bytes,sizeof info,"awdl",current)) return kIOReturnBadArgument;
        probe.set(Probe::Stage,7);
        registration=true;
        auto result=registerEthernetInterface(&info,q,4,tx,rx,0);
        if (result) return result;
        setRunningState(false);
        probe.set(Probe::Stage,8);
        registerService();
        identify();
        IOLockLock(e.lock);
        d.sink={this,event,action,Packets::input,Packets::complete,Packets::running,Packets::service,expects};
#ifdef WA_EVENT_PROBE
        d.sink.monitor=monitor;
        d.sink.lookup=lookup;
        d.sink.clock=clockReading;
#endif
        IOLockUnlock(e.lock);
        e.schedule();
        return kIOReturnSuccess;
    }
    bool name(char (&value)[16]) {
        if (__atomic_load_n(&retiring,__ATOMIC_ACQUIRE)) return false;
        identify();
        const auto net=getBSDInterface();
        if (!net || !ifnet_name(net)) return false;
        int n=snprintf(value,sizeof value,"%s%u",ifnet_name(net),ifnet_unit(net));
        if (n<=0 || size_t(n)>=sizeof value) return false;
        parent->endpoint.direct.probe.set(Probe::Bound,1);
        return true;
    }
    void stop(IOService *provider) override {
        if (__atomic_exchange_n(&retiring,true,__ATOMIC_ACQ_REL)) return;
        if (parent && loop) {
            auto &e=parent->endpoint;
            IOLockLock(e.lock);
            if (e.direct.sink.context==this) e.direct.sink={};
            e.direct.settings.sleep();
            e.direct.changed(e.port->radio.proximity);
            IOLockUnlock(e.lock);
            e.schedule();
        }
        if (registration) {
            registration=false;
            loop->runAction(stopPackets,this);
            deregisterEthernetInterface(0);
            loop->runAction(detachPackets,this);
        }
        while (added) {
            auto *q=queues[--added];
            q->disable();
            loop->removeEventSource(q);
        }
        for (auto &q:queues) OSSafeReleaseNULL(q);
        OSSafeReleaseNULL(tx);
        OSSafeReleaseNULL(rx);
        OSSafeReleaseNULL(loop);
        if (started) {
            started=false;
            IO80211AWDLProtocol::stop(provider);
        }
    }
    void free() override {
        if (loop) stop(getProvider());
        IO80211AWDLProtocol::free();
    }
    IOReturn setMacAddress(ether_addr &ea) override {
        if (!parent || __atomic_load_n(&retiring,__ATOMIC_ACQUIRE)) return kIOReturnNotReady;
        Mac mac{};
        memcpy(mac.bytes,&ea,6);
        if (!mac.valid()) return kIOReturnBadArgument;
        return parent->endpoint.directAddress(mac,&address) ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn isCommandProhibited(int command) override {
        return parent ? parent->isCommandProhibited(command) : kIOReturnNotReady;
    }
    void postMessage(unsigned id,void *payload,unsigned long size,bool async) override {
        if (parent && id==503 && !__atomic_load_n(&retiring,__ATOMIC_ACQUIRE)) {
            parent->endpoint.direct.probe.add(Probe::Activity);
            identify();
        }
        IO80211AWDLProtocol::postMessage(id,payload,size,async);
    }
#include <proximity.inc>
};
OSDefineMetaClassAndStructors(WhateverAirAWDL,IO80211AWDLProtocol)

IO80211VirtualInterface *WhateverAirController::createVirtualInterface(ether_addr *ea,unsigned role) {
    static_assert(APPLE80211_VIF_AWDL==6);
    if (!ea || role!=6 || !endpoint.open() || !endpoint.port || !endpoint.queue) return nullptr;
    auto *iface=new WhateverAirAWDL;
    if (iface && iface->prepare(this,ea)) return iface;
    OSSafeReleaseNULL(iface);
    return nullptr;
}

IOReturn WhateverAirController::createDirect(apple80211_virt_if_create_data *request) {
    using namespace wa::tahoe;
    using Probe=DiscoveryProbe;
    if (!endpoint.port || !endpoint.queue || !endpoint.open()) return kIOReturnNotReady;
    auto &direct=endpoint.direct;
    direct.probe.add(Probe::Creates);
    IOReturn result=kIOReturnError;
    const auto initialize=[&](const wa::MacAddress &target) {
        direct.probe.set(Probe::Stage,1);
        if (!IO80211AWDLProtocol::metaClass ||
            IO80211AWDLProtocol::metaClass->getClassSize()!=sizeof(IO80211AWDLProtocol)) return false;
        ether_addr ea{};
        memcpy(&ea,target.bytes,6);
        IO80211VirtualInterface *attached=nullptr;
        direct.probe.set(Probe::Stage,2);
        if (!attachVirtualInterface(&attached,&ea,6,false) || !attached) return false;
        auto *iface=static_cast<WhateverAirAWDL *>(attached);
        result=iface->publish();
        if (result) {
            iface->stop(this);
            iface->detach(this);
            iface->release();
            return false;
        }
        // As for STA, retain factory references in the controller until shutdown.
        proximity=iface;
        return true;
    };
    const auto name=[&](char (&s)[16]) { return proximity && proximity->name(s); };
    switch (direct.role.open(request,32,initialize,name)) {
    case RoleResult::Created:
        direct.probe.set(Probe::NameAtCreate,reinterpret_cast<const uint8_t *>(request)[16]!=0);
        result=kIOReturnSuccess;
        break;
    case RoleResult::Exists: result=17; break;
    case RoleResult::Invalid: result=kIOReturnBadArgument; break;
    case RoleResult::Busy: result=kIOReturnBusy; break;
    case RoleResult::Unsupported: result=kIOReturnUnsupported; break;
    case RoleResult::Failed: break;
    }
    direct.probe.set(Probe::CreateStatus,uint32_t(result));
    return result;
}
