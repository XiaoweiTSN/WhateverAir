// 25G332 IO80211VirtualInterface processes RX at b50 and delivers or releases initial buffered packets at
// f30/f38. All four queues, manager and pool belong to this virtual interface. STA BSD queues stay
// separate.
using Packets=wa::tahoe::DirectPackets<WhateverAirAWDL,IOSkywalkPacket,IO80211NetworkPacket>;
friend Packets;
Packets data;
static constexpr unsigned txDepth=128;
Endpoint &endpoint() { return parent->endpoint; }

static UInt32 acceptTransmit(OSObject *owner,IOSkywalkTxSubmissionQueue *queue,
                             IOSkywalkPacket *const *packets,UInt32 count,void *) {
    auto *self=static_cast<WhateverAirAWDL *>(owner);
    if (!self || !self->loop || !self->loop->inGate() || __atomic_load_n(&self->retiring,__ATOMIC_ACQUIRE) ||
        reinterpret_cast<void *>(queue)!=self->queues[0]) return 0;
    return self->data.pull(*self,packets,count);
}

void startData() {
    for (auto *q:queues) q->enable();
    setRunningState(true);
    reportLinkStatus(3,0x80);
    dequeue();
}
void stopData() {
    queues[0]->disable();
    reportLinkStatus(1,0);
    setRunningState(false);
}
void finishData() {
    for (auto *q:queues) q->disable();
}
bool dequeue() {
    return static_cast<IOSkywalkTxSubmissionQueue *>(queues[0])->requestDequeue(nullptr,1)==kIOReturnSuccess;
}
uint8_t *txBytes(IOSkywalkPacket *p,unsigned &n) {
    if (!OSDynamicCast(WhateverAirPacket,p)) return nullptr;
    n=p->getDataLength();
    return wa::tahoe::PacketStorage::frame(*p,n);
}
bool demand(Mac target) {
    // Use findOrCreateFlowQueue on demand. The system owns peer objects. Pass only addresses across
    // asynchronous boundaries.
    auto *m=manager();
    auto *peer=m ? m->findPeer(target.bytes) : nullptr;
    if (!peer) return false;
    if (peer->isCachedInFw() || peer->isWaitingToBeCached()) return true;
    auto *path=m->getP2PDataPathManager();
    return path && path->addPeerToFWCache(peer,false);
}
// On 25G332 PCIe submission calls +b60 after flow creation and completion calls +b40. One BE queue carries
// unicast. Both recheck cache. The latter already reports TX status.
bool logRequest(IOSkywalkPacket *p,void *scratch) {
    unsigned n=0;
    auto *ether=txBytes(p,n);
    if (!ether || n<54 || (*ether&1) || !scratch || !manager()) return false;
    IO80211VirtualInterface::logSkywalkTxReqPacket(static_cast<WhateverAirPacket *>(p),
        static_cast<PacketSkywalkScratch *>(scratch),ether,apple80211_wme_ac{0},true);
    return true;
}
bool report(IOSkywalkPacket *p,bool ok,void *scratch) {
    unsigned n=0;
    auto *ether=txBytes(p,n);
    if (!ether || n<54 || (*ether&1) || !scratch || !manager()) return false;
    // Map unspecified device failures to FWFail. Driver cancellations and expiry bypass this path.
    IO80211VirtualInterface::logTxCompletionPacket(static_cast<WhateverAirPacket *>(p),
        static_cast<PacketSkywalkScratch *>(scratch),ether,apple80211_wme_ac{0},
        ok ? 0 : int(0xe001820au),txDepth,false,false);
    return true;
}
bool post(IOSkywalkPacket *p) {
    return static_cast<IOSkywalkTxCompletionQueue *>(queues[1])->enqueuePackets(&p,1,0)==kIOReturnSuccess;
}

IO80211NetworkPacket *makeRx(const uint8_t *bytes,unsigned n) {
    IOSkywalkPacket *packet=nullptr;
    if (!rx || rx->allocatePacket(1,&packet,1) || !packet) return nullptr;
    auto *v=OSDynamicCast(WhateverAirPacket,packet);
    auto *queue=reinterpret_cast<IOSkywalkPacketQueue *>(queues[2]);
    if (v && !v->prepareWithQueue(queue,0,0)) {
        if (!v->setHeadroom(0) && !v->setLinkHeaderLength(14) && !v->setDataLength(n)) {
            if (auto *dst=wa::tahoe::PacketStorage::frame(*v,n)) {
                memcpy(dst,bytes,n);
                return v;
            }
        }
        v->setDataLength(0);
        v->completeWithQueue(queue,0,0);
    }
    rx->deallocatePacket(packet);
    return nullptr;
}
bool offerRx(IO80211NetworkPacket *p,bool &deferred) {
    auto *frame=wa::tahoe::PacketStorage::frame(*p,p->getDataLength());
    if (!frame || !manager()) return false;
    alignas(8) uint8_t meta[128]{};
    // The native bus checks only the low return byte. Acceptance and pending status are independent
    // outputs.
    return (IO80211VirtualInterface::inputPacket(p,reinterpret_cast<packet_info_tag *>(meta),
             reinterpret_cast<ether_header *>(frame),&deferred,false)&0xff)!=0;
}
bool finishRx(IO80211NetworkPacket *p,bool accepted) {
    IOSkywalkPacket *v=p;
    if (accepted && !__atomic_load_n(&retiring,__ATOMIC_ACQUIRE) &&
        static_cast<IOSkywalkRxCompletionQueue *>(queues[3])->enqueuePackets(&v,1,0)==kIOReturnSuccess) return true;
    v->setDataLength(0);
    v->completeWithQueue(reinterpret_cast<IOSkywalkPacketQueue *>(queues[2]),0,0);
    rx->deallocatePacket(v);
    return false;
}

struct Deferred { IO80211NetworkPacket **packets; unsigned count; bool send; };
static IOReturn finishPending(OSObject *owner,void *arg,void *,void *,void *) {
    auto &self=*static_cast<WhateverAirAWDL *>(owner);
    const auto &batch=*static_cast<const Deferred *>(arg);
    self.data.pending(self,batch.packets,batch.count,batch.send);
    return kIOReturnSuccess;
}
void returnPending(IO80211NetworkPacket **packets,unsigned count,bool send) {
    if (!loop || !packets || !count) return;
    Deferred request{packets,count,send};
    if (loop->inGate()) finishPending(this,&request,nullptr,nullptr,nullptr);
    else loop->runAction(finishPending,this,&request);
}
void sendPendingPacketsToStack(IO80211NetworkPacket **packets,unsigned count) override {
    returnPending(packets,count,true);
}
void freePendingPackets(IO80211NetworkPacket **packets,unsigned count) override {
    returnPending(packets,count,false);
}
static IOReturn stopPackets(OSObject *owner,void *,void *,void *,void *) {
    auto *self=static_cast<WhateverAirAWDL *>(owner);
    Packets::running(self,false);
    return Packets::service(self) ? kIOReturnSuccess : kIOReturnBusy;
}
static IOReturn detachPackets(OSObject *owner,void *,void *,void *,void *) {
    auto &self=*static_cast<WhateverAirAWDL *>(owner);
    self.data.detached(self);
    return kIOReturnSuccess;
}
