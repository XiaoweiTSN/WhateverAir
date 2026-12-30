// Generate Clang layouts and IR to check actual dispatch slots without creating or calling kernel objects.
#include <tahoe/io80211_infra.h>
#include <tahoe/io80211_awdl.h>
#include <IOKit/network/IOEthernetInterface.h>
static_assert(sizeof(IO80211Controller) == 0x128, "controller");
static_assert(sizeof(IOSkywalkInterface) == 0xb0, "skywalk");
static_assert(sizeof(IOSkywalkNetworkInterface) == 0xe0, "network");
static_assert(sizeof(IOSkywalkEthernetInterface) == 0x120, "ethernet");
static_assert(sizeof(IO80211SkywalkInterface) == 0x128, "wifi");
static_assert(sizeof(IO80211InfraInterface) == 0x130, "infra interface");
static_assert(sizeof(IO80211InfraProtocol) == 0x130, "infra protocol");
static_assert(sizeof(apple80211_key) == 0x94, "key");

// GET/SET 51 on 25G332 reads all of eax. A bool cannot represent the result.
static_assert(__is_same(decltype(((IO80211Controller *)nullptr)->isCommandProhibited(51)), IOReturn));
static_assert(__is_same(decltype(((IO80211SkywalkInterface *)nullptr)->isCommandProhibited(51)), IOReturn));
extern "C" IOReturn blocked(IO80211Controller *c) { return c->isCommandProhibited(0); }
extern "C" IOReturn scan(IO80211InfraProtocol *i, apple80211ScanRequest *r) {
    return i->setWCL_SCAN_REQ(r);
}
extern "C" IOReturn cancel(IO80211InfraProtocol *i, void *r) { return i->setWCL_SCAN_ABORT(r); }
extern "C" void stop(IO80211AWDLProtocol *i, IOService *s) { i->stop(s); }
extern "C" IOReturn awdl(IO80211AWDLProtocol *i, apple80211_awdl_sync_params *r) {
    return i->getAWDL_SYNC_PARAMS(r);
}
extern "C" IOReturn key(IO80211InfraProtocol *i, apple80211_key *k) { return i->setCIPHER_KEY(k); }

// Dispatch through the instance when the system returns a base pointer. Never call the abstract implementation directly.
extern "C" IO80211Buffer *takeBuffer(IO80211BufferPool *p) { return p->getBuffer(); }
extern "C" void giveBuffer(IO80211Buffer *b) { b->returnBuffer(); }
extern "C" void length(IO80211Buffer *b) { b->setLength(0); }
extern "C" unsigned long capacity(IO80211Buffer *b) { return b->getCapacity(); }
extern "C" void *bytes(IO80211Buffer *b) { return b->getBytesNoCopy(); }
extern "C" IOReturn sendMail(IO80211PostOffice *p) { return p->sendMail(nullptr,0,nullptr,0,false); }
extern "C" IOReturn runGate(IO80211CommandGate *g) {
    return g->runAction(nullptr,nullptr,nullptr,nullptr,nullptr,nullptr);
}
extern "C" uint32_t sequence(IO80211AWDLPeerManager *m) { return m->getCurrentAWSeqNum(); }
extern "C" IOReturn pullTx(IOSkywalkTxSubmissionQueue *q) { return q->requestDequeue(nullptr,0); }
extern "C" IOReturn pushTx(IOSkywalkTxCompletionQueue *q) { return q->enqueuePackets(nullptr,0,0); }
extern "C" IOReturn pushRx(IOSkywalkRxCompletionQueue *q) { return q->enqueuePackets(nullptr,0,0); }
extern "C" bool startCapture(CCPipe *p) { return p->startPipe(); }
