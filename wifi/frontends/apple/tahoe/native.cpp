#include "registration.hpp"
#include "gate.hpp"
#include <tahoe/io80211_infra.h>
#include <IOKit/IOLib.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/network/IOOutputQueue.h>
#include <net/if.h>
#include <net/kpi_interface.h>
#include "channels.hpp"
#include "hardware_address.hpp"
#include "identity.hpp"
#include "station_endpoint.hpp"
#ifdef WA_AWDL
#include <tahoe/io80211_awdl.h>
#include "packet_abi.hpp"
#include "direct_packets.hpp"
class WhateverAirAWDL;
#endif
void wa::tahoe::setFastlaneCapable(IO80211InfraProtocol *iface,bool capable) {
    iface->setFastlaneCapable(capable);
}
IOReturn wa::tahoe::readArpImage(IO80211InfraProtocol *iface,void *out,bool garp) {
    return iface->getArpKeepAliveData(*static_cast<apple80211_arp_keepalive_data *>(out),garp);
}
#include "platform/placement.hpp"

// 25G332 only. Verify layouts, tables and imports at build time and base sizes at runtime. Avoid private
// factory offsets and leave system allocation records untouched.
static_assert(sizeof(IO80211Controller) == 0x128 && sizeof(IO80211InfraProtocol) == 0x130);
static_assert(sizeof(ether_addr) == 6 && sizeof(IOEthernetAddress) == 6);
static_assert(sizeof(IOSkywalkEthernetInterface::RegistrationInfo) == 0x130);
static_assert(sizeof(CCStreamOptions) == 0x358 && sizeof(CCPipeOptions) == 0x350);

namespace {
// The system creates the command gate for the controller's lifetime.
IOReturn wifiRun(void *gate, OSObject *owner, wa::tahoe::GateAction action,
                 void *a, void *b, void *c, void *d) {
    return static_cast<IO80211CommandGate *>(gate)->runAction(owner, action, a, b, c, d);
}
} // namespace

class WhateverAirController final : public IO80211Controller {
    OSDeclareDefaultStructors(WhateverAirController)
    IO80211WorkQueue *queue = nullptr;
    IOEthernetAddress mac{};
    wa::RadioDescription description{};
    CCPipe *logs = nullptr, *snapshots = nullptr;
    CCLogStream *logger = nullptr;
    CCDataStream *faults = nullptr;
    CCFaultReporter *core = nullptr;
    CommonFaultReporter *reporter = nullptr;
    bool started = false, creating = false, created = false;

    // Store large options on the service to save kernel stack. Zero separately for each synchronous
    // factory.
    CCPipeOptions pipeOptions{};
    CCStreamOptions streamOptions{};
    bool pipe(IOService &owner, CCPipe *&out, bool log) {
        auto &p = pipeOptions;
        bzero(&p, sizeof p);
        // Match the system factory options. Direct CCDataPipe construction takes different settings.
        p.pipe_type = log ? 0 : 0x200000001ULL;
        p.log_data_type = log ? 1 : 2;
        p.pipe_size = log ? 0x200000 : 128;
        if (log) {
            p.min_log_size_notify = 0xccccc;
            p.notify_threshold = 1000;
            p.fileLimit = 0x1000000;
            p.fileCount = 2;
        }
        const char *name = log ? "DriverLogs" : "StateSnapshots";
        strlcpy(p.file_name, name, sizeof p.file_name);
        strlcpy(p.name, log ? "wlan0" : "0", sizeof p.name);
        strlcpy(p.directory_name, "WiFi", sizeof p.directory_name);
        out = CCPipe::withOwnerNameCapacity(&owner, "org.whateverair.mediatek", name, &p);
        return out && out->metaCast(log ? "CCLogPipe" : "CCDataPipe") && out->startPipe();
    }
public:
    bool prepare(IOService &owner, IO80211WorkQueue *loop, const uint8_t (&address)[6],
                 const wa::RadioDescription &info, wa::tahoe::NativeTrace &trace) {
        description=info;
        queue = loop;
        memcpy(&mac, address, sizeof mac);
        trace.step = "log-pipe";
        if (!pipe(owner, logs, true)) return false;
        trace.step = "log-stream";
        auto *stream = CCStream::withPipeAndName(logs, "WhateverAir", &streamOptions);
        logger = OSDynamicCast(CCLogStream, stream);
        if (!logger) return false;
        trace.step = "fault-pipe";
        if (!pipe(owner, snapshots, false)) return false;
        trace.step = "fault-stream";
        streamOptions.stream_type = 1;
        streamOptions.console_level = UINT64_MAX;
        stream = CCStream::withPipeAndName(snapshots, "FaultReporter", &streamOptions);
        faults = OSDynamicCast(CCDataStream, stream);
        if (!faults) return false;
        trace.step = "fault-core";
        core = CCFaultReporter::withStreamWorkloop(faults, queue);
        if (!core) return false;
        trace.step = "fault-reporter";
        reporter = IO80211FaultReporter::allocWithParams(core);
        if (!OSDynamicCast(CommonFaultReporter, reporter)) return false;
        trace.capture = 1;
        trace.step = "controller-init";
        if (!IO80211Controller::init(nullptr)) return false;
        trace.step = "controller-attach";
        if (!attach(&owner) || getProvider() != &owner || isInactive() || owner.isInactive() ||
            owner.getWorkLoop() != queue || queue->inGate() || queue->onThread()) return false;
        trace.step = "controller-start";
        IOLog("WhateverAir: native controller start\n");
        if (!IO80211Controller::start(&owner)) return false;
        __atomic_store_n(&started, true, __ATOMIC_RELEASE);
        trace.controller = 1;
        trace.step = "media";
        if (!prepareMedia()) return false;
        trace.step = "gate";
        void *gate = IO80211Controller::getIO80211CommandGate();
        return !getPrimarySkywalkInterface() && wa::tahoe::checkGate(gate, this, queue, wifiRun, trace);
    }
    bool start(IOService *) override { return false; }
    void stop(IOService *provider) override {
        endpoint.seal();
        if (__atomic_exchange_n(&started, false, __ATOMIC_ACQ_REL))
            IO80211Controller::stop(provider);
    }
    IOWorkLoop *getWorkLoop() const override { return queue; }
    IO80211WorkQueue *getWorkQueue() const override { return queue; }
    bool createWorkLoop() override { return queue != nullptr; }
    bool createWorkQueue() override { return queue != nullptr; }
    CCLogStream *getLogger() const override { return logger; }
    CommonFaultReporter *getFaultReporterFromDriver() override { return reporter; }
    IOReturn getHardwareAddress(IOEthernetAddress *address) override {
        if (!address) return kIOReturnBadArgument;
        // WCL caches this address at firmware readiness. Private addresses update only interface and
        // firmware.
        *address = mac;
        return kIOReturnSuccess;
    }
    wa::tahoe::Endpoint endpoint{};
#ifdef WA_AWDL
    WhateverAirAWDL *proximity=nullptr;
    IO80211VirtualInterface *createVirtualInterface(ether_addr *,unsigned) override;
    IOReturn createDirect(apple80211_virt_if_create_data *);
#endif
    IONetworkInterface *createInterface() override;
    bool connect(IONetworkInterface **out) {
        __atomic_store_n(&creating, true, __ATOMIC_RELEASE);
        const bool ok = IONetworkController::attachInterface(out, false);
        __atomic_store_n(&creating, false, __ATOMIC_RELEASE);
        return ok;
    }
#include "station_media.inc"
    bool disconnected() { return publishCarrier(false); }
    bool configureInterface(IONetworkInterface *net) override {
        return IONetworkController::configureInterface(net) &&
               wa::tahoe::StationIO::configureOutput(*net);
    }
    IOReturn outputStart(IONetworkInterface *net, IOOptionBits) override {
        return endpoint.outputStart(net);
    }
    IOReturn setMulticastMode(bool enabled) override {
        if (!endpoint.port || endpoint.closed()) return kIOReturnNotReady;
        endpoint.port->multicastMode(enabled);
        return kIOReturnSuccess;
    }
    IOReturn setMulticastList(IOEthernetAddress *addresses, UInt32 n) override {
        if (!endpoint.port || endpoint.closed()) return kIOReturnNotReady;
        return endpoint.port->multicastList(addresses,n,false) ? kIOReturnSuccess : kIOReturnBadArgument;
    }
    IOReturn setMulticastList(const ether_addr *addresses, unsigned n) override {
        if (!endpoint.port || endpoint.closed()) return kIOReturnNotReady;
        return endpoint.port->multicastList(addresses,n,true) ? kIOReturnSuccess : kIOReturnBadArgument;
    }
    static bool carrier(IO80211Controller *device, bool up) {
        return static_cast<WhateverAirController *>(device)->publishCarrier(up);
    }
    using IO80211Controller::enable;
    using IO80211Controller::disable;
    IOReturn enable(IONetworkInterface *net) override {
        return net && endpoint.open() && endpoint.enabled() ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn disable(IONetworkInterface *) override { return kIOReturnSuccess; }
    UInt32 outputPacket(mbuf_t packet, void *) override {
        // outputStart alone produces in pull mode. Unexpected legacy entry still transfers ownership.
        if (endpoint.port) endpoint.port->unexpectedPush();
        if (packet) freePacket(packet);
        return kIOReturnOutputDropped;
    }
    const OSString *newVendorString() const override { return OSString::withCString(description.identity.vendor); }
    const OSString *newModelString() const override { return OSString::withCString(description.identity.model); }
    IOReturn isCommandProhibited(int) override {
        return endpoint.commands() ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn configureReport(IOReportChannelList *, unsigned, void *, void *) override {
        return kIOReturnUnsupported;
    }
    IOReturn updateReport(IOReportChannelList *, unsigned, void *, void *) override {
        return kIOReturnUnsupported;
    }
    SInt32 handleCardSpecific(IO80211SkywalkInterface *, unsigned long, void *, bool) override {
        return kIOReturnUnsupported;
    }
    IOReturn version(apple80211_version_data *out, const char *name) {
        if (!out) return kIOReturnBadArgument;
        endpoint.query();
        bzero(out, sizeof *out);
        out->version = APPLE80211_VERSION;
        out->string_len = static_cast<uint16_t>(strlcpy(out->string, name, sizeof out->string));
        return kIOReturnSuccess;
    }
    IOReturn getDRIVER_VERSION(IO80211SkywalkInterface *, apple80211_version_data *out) override {
        return version(out, "WhateverAir");
    }
    IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface *, apple80211_version_data *out) override {
        return version(out, description.identity.hardwareVersion);
    }
    IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface *, apple80211_capability_data *out) override {
        if (!out) return kIOReturnBadArgument;
        endpoint.query();
        wa::tahoe::capabilityMessage(*out,description);
        endpoint.capabilitiesRead();
        return kIOReturnSuccess;
    }
    IOReturn getPOWER(IO80211SkywalkInterface *, apple80211_power_data *out) override {
        if (!out) return kIOReturnBadArgument;
        endpoint.query();
        bzero(out, sizeof *out);
        out->version = APPLE80211_VERSION;
        out->num_radios = 1;
        out->power_state[0] = endpoint.enabled();
        return kIOReturnSuccess;
    }
    IOReturn setPOWER(IO80211SkywalkInterface *, apple80211_power_data *arg) override {
        if (!arg || arg->version != APPLE80211_VERSION || !arg->num_radios ||
            arg->num_radios > APPLE80211_MAX_RADIO || arg->power_state[0] > 1) return kIOReturnBadArgument;
        if (!endpoint.gated() || !endpoint.open()) return kIOReturnNotReady;
        const bool on = arg->power_state[0] == 1;
        endpoint.switchPower(on);
        return kIOReturnSuccess;
    }
    IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *out) override {
        const auto result=endpoint.countryCode(out);
#ifdef WA_EVENT_PROBE
        endpoint.regionReads.record(result);
#endif
        return result;
    }
    IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *p) override {
        if (!p) return kIOReturnBadArgument;
        const char cc[]={p->cc[0],p->cc[1]};
        const auto result=endpoint.setCountry(p->version,cc);
#ifdef WA_EVENT_PROBE
        endpoint.regionWrites.record(result);
#endif
        return result;
    }
    IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface *, apple80211_debug_command *) override {
        return kIOReturnUnsupported;
    }
};

class WhateverAirInfra final : public IO80211InfraProtocol {
    OSDeclareDefaultStructors(WhateverAirInfra)
public:
    wa::tahoe::Endpoint *live = nullptr;
#ifdef WA_AWDL
    IOReturn setVIRTUAL_IF_CREATE(apple80211_virt_if_create_data *request) override {
        if (!live || !live->open()) return kIOReturnNotReady;
        return static_cast<WhateverAirController *>(live->controller)->createDirect(request);
    }
#endif
    bool attach(IOService *parent) override {
        return live && parent == live->controller && IO80211InfraProtocol::attach(parent);
    }
    bool start(IOService *parent) override {
        return live && parent == live->controller && !live->closed() &&
               IO80211InfraProtocol::start(parent);
    }
    void stop(IOService *parent) override {
        if (live) live->seal();
        IO80211InfraProtocol::stop(parent);
    }
    IOReturn isCommandProhibited(int command) override {
        return live ? live->controller->isCommandProhibited(command) : kIOReturnNotReady;
    }
    IOReturn enable(unsigned) override {
        return live && live->commands() && live->enabled() ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn disable(unsigned) override { return live ? kIOReturnSuccess : kIOReturnNotReady; }
    IOReturn setMacAddress(mloAddrArray &addresses) override {
        // Tahoe uses the primary link only. The first six array bytes match the current interface address.
        return live ? live->changeAddress(&addresses,6) : kIOReturnNotReady;
    }
    IOReturn getOP_MODE(apple80211_opmode_data *out) override {
        if (!out || !live) return kIOReturnBadArgument;
        live->query();
        bzero(out, sizeof *out);
        out->version = APPLE80211_VERSION;
        out->op_mode = APPLE80211_M_STA;
        return kIOReturnSuccess;
    }
    IOReturn getHW_ADDR(apple80211_hw_mac_address *out) override {
        return live ? wa::tahoe::hardwareAddress(*live,out) : kIOReturnBadArgument;
    }
    IOReturn getSUPPORTED_CHANNELS(apple80211_sup_channel_data *out) override {
        if (!out || !live) return kIOReturnBadArgument;
        if (!live->port) return kIOReturnNotReady;
        live->query(true);
        bzero(out, sizeof *out);
        out->version = APPLE80211_VERSION;
        IOLockLock(live->lock);
        const auto &map=live->map();
        static_assert(sizeof(out->supported_channels)/sizeof(out->supported_channels[0])>=64);
        out->num_channels=map.count;
        for (unsigned i=0; i<map.count; ++i) live->fillChannel(out->supported_channels[i],map.rules[i],map);
        IOLockUnlock(live->lock);
        return kIOReturnSuccess;
    }
    IOReturn getHW_SUPPORTED_CHANNELS(apple80211_sup_channel_data *out) override {
        return getSUPPORTED_CHANNELS(out);
    }
    template<class Info>
    IOReturn channels(void *data) {
        if (!data || !live || reinterpret_cast<uintptr_t>(data) % alignof(Info))
            return kIOReturnBadArgument;
        if (!live->port) return kIOReturnNotReady;
        live->query(true);
        bzero(data, sizeof(Info));
        IOLockLock(live->lock);
        wa::tahoe::describe(*static_cast<Info *>(data),live->map());
        IOLockUnlock(live->lock);
        return kIOReturnSuccess;
    }
    IOReturn getCHANNELS_INFO(apple80211_channels_info *data) override {
        return channels<wa::tahoe::SystemChannels>(data);
    }
    IOReturn getWCL_CHANNELS_INFO(apple80211ChannelInfo *data) override {
        return channels<wa::tahoe::WclChannels>(data);
    }
    IOReturn setWCL_SCAN_REQ(apple80211ScanRequest *req) override {
        return live ? live->scan(req) : kIOReturnNotReady;
    }
    IOReturn setWCL_SCAN_ABORT(void *) override {
        return live ? live->cancel() : kIOReturnNotReady;
    }
    void postMessage(unsigned id, void *data, unsigned long length, bool wcl) override {
        IO80211InfraProtocol::postMessage(id, data, length, wcl);
        if (live && !live->stopped() && live->gated()) {
            live->menu.received(id);
            if (id==49 || id==237 || id==213 || id==214 || id==216) live->update();
        }
    }
    bool initialize(IOService *owner, ether_addr &address) {
        return IO80211InfraInterface::init() && IO80211SkywalkInterface::init(owner, &address);
    }
    bool isolated() const {
        return !getProvider() && !isInactive() && !getBSDInterface();
    }
    bool vacant() const {
        return mExpansionData && mExpansionData2 && isolated() &&
               !mExpansionData->fRegistrationInfo && !mExpansionData2->fRegistrationInfo;
    }
    void observeUnsupported(unsigned id) {
        if (live) live->unsupported(id);
    }
    void observeRadioRequest(unsigned id,const void *data) {
#ifdef WA_EVENT_PROBE
        if (live) live->observeRadioRequest(id,data);
#else
        (void)id;
        (void)data;
#endif
    }
#include "station_methods.inc"
#include "unsupported.inc"
};

#include "bsd.hpp"
#include "publication.hpp"
static_assert(sizeof(WhateverAirController) < 65536);

OSDefineMetaClassAndStructors(WhateverAirController, IO80211Controller)
OSDefineMetaClassAndStructors(WhateverAirInfra, IO80211InfraProtocol)
#ifdef WA_AWDL
#include "proximity_native.inc"
#endif

namespace wa::tahoe {
namespace {

UInt32 refuseTx(OSObject *, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *, UInt32, void *) {
    return 0;
}

class Unpublished {
    Native &n;
    ether_addr mac{};
    IOSkywalkEthernetInterface::RegistrationInfo info{};
    WhateverAirInfra *net() const { return static_cast<WhateverAirInfra *>(n.infra); }
    IOSkywalkPacketQueue *tx() const { return static_cast<IOSkywalkPacketQueue *>(n.tx); }
    IOSkywalkPacketQueue *rx() const { return static_cast<IOSkywalkPacketQueue *>(n.rx); }
    IOSkywalkPacketBufferPool *pool() const { return static_cast<IOSkywalkPacketBufferPool *>(n.pool); }
public:
    Unpublished(Native &native, const uint8_t (&address)[6]) : n(native) {
        memcpy(&mac, address, sizeof mac);
    }
    bool init() {
        n.infra = new WhateverAirInfra;
        return n.infra && net()->initialize(n.controller, mac);
    }
    void abandon() {
        // System references can appear between initialization stages. Avoid normal teardown on incomplete
        // objects.
        n.trace.held = n.infra != nullptr;
    }
    bool pristine() const { return net()->vacant(); }
    bool prepare() {
        net()->setInterfaceRole(1);
        net()->setInterfaceId(1);
        if (net()->getInterfaceRole() != 1) return false;
        net()->deferBSDAttach(true);
        if (!net()->initRegistrationInfo(&info, 1, sizeof info)) return false;
        memcpy(info.bytes + 0x108, &mac, sizeof mac);
        return net()->setProperty("IODeferBSDAttach", true);
    }
    bool createPool() {
        const IOSkywalkPacketBufferPool::PoolOptions options{64, 64, 2048, 1, 4096, 0, 0};
        n.pool = IOSkywalkPacketBufferPool::withName("WhateverAir", nullptr, 0, &options);
        return n.pool && n.pool->metaCast("IOSkywalkPacketBufferPool");
    }
    bool createTx() {
        n.tx = IOSkywalkTxSubmissionQueue::withPool(pool(), 8, 0, net(), refuseTx, nullptr, 0);
        return n.tx && n.tx->metaCast("IOSkywalkTxSubmissionQueue");
    }
    bool createRx() {
        n.rx = IOSkywalkRxCompletionQueue::withPool(pool(), 8, 0, net(), nullptr, nullptr, 0);
        return n.rx && n.rx->metaCast("IOSkywalkRxCompletionQueue");
    }
    uint32_t install() {
        IOLog("WhateverAir: native registration\n");
        IOSkywalkPacketQueue *queues[] = {tx(), rx()};
        return static_cast<uint32_t>(net()->registerEthernetInterface(&info, queues, 2, pool(), pool(), 0));
    }
    bool linked() {
        auto *a = tx()->getQueueSet(), *b = rx()->getQueueSet();
        auto *i = net();
        n.trace.pair = (a ? 1u : 0) | (b ? 2u : 0) | (a && a == b ? 4u : 0) |
                       (tx()->getInterface() == i ? 8u : 0) | (rx()->getInterface() == i ? 16u : 0) |
                       (i->mExpansionData && i->mExpansionData->fRegistrationInfo ? 32u : 0) |
                       (i->mExpansionData2 && i->mExpansionData2->fRegistrationInfo ? 64u : 0);
        return n.trace.pair == 127 && i->isolated();
    }
    uint32_t remove() {
        IOLog("WhateverAir: native deregistration\n");
        if (!net()->isolated()) return static_cast<uint32_t>(kIOReturnBusy);
        return static_cast<uint32_t>(net()->deregisterEthernetInterface(0));
    }
    bool isDetached() {
        return net()->vacant() && !tx()->getQueueSet() && !rx()->getQueueSet() &&
               !tx()->getInterface() && !rx()->getInterface();
    }
    void release() {
        OSSafeReleaseNULL(n.rx);
        OSSafeReleaseNULL(n.tx);
        OSSafeReleaseNULL(n.pool);
        OSSafeReleaseNULL(n.infra);
    }
};

template <class T>
bool sameSize() {
    return T::metaClass && T::metaClass->getClassSize() == sizeof(T);
}

} // namespace

void Native::run(IOService &owner, const uint8_t (&address)[6], const RadioDescription &info) {
    trace.step = "description";
    if (!canPublish(info)) return;
    trace.step = "layout";
    trace.layout = (sameSize<IO80211Controller>() ? 1u : 0) | (sameSize<IO80211WorkQueue>() ? 2u : 0) |
                   (sameSize<IO80211InfraInterface>() ? 4u : 0) | (sameSize<IO80211InfraProtocol>() ? 8u : 0) |
                   (sameSize<IO80211SkywalkInterface>() ? 16u : 0) | (sameSize<IOSkywalkNetworkInterface>() ? 32u : 0) |
                   (sameSize<IOSkywalkEthernetInterface>() ? 64u : 0) | (sameSize<IOSkywalkInterface>() ? 128u : 0);
    if (trace.layout != 255) return;
    trace.step = "queue";
    auto *q = IO80211WorkQueue::workQueue();
    if (!q) return;
    __atomic_store_n(&loop, static_cast<IOWorkLoop *>(q), __ATOMIC_RELEASE);
    if (q->inGate() || q->onThread() || owner.getWorkLoop() != q) return;
    trace.queue = 1;
    trace.step = "controller";
    auto *child = new WhateverAirController;
    if (!child) return;
    // Keep controller, queue and logging dependencies resident while system objects remain active.
    controller = child;
    if (!child->prepare(owner, q, address, info, trace)) return;
    trace.step = "bsd-ready";
    auto *resources = IOService::getResourceService();
    // The pool factory may await IOBSD. Never wait for system startup on the matching thread.
    if (!resources || !resources->getProperty("IOBSD") || q->inGate() || q->onThread() ||
        owner.isInactive() || child->isInactive()) return;
    trace.step = "bsd-layout";
    if (!sameSize<IOEthernetInterface>()) return;
    Unpublished registration(*this, address);
    registerInterface(registration, trace);
}

// Publish the newly registered interface directly. Only registration failure unwinds an unpublished object.
void Native::launch(IOService &owner, Radio &radio) {
    trace.step="station-memory";
    auto *space=IOMallocZero(sizeof(StationIO));
    if (!space) return;
    auto *io=new(Placement{space}) StationIO(radio);
    if (io->prepare()) {
        trace.step="station-boot";
        if (io->startRadio()) {
            run(owner,radio.address,radio.description());
            auto *parent=static_cast<WhateverAirController *>(controller);
            auto *net=static_cast<WhateverAirInfra *>(infra);
            if (trace.linked && trace.gate && !trace.held && parent && net && loop && !bsd &&
                !loop->inGate() && !loop->onThread() && !owner.isInactive() && !parent->isInactive()) {
                auto &endpoint=parent->endpoint;
                owner.setProperty("WAPublishStep","workers");
                if (endpoint.setup(owner,*parent,*net,wifiRun,*io,WhateverAirController::carrier)) {
                    publishInterface(owner,*parent,*net,bsd);
                    // One device task handles publication and exit. Registration inside publish may
                    // synchronously trigger scanning.
                    endpoint.begin();
                    return;
                }
                if (endpoint.device) thread_call_free(endpoint.device);
                if (endpoint.lock) IOLockFree(endpoint.lock);
                endpoint.port=nullptr;
            }
            radio.stop(Cause::Offline);
        }
    }
    radio.observe();
    if (io->txLock) IOSimpleLockFree(io->txLock);
    if (io->rxLock) IOLockFree(io->rxLock);
    io->~StationIO();
    IOFree(space,sizeof(StationIO));
}

} // namespace wa::tahoe
