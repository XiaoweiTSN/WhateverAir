#pragma once

// Pair the independent system BSD interface here only. IODeferBSDAttach prevents a second ifnet. Verify
// pairing, publication and actual traffic independently.
class WhateverAirBSD final : public IOEthernetInterface {
    OSDeclareDefaultStructors(WhateverAirBSD)
    wa::tahoe::Endpoint *live = nullptr;
    enum Stage : uint32_t { New, Attaching, Live, DetachPending, Detaching, Detached, Held };
    uint32_t stage = New;
    bool paired = false;

    bool move(uint32_t from, uint32_t to) {
        return __atomic_compare_exchange_n(&stage, &from, to, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    IOReturn reject(uint32_t where, IOReturn error) {
        __atomic_store_n(&stage, Detached, __ATOMIC_RELEASE);
        live->shutdown();
        live->mark(where, error);
        return error;
    }
    bool detachLink(IOOptionBits options, void *param) {
        live->port->detach();
        // A command gate can fail after pairing. Check the ifnet actually held by the system.
        IOReturn result = kIOReturnSuccess;
        if (live->stopped()) result = kIOReturnNotReady;
        else if (live->infra->getBSDInterface() || __atomic_load_n(&paired, __ATOMIC_ACQUIRE))
            result = live->sync(wa::tahoe::Endpoint::Action::Unpair, getIfnet());
        if (result) {
            __atomic_store_n(&stage, Held, __ATOMIC_RELEASE);
            live->mark(7, result);
            return false;
        }
        __atomic_store_n(&paired, false, __ATOMIC_RELEASE);
        IOEthernetInterface::detachFromDataLinkLayer(options, param);
        __atomic_store_n(&stage, Detached, __ATOMIC_RELEASE);
        return true;
    }

    bool configure(ifnet_t net) {
        auto *name = ifnet_name(net);
        auto unit = ifnet_unit(net);
        char label[IFNAMSIZ]{};
        if (!name) return false;
        const int length = snprintf(label, sizeof label, "%s%u", name, unit);
        if (length <= 0 || static_cast<size_t>(length) >= sizeof label) return false;
        uint8_t internal = 0;
        auto *infra = live->infra;
        wa::MacAddress active{};
        if (!live->currentAddress(active.bytes) ||
            !wa::tahoe::StationIO::applyAddress(*this,*infra,net,active)) return false;
        return infra->setProperty("built-in", &internal, sizeof internal) &&
               infra->setProperty("IOInterfaceName", label) &&
               infra->setProperty(kIOInterfaceUnit, unit, 32) &&
               infra->setProperty(kIOInterfaceNamePrefix, name);
    }

public:
    bool bind(wa::tahoe::Endpoint *e) {
        live = e;
        return IOEthernetInterface::init(e->controller);
    }
    IOService *getProvider() const override {
        // Use the controller before attachment. After pairing, Skywalk clients need the corresponding
        // native interface.
        if (__atomic_load_n(&paired, __ATOMIC_ACQUIRE)) return live->infra;
        return IOEthernetInterface::getProvider();
    }
    IOReturn attachToDataLinkLayer(IOOptionBits options, void *param) override {
        if (!live || live->closed() || !move(New, Attaching))
            return kIOReturnNotReady;
        live->mark(1);
        if (!live->current() || live->queue->inGate() || live->queue->onThread() ||
            getController() != live->controller || !setInterfaceSubType(3)) {
            return reject(1, kIOReturnNotReady);
        }
        const auto base = IOEthernetInterface::attachToDataLinkLayer(options, param);
        if (base) return reject(2, base);
        auto net = getIfnet();
        const bool ready = net && !live->closed() && configure(net);
        const auto result = ready ? live->sync(wa::tahoe::Endpoint::Action::Pair, net) : kIOReturnError;
        if (result || live->closed()) {
            live->shutdown();
            const auto error = result ? result : kIOReturnNotReady;
            if (detachLink(options, param)) live->mark(ready ? 4 : 3, error);
            return error;
        }
        live->port->attach(this,net,live->infra);
        __atomic_store_n(&paired, true, __ATOMIC_RELEASE);
        __atomic_store_n(&live->available, true, __ATOMIC_RELEASE);
        live->mark(5);
        live->infra->registerService();
        live->mark(6);
        if (!move(Attaching, Live)) {
            // registerService may trigger synchronous teardown. This attach owns the single pairing
            // cleanup.
            if (move(DetachPending, Detaching) && detachLink(options, param)) live->mark(8);
            return kIOReturnNotReady;
        }
        return kIOReturnSuccess;
    }
    void detachFromDataLinkLayer(IOOptionBits options, void *param) override {
        if (!live) return;
        live->shutdown();
        if (move(Attaching, DetachPending) || !move(Live, Detaching)) return;
        if (detachLink(options, param)) live->mark(8);
    }
};

IONetworkInterface *WhateverAirController::createInterface() {
    if (!endpoint.infra || endpoint.closed() || !__atomic_load_n(&creating, __ATOMIC_ACQUIRE) ||
        __atomic_exchange_n(&created, true, __ATOMIC_ACQ_REL)) return nullptr;
    auto *net = new WhateverAirBSD;
    if (net && !net->bind(&endpoint)) OSSafeReleaseNULL(net);
    return net;
}

OSDefineMetaClassAndStructors(WhateverAirBSD, IOEthernetInterface)
