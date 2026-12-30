// Lilu and Darwin entry point for the WhateverBT patcher.
// Host-testable headers and bridge.hpp handle matching, page tracking, HCI filtering, 0x043D mSBC substitution and lock ordering.
#define LILU_CUSTOM_IOKIT_INIT

#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>

#include "bridge.hpp"

class EXPORT WhateverBTPatcher : public IOService {
    OSDeclareDefaultStructors(WhateverBTPatcher)
public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    bool serializeProperties(OSSerialize *s) const override;
};

#define super IOService
OSDefineMetaClassAndStructors(WhateverBTPatcher, IOService)

bool ADDPR(startSuccess) = false;
uint32_t ADDPR(debugPrintDelay) = 0;
bool ADDPR(debugEnabled) = false;

namespace {

bt::patch::Bridge gBridge{};
mach_vm_address_t gOldCsValidatePage = 0;
mach_vm_address_t gOldHostDeviceRequest = 0;
mach_vm_address_t gOldHostPipeIoAsync = 0;
mach_vm_address_t gOldHostPipeIoSync = 0;

uint64_t monotonicNs() {
    uint64_t abstime = 0;
    uint64_t ns = 0;
    clock_get_uptime(&abstime);
    absolutetime_to_nanoseconds(abstime, &ns);
    return ns;
}

bool isBluetoothdProcess() {
    char name[32]{};
    proc_selfname(name, static_cast<int>(sizeof(name)));
    return strcmp(name, "bluetoothd") == 0;
}

const char *kUsbHostPath[] = {
    "/System/Library/Extensions/IOUSBHostFamily.kext/Contents/MacOS/IOUSBHostFamily"
};

KernelPatcher::KextInfo kUsbHostInfo{
    "com.apple.iokit.IOUSBHostFamily",
    kUsbHostPath,
    1,
    {true, true},
    {},
    KernelPatcher::KextInfo::Unloaded
};

void onCsValidatePage(vnode_t vp, memory_object_t pager, memory_object_offset_t pageOffset,
                      const void *data, int *validatedP, int *taintedP, int *nxP) {
    auto orig = FunctionCast(onCsValidatePage, gOldCsValidatePage);
    gBridge.handleValidatePage(orig, vp, pager, pageOffset, data, validatedP, taintedP, nxP);
}

IOReturn onHostDeviceRequest(void *that, IOService *provider,
                             StandardUSB::DeviceRequest &request, void *data,
                             IOMemoryDescriptor *descriptor, unsigned int &length,
                             IOUSBHostCompletion *completion, unsigned int timeout) {
    auto orig = FunctionCast(onHostDeviceRequest, gOldHostDeviceRequest);
    uint16_t addr = 0;
    if (that != nullptr) {
        if (auto *dev = OSDynamicCast(IOUSBHostDevice, static_cast<IOService *>(that)))
            addr = dev->getAddress();
    }
    return gBridge.handleDeviceRequest(
        orig, that, provider, request, data, descriptor, length, completion, timeout, addr);
}

IOReturn onHostPipeIoAsync(void *that, IOMemoryDescriptor *buffer, uint32_t length,
                           IOUSBHostCompletion *completion, uint32_t timeout) {
    auto orig = FunctionCast(onHostPipeIoAsync, gOldHostPipeIoAsync);
    uint16_t addr = 0;
    if (that != nullptr)
        addr = static_cast<IOUSBHostPipe *>(that)->getDeviceAddress();
    return gBridge.handleEvtIoAsync(
        orig, that, buffer, length, completion, timeout, addr, isBluetoothdProcess());
}

IOReturn onHostPipeIoSync(void *that, IOMemoryDescriptor *buffer, uint32_t length,
                          uint32_t &bytesTransferred, uint32_t timeout) {
    auto orig = FunctionCast(onHostPipeIoSync, gOldHostPipeIoSync);
    uint16_t addr = 0;
    if (that != nullptr)
        addr = static_cast<IOUSBHostPipe *>(that)->getDeviceAddress();
    return gBridge.handleEvtIoSync(
        orig, that, buffer, length, bytesTransferred, timeout, addr, isBluetoothdProcess());
}

bool onUsbInterfacePublished(void *, void *, IOService *newService, IONotifier *) {
    uint16_t addr = 0;
    if (newService != nullptr && !newService->isInactive()) {
        if (IORegistryEntry *parent = newService->copyParentEntry(gIOServicePlane)) {
            if (auto *dev = OSDynamicCast(IOUSBHostDevice, parent))
                addr = dev->getAddress();
            parent->release();
        }
    }
    gBridge.handleUsbInterfacePublished(newService, addr);
    return true;
}

bool onUsbDeviceTerminated(void *, void *, IOService *newService, IONotifier *) {
    gBridge.handleUsbDeviceTerminated(newService);
    return true;
}

void onPatcherLoad(void *, KernelPatcher &patcher) {
    KernelPatcher::RouteRequest req("_cs_validate_page", onCsValidatePage, gOldCsValidatePage);
    gBridge.setCsRouted(
        gBridge.routeSafe(patcher, KernelPatcher::KernelID, KernelPatcher::KernelID, req));
}

void onKextLoad(void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
    if (kUsbHostInfo.loadIndex != index) return;

    KernelPatcher::RouteRequest req{
        "__ZN15IOUSBHostDevice13deviceRequestEP9IOServiceRN11StandardUSB13DeviceRequestEPvP18IOMemoryDescriptorRjP19IOUSBHostCompletionj",
        onHostDeviceRequest,
        gOldHostDeviceRequest
    };
    gBridge.setUsbRouted(
        gBridge.routeSafe(patcher, index, KernelPatcher::KernelID, req, address, size));

    KernelPatcher::RouteRequest asyncEvtReq{
        "__ZN13IOUSBHostPipe2ioEP18IOMemoryDescriptorjP19IOUSBHostCompletionj",
        onHostPipeIoAsync,
        gOldHostPipeIoAsync
    };
    KernelPatcher::RouteRequest syncEvtReq{
        "__ZN13IOUSBHostPipe2ioEP18IOMemoryDescriptorjRjj",
        onHostPipeIoSync,
        gOldHostPipeIoSync
    };
    const bool asyncOk = gBridge.routeSafe(patcher, index, KernelPatcher::KernelID, asyncEvtReq, address, size);
    const bool syncOk = gBridge.routeSafe(patcher, index, KernelPatcher::KernelID, syncEvtReq, address, size);
    gBridge.setEvtRouted(asyncOk && syncOk);

    if (!gBridge.usbTermNotifier) {
        if (OSDictionary *matching = IOService::serviceMatching("IOUSBHostDevice")) {
            gBridge.usbTermNotifier = IOService::addMatchingNotification(
                gIOTerminatedNotification, matching, onUsbDeviceTerminated, nullptr, nullptr, 0);
            matching->release();
        }
    }
    if (!gBridge.usbIfNotifier) {
        if (OSDictionary *matching = IOService::serviceMatching("IOUSBHostInterface")) {
            gBridge.usbIfNotifier = IOService::addMatchingNotification(
                gIOPublishNotification, matching, onUsbInterfacePublished, nullptr, nullptr, 0);
            matching->release();
        }
    }
}

void startPatcher() {
    if (!gBridge.init(&monotonicNs)) {
        ADDPR(startSuccess) = false;
        IOLog("WhateverBT: patcher init failed\n");
        return;
    }
    lilu.onPatcherLoadForce(onPatcherLoad, nullptr);
    lilu.onKextLoadForce(&kUsbHostInfo, 1, onKextLoad, nullptr);
#ifdef WBT_DEBUG
    IOLog("WhateverBT: patcher armed\n");
#endif
}

const char *kDisableArgs[] = {"-wbtoff"};

}  // namespace

PluginConfiguration ADDPR(config){
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
    kDisableArgs,
    arrsize(kDisableArgs),
    nullptr, 0,
    nullptr, 0,
    KernelVersion::Tahoe,
    KernelVersion::Tahoe,
    startPatcher
};

IOService *WhateverBTPatcher::probe(IOService *provider, SInt32 *score) {
    auto *service = super::probe(provider, score);
    return ADDPR(startSuccess) ? service : nullptr;
}

bool WhateverBTPatcher::start(IOService *provider) {
    if (!super::start(provider)) return false;
    return ADDPR(startSuccess);
}

void WhateverBTPatcher::stop(IOService *provider) {
    super::stop(provider);
}

bool WhateverBTPatcher::serializeProperties(OSSerialize *s) const {
    OSDictionary *dict = dictionaryWithProperties();
    if (!dict) return super::serializeProperties(s);
    const auto snap = gBridge.snapshot();
    auto setBool = [&](const char *k, bool v) {
        dict->setObject(k, v ? kOSBooleanTrue : kOSBooleanFalse);
    };
    auto setU32 = [&](const char *k, uint32_t v) {
        if (auto *num = OSNumber::withNumber(v, 32)) {
            dict->setObject(k, num);
            num->release();
        }
    };
    setBool("PatchEnabled", snap.enabled);
    setBool("CsRouted", snap.csRouted);
    setBool("UsbRouted", snap.usbRouted);
    setBool("EvtRouted", snap.evtRouted);
    setU32("RouteConflicts", snap.routeConflicts);
    setU32("PatchExpectedMask", snap.expectedMask);
    setU32("PatchAppliedMask", snap.appliedMask);
    setU32("PatchedPages", snap.patchedPages);
    setU32("PageRevalidations", snap.pageRevalidations);
    setU32("PageOverflows", snap.pageOverflows);
    setU32("BamRemaps", snap.bamRemaps);
    setU32("HciInspected", snap.hciInspected);
    setU32("HciResets", snap.hciResets);
    setU32("HciRandomAddrInjected", snap.hciRandomAddrInjected);
    setU32("HciAdvAddrReplayed", snap.hciAdvAddrReplayed);
    setU32("HciAdvAddrCachedReplayed", snap.hciAdvAddrCachedReplayed);
    setU32("EscoSent", snap.escoSent);
    setU32("EscoRenamed", snap.escoRenamed);
    setU32("EscoSkipped", snap.escoSkipped);
    setU32("EscoBusy", snap.escoBusy);
    setU32("EscoAirFixed", snap.escoAirFixed);
    setU32("EscoFallback", snap.escoFallback);
    setBool("EscoRejected", snap.escoRejected);
    setU32("EscoLastStatus", snap.escoLastStatus);
    setU32("EscoLastComplete", snap.escoLastComplete);
    setU32("EscoLastRxLen", snap.escoLastRxLen);
    setU32("EscoLastTxLen", snap.escoLastTxLen);
    setU32("EscoLastAirMode", snap.escoLastAirMode);
    const bool ok = dict->serialize(s);
    dict->release();
    return ok;
}

extern "C" kern_return_t ADDPR(kern_start)(kmod_info_t *, void *) {
    auto error = lilu.requestAccess();
    if (error == LiluAPI::Error::NoError) {
        error = lilu.shouldLoad(ADDPR(config).product, ADDPR(config).version, ADDPR(config).runmode,
                                ADDPR(config).disableArg, ADDPR(config).disableArgNum,
                                ADDPR(config).debugArg, ADDPR(config).debugArgNum,
                                ADDPR(config).betaArg, ADDPR(config).betaArgNum,
                                ADDPR(config).minKernel, ADDPR(config).maxKernel,
                                ADDPR(debugEnabled));
        if (error == LiluAPI::Error::NoError) {
            ADDPR(startSuccess) = true;
            ADDPR(config).pluginStart();
        }
        lilu.releaseAccess();
    }
    return KERN_SUCCESS;
}

extern "C" kern_return_t ADDPR(kern_stop)(kmod_info_t *, void *) {
    if (ADDPR(startSuccess)) return KERN_FAILURE;
    gBridge.release();
    return KERN_SUCCESS;
}
