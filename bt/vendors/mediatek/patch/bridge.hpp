#pragma once
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/usb/IOUSBHostDevice.h>
#include <IOKit/usb/IOUSBHostPipe.h>
#include <mach/vm_param.h>
#include <sys/vnode.h>
#include <string.h>

#include "esco_msbc.hpp"
#include "hci_filter.hpp"
#include "mt7922_tahoe.hpp"
#include "bt/common/patch/page_store.hpp"

// Like bt/common/usb.hpp, this kernel adapter is tested directly against stub SDK headers on the host.
namespace bt::patch {

struct StatusSnapshot {
    bool enabled{};
    bool csRouted{};
    bool usbRouted{};
    bool evtRouted{};
    uint32_t routeConflicts{};
    uint32_t expectedMask{};
    uint32_t appliedMask{};
    uint32_t patchedPages{};
    uint32_t pageRevalidations{};
    uint32_t pageOverflows{};
    uint32_t bamRemaps{};
    uint32_t hciInspected{};
    uint32_t hciResets{};
    uint32_t hciRandomAddrInjected{};
    uint32_t hciAdvAddrReplayed{};
    uint32_t hciAdvAddrCachedReplayed{};
    uint32_t escoSent{};
    uint32_t escoRenamed{};
    uint32_t escoSkipped{};
    uint32_t escoBusy{};
    uint32_t escoAirFixed{};
    uint32_t escoFallback{};
    bool escoRejected{};
    uint32_t escoLastStatus{0xff};
    uint32_t escoLastComplete{0xff};
    uint32_t escoLastRxLen{};
    uint32_t escoLastTxLen{};
    uint32_t escoLastAirMode{0xff};
};

inline Binary classifyPath(const char *path) {
    if (!path || strncmp(path, "/usr/sbin/", 10) != 0) return Binary::None;
    const char *base = path + 10;
    if (strcmp(base, "BlueTool") == 0) return Binary::BlueTool;
    if (strcmp(base, "bluetoothd") == 0) return Binary::Bluetoothd;
    return Binary::None;
}

inline bool isOutboundClassHci(const StandardUSB::DeviceRequest &req) {
    // bmRequestType: bit7=0(Host->Device), bits6..5=01(Class); bRequest=0(HCI Command)
    return ((req.bmRequestType & 0xe0u) == 0x20u) && req.bRequest == 0u;
}

inline bool readU32Property(IOService *svc, const char *key, uint32_t &out) {
    if (!svc || !key) return false;
    OSObject *obj = svc->copyProperty(key);
    if (!obj) return false;
    bool ok = false;
    if (auto *num = OSDynamicCast(OSNumber, obj)) {
        out = num->unsigned32BitValue();
        ok = true;
    }
    obj->release();
    return ok;
}

inline bool isTargetMtkDevice(IOService *dev) {
    if (!dev || dev->isInactive()) return false;
    // Compare the permanent kOSBooleanTrue singleton by address. Retain numeric properties via copyProperty during concurrent updates.
    if (dev->getProperty("FirmwareLoaded") == kOSBooleanTrue) return true;
    uint32_t vid = 0, pid = 0;
    if (!readU32Property(dev, "idVendor", vid) || !readU32Property(dev, "idProduct", pid))
        return false;
    return mt7922::isKnownMtkUsbId(vid, pid);
}

inline uint32_t readOutHciBytes(void *data, IOMemoryDescriptor *descriptor,
                                uint16_t wLength, uint8_t *out, uint32_t maxLen) {
    if (wLength < 3) return 0;
    const uint32_t reqLen = wLength < maxLen ? wLength : maxLen;
    if (data != nullptr) {
        memcpy(out, data, reqLen);
        return reqLen;
    }
    if (descriptor == nullptr) return 0;
    const IOByteCount descLen = descriptor->getLength();
    if (descLen < 3) return 0;
    const uint32_t n = descLen < reqLen ? static_cast<uint32_t>(descLen) : reqLen;
    if (auto *memDesc = OSDynamicCast(IOBufferMemoryDescriptor, descriptor)) {
        if (const void *bytes = memDesc->getBytesNoCopy()) {
            memcpy(out, bytes, n);
            return n;
        }
    }
    if (descriptor->prepare(kIODirectionOut) != kIOReturnSuccess) return 0;
    const IOByteCount got = descriptor->readBytes(0, out, n);
    descriptor->complete(kIODirectionOut);
    return got <= n ? static_cast<uint32_t>(got) : 0;
}

inline bool safePrologue(const uint8_t *code) {
    // Skip entries already redirected by another patch with an E9 jump.
    return code != nullptr && code[0] != 0xe9u;
}

struct Bridge {
    static constexpr size_t kMaxHciBuf = 255;
    static constexpr size_t kMaxMtkAddrs = 4;
    static constexpr size_t kMaxEscoCtlSlots = 4;
    static constexpr size_t kMaxEvtSlots = 32;
    static constexpr uint32_t kMinEvtReadLen = 6;
    static constexpr uint32_t kMaxEvtReadLen = 1100;

    using ClockFn = uint64_t (*)();

    struct TrackedAddr {
        uintptr_t devKey{};
        uint16_t addr{};
    };

    struct EscoCtlSlot {
        bool inUse{};
        StandardUSB::DeviceRequest req{};
        unsigned int subLen{};
        IOBufferMemoryDescriptor *buffer{};
        IOUSBHostCompletion orig{};
        IOUSBHostCompletion mine{};
    };

    struct EvtSlot {
        bool inUse{};
        IOMemoryDescriptor *buffer{};
        IOUSBHostCompletion orig{};
        IOUSBHostCompletion mine{};
    };

    IOLock *csLock{};
    IOLock *hciLock{};
    IOLock *evtLock{};
    IONotifier *usbIfNotifier{};
    IONotifier *usbTermNotifier{};
    ClockFn clockFn{};

    bool enabled{};
    bool csRouted{};
    bool usbRouted{};
    bool evtRouted{};
    uint32_t routeConflicts{};
    uint32_t bamRemaps{};

    PageStore<32, PAGE_SIZE> pages{};
    HciFilter<4> hciFilter{};
    TrackedAddr mtkAddrs[kMaxMtkAddrs]{};

    EscoMsbcFilter esco{};
    EscoCtlSlot escoCtlSlots[kMaxEscoCtlSlots]{};
    EvtSlot evtSlots[kMaxEvtSlots]{};

    uint64_t currentNs() const { return clockFn ? clockFn() : 0u; }

    template<class Patcher, class Request>
    bool routeSafe(Patcher &patcher, size_t index, size_t kernelId, Request &request,
                   mach_vm_address_t start = 0, size_t size = 0) {
        const mach_vm_address_t addr = (index == kernelId)
            ? patcher.solveSymbol(index, request.symbol)
            : patcher.solveSymbol(index, request.symbol, start, size);
        if (!addr) {
            IOLog("WhateverBT: failed to resolve %s err=%d\n",
                  request.symbol, static_cast<int>(patcher.getError()));
            patcher.clearError();
            return false;
        }
        if (!safePrologue(reinterpret_cast<const uint8_t *>(addr))) {
            if (hciLock) {
                IOLockLock(hciLock);
                ++routeConflicts;
                IOLockUnlock(hciLock);
            } else {
                ++routeConflicts;
            }
            IOLog("WhateverBT: conflict on %s (E9 jump), skipping route\n", request.symbol);
            return false;
        }
        if (!patcher.routeMultipleLong(index, &request, 1, start, size) ||
            patcher.getError() != Patcher::Error::NoError) {
            IOLog("WhateverBT: failed to route %s err=%d\n",
                  request.symbol, static_cast<int>(patcher.getError()));
            patcher.clearError();
            return false;
        }
        return true;
    }

    bool init(ClockFn clock = nullptr) {
        clockFn = clock;
        pages.reset();
        hciFilter.reset();
        esco.reset();
        for (size_t i = 0; i < kMaxMtkAddrs; ++i) mtkAddrs[i] = {};
        for (size_t i = 0; i < kMaxEscoCtlSlots; ++i) escoCtlSlots[i] = {};
        for (size_t i = 0; i < kMaxEvtSlots; ++i) evtSlots[i] = {};
        csRouted = false;
        usbRouted = false;
        evtRouted = false;
        routeConflicts = 0;
        bamRemaps = 0;
        if (!csLock) csLock = IOLockAlloc();
        if (!hciLock) hciLock = IOLockAlloc();
        if (!evtLock) evtLock = IOLockAlloc();
        enabled = (csLock != nullptr && hciLock != nullptr && evtLock != nullptr);
        if (!enabled) release();
        return enabled;
    }

    void release() {
        enabled = false;
        if (usbIfNotifier) {
            usbIfNotifier->remove();
            usbIfNotifier = nullptr;
        }
        if (usbTermNotifier) {
            usbTermNotifier->remove();
            usbTermNotifier = nullptr;
        }
        if (csLock) {
            IOLockFree(csLock);
            csLock = nullptr;
        }
        if (hciLock) {
            IOLockFree(hciLock);
            hciLock = nullptr;
        }
        if (evtLock) {
            IOLockFree(evtLock);
            evtLock = nullptr;
        }
    }

    template<class OrigFn>
    void handleValidatePage(OrigFn origValidate,
                            vnode_t vp, memory_object_t pager,
                            memory_object_offset_t pageOffset, const void *data,
                            int *validatedP, int *taintedP, int *nxP) {
        Binary target = Binary::None;
        if (vp && data) {
            // Match only "/usr/sbin/BlueTool" and "/usr/sbin/bluetoothd". Skip longer paths on ENOSPC from vn_getpath
            // to avoid allocating a 1024-byte PATH_MAX buffer on the 16 KB kernel stack.
            char path[128];
            int pathLen = static_cast<int>(sizeof(path));
            if (vn_getpath(vp, path, &pathLen) == 0)
                target = classifyPath(path);
        }
        if (target == Binary::None || !csLock) {
            origValidate(vp, pager, pageOffset, data, validatedP, taintedP, nxP);
            return;
        }

        // Lock only bluetoothd and BlueTool pages to serialize revalidation without a 4 KB stack buffer.
        auto *page = static_cast<uint8_t *>(const_cast<void *>(data));
        const typename PageStore<32, PAGE_SIZE>::Key key{
            reinterpret_cast<uintptr_t>(vp),
            static_cast<uint32_t>(vnode_vid(vp)),
            static_cast<uint64_t>(pageOffset)
        };

        IOLockLock(csLock);
        auto *existing = pages.beforeValidate(key, page);
        origValidate(vp, pager, pageOffset, data, validatedP, taintedP, nxP);
        const bool valid = validatedP && *validatedP && !(taintedP && *taintedP);
        const uint32_t newlyHit = pages.afterValidate(
            key, existing, page, valid,
            mt7922::kTahoeRules, mt7922::kTahoeRuleCount, target);
        IOLockUnlock(csLock);

#ifdef WBT_DEBUG
        if (newlyHit != 0)
            IOLog("WhateverBT: patched target=%u mask=0x%x\n", unsigned(target), newlyHit);
#else
        (void)newlyHit;
#endif
    }

    void setCsRouted(bool v) {
        if (hciLock) {
            IOLockLock(hciLock);
            csRouted = v;
            IOLockUnlock(hciLock);
        } else {
            csRouted = v;
        }
    }

    void setUsbRouted(bool v) {
        if (hciLock) {
            IOLockLock(hciLock);
            usbRouted = v;
            IOLockUnlock(hciLock);
        } else {
            usbRouted = v;
        }
    }

    void setEvtRouted(bool v) {
        if (evtLock) {
            IOLockLock(evtLock);
            evtRouted = v;
            IOLockUnlock(evtLock);
        } else {
            evtRouted = v;
        }
    }

    void recordMtkAddrLocked(uintptr_t devKey, uint16_t addr) {
        if (!devKey || addr == 0) return;
        for (size_t i = 0; i < kMaxMtkAddrs; ++i) {
            if (mtkAddrs[i].devKey == devKey) {
                mtkAddrs[i].addr = addr;
                return;
            }
        }
        for (size_t i = 0; i < kMaxMtkAddrs; ++i) {
            if (mtkAddrs[i].devKey == 0) {
                mtkAddrs[i] = {devKey, addr};
                return;
            }
        }
        mtkAddrs[0] = {devKey, addr};
    }

    void forgetMtkAddrLocked(uintptr_t devKey) {
        if (!devKey) return;
        for (size_t i = 0; i < kMaxMtkAddrs; ++i) {
            if (mtkAddrs[i].devKey == devKey) mtkAddrs[i] = {};
        }
    }

    bool isTrackedMtkAddr(uint16_t addr) {
        if (addr == 0 || !hciLock) return false;
        IOLockLock(hciLock);
        bool found = false;
        for (size_t i = 0; i < kMaxMtkAddrs; ++i) {
            if (mtkAddrs[i].devKey != 0 && mtkAddrs[i].addr == addr) {
                found = true;
                break;
            }
        }
        IOLockUnlock(hciLock);
        return found;
    }

    static void onEscoCtlComplete(void *owner, void *parameter,
                                  IOReturn status, uint32_t bytesTransferred) {
        auto *self = static_cast<Bridge *>(owner);
        auto *slot = static_cast<EscoCtlSlot *>(parameter);
        if (!self || !slot || !self->evtLock) return;

        IOLockLock(self->evtLock);
        IOBufferMemoryDescriptor *const buf = slot->buffer;
        const IOUSBHostCompletion orig = slot->orig;
        slot->inUse = false;
        slot->buffer = nullptr;
        slot->orig = {};
        IOLockUnlock(self->evtLock);

        if (buf != nullptr) {
            buf->complete(kIODirectionOut);
            buf->release();
        }
        if (orig.action != nullptr) {
            const uint32_t reported = (status == kIOReturnSuccess)
                ? EscoMsbcFilter::kScoSetupLen
                : (bytesTransferred < EscoMsbcFilter::kScoSetupLen
                    ? bytesTransferred : EscoMsbcFilter::kScoSetupLen);
            orig.action(orig.owner, orig.parameter, status, reported);
        }
    }

    void maybeFixEventBuffer(IOMemoryDescriptor *buffer, uint32_t bytesTransferred) {
        if (!evtLock || !buffer || bytesTransferred < kMinEvtReadLen) return;
        IOLockLock(evtLock);
        const bool armed = esco.isArmed();
        IOLockUnlock(evtLock);
        if (!armed) return;

        uint8_t ev[19]{};
        const uint32_t toRead = bytesTransferred < sizeof(ev)
            ? bytesTransferred : static_cast<uint32_t>(sizeof(ev));
        if (buffer->readBytes(0, ev, toRead) != toRead) return;

        IOLockLock(evtLock);
        const auto patch = esco.inspectEvent(ev, bytesTransferred, toRead, currentNs());
        IOLockUnlock(evtLock);

        if (patch.apply && patch.offset < bytesTransferred)
            buffer->writeBytes(patch.offset, &patch.value, 1);
    }

    static void onEvtIoComplete(void *owner, void *parameter,
                                IOReturn status, uint32_t bytesTransferred) {
        auto *self = static_cast<Bridge *>(owner);
        auto *slot = static_cast<EvtSlot *>(parameter);
        if (!self || !slot || !self->evtLock) return;

        IOLockLock(self->evtLock);
        IOMemoryDescriptor *const buffer = slot->buffer;
        const IOUSBHostCompletion orig = slot->orig;
        slot->inUse = false;
        slot->buffer = nullptr;
        slot->orig = {};
        IOLockUnlock(self->evtLock);

        if (status == kIOReturnSuccess && buffer != nullptr)
            self->maybeFixEventBuffer(buffer, bytesTransferred);

        if (buffer != nullptr) buffer->complete(kIODirectionIn);
        if (orig.action != nullptr)
            orig.action(orig.owner, orig.parameter, status, bytesTransferred);
        if (buffer != nullptr) buffer->release();
    }

    template<class OrigFn>
    IOReturn handleEvtIoAsync(OrigFn origIo,
                              void *pipe, IOMemoryDescriptor *buffer, uint32_t length,
                              IOUSBHostCompletion *completion, uint32_t timeout,
                              uint16_t pipeDevAddr, bool fromBluetoothd) {
        if (!evtLock || !pipe || !buffer || !completion || !completion->action ||
            length < kMinEvtReadLen || length > kMaxEvtReadLen || !fromBluetoothd ||
            buffer->getDirection() != kIODirectionIn || !isTrackedMtkAddr(pipeDevAddr)) {
            return origIo(pipe, buffer, length, completion, timeout);
        }

        buffer->retain();
        if (buffer->prepare(kIODirectionIn) != kIOReturnSuccess) {
            buffer->release();
            return origIo(pipe, buffer, length, completion, timeout);
        }

        EvtSlot *slot = nullptr;
        IOLockLock(evtLock);
        for (size_t i = 0; i < kMaxEvtSlots; ++i) {
            if (!evtSlots[i].inUse) {
                slot = &evtSlots[i];
                slot->inUse = true;
                slot->buffer = buffer;
                slot->orig = *completion;
                slot->mine.owner = this;
                slot->mine.action = &Bridge::onEvtIoComplete;
                slot->mine.parameter = slot;
                break;
            }
        }
        IOLockUnlock(evtLock);

        if (slot == nullptr) {
            buffer->complete(kIODirectionIn);
            buffer->release();
            return origIo(pipe, buffer, length, completion, timeout);
        }

        const IOReturn ret = origIo(pipe, buffer, length, &slot->mine, timeout);
        if (ret != kIOReturnSuccess) {
            IOMemoryDescriptor *cleanupBuf = nullptr;
            IOLockLock(evtLock);
            if (slot->inUse && slot->buffer == buffer) {
                cleanupBuf = slot->buffer;
                slot->inUse = false;
                slot->buffer = nullptr;
                slot->orig = {};
            }
            IOLockUnlock(evtLock);
            if (cleanupBuf != nullptr) {
                cleanupBuf->complete(kIODirectionIn);
                cleanupBuf->release();
            }
        }
        return ret;
    }

    template<class OrigFn>
    IOReturn handleEvtIoSync(OrigFn origIo,
                             void *pipe, IOMemoryDescriptor *buffer, uint32_t length,
                             uint32_t &bytesTransferred, uint32_t timeout,
                             uint16_t pipeDevAddr, bool fromBluetoothd) {
        const IOReturn ret = origIo(pipe, buffer, length, bytesTransferred, timeout);
        if (ret == kIOReturnSuccess && evtLock && buffer != nullptr &&
            fromBluetoothd && bytesTransferred >= kMinEvtReadLen &&
            bytesTransferred <= kMaxEvtReadLen && buffer->getDirection() == kIODirectionIn &&
            isTrackedMtkAddr(pipeDevAddr)) {
            IOLockLock(evtLock);
            const bool armed = esco.isArmed();
            IOLockUnlock(evtLock);
            if (armed && buffer->prepare(kIODirectionIn) == kIOReturnSuccess) {
                maybeFixEventBuffer(buffer, bytesTransferred);
                buffer->complete(kIODirectionIn);
            }
        }
        return ret;
    }

    template<class OrigFn>
    IOReturn handleDeviceRequest(OrigFn origRequest,
                                 void *that, IOService *provider,
                                 StandardUSB::DeviceRequest &request, void *data,
                                 IOMemoryDescriptor *descriptor, unsigned int &length,
                                 IOUSBHostCompletion *completion, unsigned int timeout,
                                 uint16_t devAddr = 0) {
        if (hciLock && provider != nullptr && isOutboundClassHci(request) &&
            isTargetMtkDevice(static_cast<IOService *>(that))) {
            uint8_t hciBuf[kMaxHciBuf]{};
            const uint32_t n = readOutHciBytes(data, descriptor, request.wLength, hciBuf, kMaxHciBuf);
            if (n >= 3) {
                IOLockLock(hciLock);
                recordMtkAddrLocked(reinterpret_cast<uintptr_t>(that), devAddr);
                const HciPlan plan = hciFilter.inspect(
                    reinterpret_cast<uintptr_t>(that), hciBuf, n);
                IOLockUnlock(hciLock);

                // Release hciLock before issuing synchronous HCI commands that may sleep.
                for (uint8_t i = 0; i < plan.count; ++i) {
                    const auto &cmd = plan.before[i];
                    StandardUSB::DeviceRequest subReq = request;
                    subReq.wLength = cmd.length;
                    unsigned int subLen = cmd.length;
                    auto *desc = IOBufferMemoryDescriptor::withBytes(
                        cmd.bytes, cmd.length, kIODirectionOut);
                    if (desc != nullptr) {
                        if (desc->prepare(kIODirectionOut) == kIOReturnSuccess) {
                            const unsigned int subTimeout =
                                (timeout > 0 && timeout < 2000u) ? timeout : 2000u;
                            origRequest(that, provider, subReq, nullptr, desc,
                                        subLen, nullptr, subTimeout);
                            desc->complete(kIODirectionOut);
                        }
                        desc->release();
                    }
                }

                // For onboard 16 kHz mSBC, replace a transparent 20-byte 0x0428 with a 62-byte 0x043D only when event translation is ready.
                if (evtLock && n == EscoMsbcFilter::kScoSetupLen) {
                    uint8_t escoCmd[EscoMsbcFilter::kEnhancedSetupLen]{};
                    bool substitute = false;
                    IOLockLock(evtLock);
                    if (evtRouted)
                        substitute = esco.buildEnhancedSetup(hciBuf, n, currentNs(), escoCmd);
                    IOLockUnlock(evtLock);

                    if (substitute) {
                        auto *desc = IOBufferMemoryDescriptor::withBytes(
                            escoCmd, EscoMsbcFilter::kEnhancedSetupLen, kIODirectionOut);
                        if (desc != nullptr && desc->prepare(kIODirectionOut) == kIOReturnSuccess) {
                            const bool isAsync = (completion != nullptr && completion->action != nullptr);
                            if (!isAsync) {
                                StandardUSB::DeviceRequest subReq = request;
                                subReq.wLength = EscoMsbcFilter::kEnhancedSetupLen;
                                unsigned int subLen = EscoMsbcFilter::kEnhancedSetupLen;
                                const IOReturn ret = origRequest(
                                    that, provider, subReq, nullptr, desc, subLen, nullptr, timeout);
                                desc->complete(kIODirectionOut);
                                desc->release();
                                if (ret == kIOReturnSuccess) {
                                    length = EscoMsbcFilter::kScoSetupLen;
                                    return ret;
                                }
                                IOLockLock(evtLock);
                                esco.cancelPending();
                                IOLockUnlock(evtLock);
                            } else {
                                EscoCtlSlot *slot = nullptr;
                                IOLockLock(evtLock);
                                for (size_t i = 0; i < kMaxEscoCtlSlots; ++i) {
                                    if (!escoCtlSlots[i].inUse) {
                                        slot = &escoCtlSlots[i];
                                        slot->inUse = true;
                                        slot->req = request;
                                        slot->req.wLength = EscoMsbcFilter::kEnhancedSetupLen;
                                        slot->subLen = EscoMsbcFilter::kEnhancedSetupLen;
                                        slot->buffer = desc;
                                        slot->orig = *completion;
                                        slot->mine.owner = this;
                                        slot->mine.action = &Bridge::onEscoCtlComplete;
                                        slot->mine.parameter = slot;
                                        break;
                                    }
                                }
                                IOLockUnlock(evtLock);

                                if (slot != nullptr) {
                                    const IOReturn ret = origRequest(
                                        that, provider, slot->req, nullptr, desc,
                                        slot->subLen, &slot->mine, timeout);
                                    if (ret == kIOReturnSuccess) return ret;

                                    IOBufferMemoryDescriptor *cleanupBuf = nullptr;
                                    IOLockLock(evtLock);
                                    if (slot->inUse && slot->buffer == desc) {
                                        cleanupBuf = slot->buffer;
                                        slot->inUse = false;
                                        slot->buffer = nullptr;
                                        slot->orig = {};
                                    }
                                    esco.cancelPending();
                                    IOLockUnlock(evtLock);
                                    if (cleanupBuf != nullptr) {
                                        cleanupBuf->complete(kIODirectionOut);
                                        cleanupBuf->release();
                                    }
                                } else {
                                    desc->complete(kIODirectionOut);
                                    desc->release();
                                    IOLockLock(evtLock);
                                    esco.cancelPending();
                                    IOLockUnlock(evtLock);
                                }
                            }
                        } else {
                            if (desc != nullptr) desc->release();
                            IOLockLock(evtLock);
                            esco.cancelPending();
                            IOLockUnlock(evtLock);
                        }
                    }
                }
            }
        }
        return origRequest(that, provider, request, data, descriptor, length, completion, timeout);
    }

    void handleUsbInterfacePublished(IOService *iface, uint16_t devAddr = 0) {
        if (!iface || iface->isInactive()) return;
        IORegistryEntry *parent = iface->copyParentEntry(gIOServicePlane);
        if (!parent) return;
        IOService *dev = OSDynamicCast(IOService, parent);
        if (!dev || dev->isInactive()) {
            parent->release();
            return;
        }

        auto remapProps = [](IOService *svc) {
            svc->setProperty("idVendor", static_cast<uint64_t>(mt7922::kBamMt7922Vid), 32);
            svc->setProperty("idProduct", static_cast<uint64_t>(mt7922::kBamMt7922Pid), 32);
        };

        uint32_t vid = 0, pid = 0;
        if (readU32Property(dev, "idVendor", vid) && readU32Property(dev, "idProduct", pid)) {
            if (mt7922::isKnownMtkUsbId(vid, pid) && devAddr != 0 && hciLock) {
                IOLockLock(hciLock);
                recordMtkAddrLocked(reinterpret_cast<uintptr_t>(dev), devAddr);
                IOLockUnlock(hciLock);
            }
            if (mt7922::shouldRemapBam(vid, pid)) {
                remapProps(dev);
                remapProps(iface);
                if (hciLock) {
                    IOLockLock(hciLock);
                    ++bamRemaps;
                    IOLockUnlock(hciLock);
                }
#ifdef WBT_DEBUG
                IOLog("WhateverBT: remapped BAM 0x%04x:0x%04x -> 0x%04x:0x%04x\n",
                      vid, pid, mt7922::kBamMt7922Vid, mt7922::kBamMt7922Pid);
#endif
                parent->release();
                return;
            }
            uint32_t ifVid = 0, ifPid = 0;
            if (readU32Property(iface, "idVendor", ifVid) &&
                readU32Property(iface, "idProduct", ifPid) &&
                mt7922::shouldRemapBam(ifVid, ifPid)) {
                remapProps(iface);
                if (hciLock) {
                    IOLockLock(hciLock);
                    ++bamRemaps;
                    IOLockUnlock(hciLock);
                }
            }
        }
        parent->release();
    }

    void handleUsbDeviceTerminated(IOService *dev) {
        if (!dev || !hciLock) return;
        IOLockLock(hciLock);
        hciFilter.forgetDevice(reinterpret_cast<uintptr_t>(dev));
        forgetMtkAddrLocked(reinterpret_cast<uintptr_t>(dev));
        IOLockUnlock(hciLock);
    }

    StatusSnapshot snapshot() {
        StatusSnapshot s{};
        s.enabled = enabled;
        s.expectedMask = expectedMask(mt7922::kTahoeRules, mt7922::kTahoeRuleCount);
        if (csLock) {
            IOLockLock(csLock);
            const auto ps = pages.stats();
            s.appliedMask = ps.appliedMask;
            s.patchedPages = ps.patchedPages;
            s.pageRevalidations = ps.revalidations;
            s.pageOverflows = ps.overflows;
            IOLockUnlock(csLock);
        }
        if (hciLock) {
            IOLockLock(hciLock);
            s.csRouted = csRouted;
            s.usbRouted = usbRouted;
            s.routeConflicts = routeConflicts;
            const auto hs = hciFilter.stats();
            s.bamRemaps = bamRemaps;
            s.hciInspected = hs.inspected;
            s.hciResets = hs.resets;
            s.hciRandomAddrInjected = hs.randomAddrInjected;
            s.hciAdvAddrReplayed = hs.advAddrReplayed;
            s.hciAdvAddrCachedReplayed = hs.advAddrCachedReplayed;
            IOLockUnlock(hciLock);
        }
        if (evtLock) {
            IOLockLock(evtLock);
            s.evtRouted = evtRouted;
            const auto es = esco.stats();
            s.escoSent = es.sent;
            s.escoRenamed = es.renamed;
            s.escoSkipped = es.skipped;
            s.escoBusy = es.busy;
            s.escoAirFixed = es.airFixed;
            s.escoFallback = es.fallback;
            s.escoRejected = es.rejected;
            s.escoLastStatus = es.lastStatus;
            s.escoLastComplete = es.lastComplete;
            s.escoLastRxLen = es.lastRxLen;
            s.escoLastTxLen = es.lastTxLen;
            s.escoLastAirMode = es.lastAirMode;
            IOLockUnlock(evtLock);
        }
        return s;
    }
};

}  // namespace bt::patch
