// Run bt/vendors/mediatek/patch/bridge.hpp against a reference-counted mock SDK to check locking, read-only pages, device isolation, lifetimes and conflicts.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include <sys/mman.h>

using IOReturn = int;
using IOByteCount = size_t;
using mach_vm_address_t = uintptr_t;
using memory_object_t = void *;
using memory_object_offset_t = uint64_t;
enum {
    kIOReturnSuccess = 0,
    kIOReturnError = -1,
    kIOReturnAborted = -2,
    kIOReturnIsoTooOld = -3,
    kIOReturnUnderrun = -4,
    kIODirectionOut = 1,
    kIODirectionIn = 2,
    gIOServicePlane = 1
};
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif
#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

struct IOLock {
    bool held{};
    bool alive{true};
};
static int gLiveLocks = 0;
static int gLiveNotifiers = 0;
static int gLiveProps = 0;
static int gLiveParentRefs = 0;
static IOLock *IOLockAlloc() { ++gLiveLocks; return new IOLock{}; }
static void IOLockLock(IOLock *l) { assert(l && l->alive && !l->held); l->held = true; }
static void IOLockUnlock(IOLock *l) { assert(l && l->alive && l->held); l->held = false; }
static void IOLockFree(IOLock *l) { assert(l && l->alive && !l->held); l->alive = false; delete l; --gLiveLocks; }
#define IOLog(...) ((void)0)

struct OSObject {
    int refCount{1};
    bool heapOwned{};
    virtual ~OSObject() = default;
    virtual void retain() { assert(refCount > 0); ++refCount; }
    virtual void release() {
        assert(refCount > 0);
        --refCount;
        if (heapOwned && refCount == 0) {
            --gLiveProps;
            delete this;
        }
    }
};
struct OSBoolean : OSObject {
    void retain() override {}
    void release() override {}
};
static OSBoolean gTrueObj{};
static OSBoolean *const kOSBooleanTrue = &gTrueObj;

struct OSNumber : OSObject {
    uint64_t val{};
    explicit OSNumber(uint64_t v) : val(v) { heapOwned = true; ++gLiveProps; }
    uint32_t unsigned32BitValue() const { return static_cast<uint32_t>(val); }
};

#define OSDynamicCast(T, p) dynamic_cast<T *>(p)

struct IONotifier {
    bool removed{};
    void remove() { assert(!removed); removed = true; --gLiveNotifiers; }
};

struct IORegistryEntry : OSObject {
    IORegistryEntry *parent{};
    bool inactive{};
    std::map<std::string, OSObject *> props{};

    ~IORegistryEntry() override {
        for (auto &kv : props) {
            if (kv.second) kv.second->release();
        }
    }
    bool isInactive() const { return inactive; }
    IORegistryEntry *copyParentEntry(int plane) const {
        assert(plane == gIOServicePlane);
        if (!parent) return nullptr;
        parent->retain();
        ++gLiveParentRefs;
        return parent;
    }
    void release() override {
        assert(refCount > 1 || !heapOwned);
        if (refCount > 1) --gLiveParentRefs;
        OSObject::release();
    }
    OSObject *getProperty(const char *k) const {
        auto it = props.find(k);
        return it == props.end() ? nullptr : it->second;
    }
    OSObject *copyProperty(const char *k) const {
        auto it = props.find(k);
        if (it == props.end() || !it->second) return nullptr;
        it->second->retain();
        return it->second;
    }
    // Match XNU by releasing the old OSNumber immediately on replacement. ASan catches reads through unretained pointers.
    void setProperty(const char *k, uint64_t v, unsigned) {
        auto it = props.find(k);
        if (it != props.end() && it->second) it->second->release();
        props[k] = new OSNumber{v};
    }
    void setProperty(const char *k, OSObject *o) {
        auto it = props.find(k);
        if (it != props.end() && it->second) it->second->release();
        if (o) o->retain();
        props[k] = o;
    }
};

struct IOService : IORegistryEntry {};

struct IOMemoryDescriptor : OSObject {
    std::vector<uint8_t> bytes{};
    int direction{kIODirectionOut};
    bool prepared{};
    int preparedDir{};
    unsigned prepareCount{};
    unsigned completeCount{};
    bool failPrepare{};
    bool shortRead{};

    int getDirection() const { return direction; }
    IOByteCount getLength() const { return bytes.size(); }
    IOReturn prepare(int dir) {
        assert((dir == kIODirectionOut || dir == kIODirectionIn) && !prepared);
        ++prepareCount;
        if (failPrepare) return kIOReturnError;
        prepared = true;
        preparedDir = dir;
        return kIOReturnSuccess;
    }
    IOByteCount readBytes(size_t off, void *dst, size_t n) const {
        assert(prepared && off + n <= bytes.size());
        if (shortRead) return 0;
        memcpy(dst, bytes.data() + off, n);
        return n;
    }
    IOByteCount writeBytes(size_t off, const void *src, size_t n) {
        assert(prepared && preparedDir == kIODirectionIn && off + n <= bytes.size());
        memcpy(bytes.data() + off, src, n);
        return n;
    }
    void complete(int dir) {
        assert(dir == preparedDir && prepared);
        prepared = false;
        preparedDir = 0;
        ++completeCount;
    }
};

static int gLiveTempDescs = 0;
struct IOBufferMemoryDescriptor : IOMemoryDescriptor {
    bool tempOwned{};
    static IOBufferMemoryDescriptor *withBytes(const void *p, size_t n, int dir) {
        assert(dir == kIODirectionOut);
        auto *d = new IOBufferMemoryDescriptor{};
        d->tempOwned = true;
        d->bytes.assign(static_cast<const uint8_t *>(p), static_cast<const uint8_t *>(p) + n);
        ++gLiveTempDescs;
        return d;
    }
    const void *getBytesNoCopy() const { return bytes.empty() ? nullptr : bytes.data(); }
    void release() override {
        assert(!prepared);
        if (tempOwned) {
            --gLiveTempDescs;
            delete this;
        }
    }
};

namespace StandardUSB {
struct DeviceRequest {
    uint8_t bmRequestType{};
    uint8_t bRequest{};
    uint16_t wValue{};
    uint16_t wIndex{};
    uint16_t wLength{};
};
}  // namespace StandardUSB
using IOUSBHostCompletionAction = void (*)(void *, void *, IOReturn, uint32_t);
struct IOUSBHostCompletion {
    void *owner{};
    IOUSBHostCompletionAction action{};
    void *parameter{};
};

static uint64_t gFakeClockNs = 1000000ULL;
static uint64_t fakeClock() { return gFakeClockNs; }

struct FakeVnode {
    std::string path;
    uint32_t vid{1};
};
using vnode_t = FakeVnode *;
static int vn_getpath(vnode_t vp, char *buf, int *len) {
    if (!vp || vp->path.size() + 1 > static_cast<size_t>(*len)) return -1;
    memcpy(buf, vp->path.c_str(), vp->path.size() + 1);
    *len = static_cast<int>(vp->path.size() + 1);
    return 0;
}
static uint32_t vnode_vid(vnode_t vp) { return vp->vid; }

#include "bt/vendors/mediatek/patch/bridge.hpp"

struct FakePatcher {
    enum class Error { NoError = 0, Failed = 1 };
    struct Request { const char *symbol; };
    Error err{Error::NoError};
    mach_vm_address_t addr{};
    bool failRoute{};
    unsigned routedCount{};
    unsigned clearedCount{};

    mach_vm_address_t solveSymbol(size_t, const char *) {
        if (!addr) err = Error::Failed;
        return addr;
    }
    mach_vm_address_t solveSymbol(size_t, const char *, mach_vm_address_t, size_t) {
        if (!addr) err = Error::Failed;
        return addr;
    }
    bool routeMultipleLong(size_t, Request *, size_t, mach_vm_address_t, size_t) {
        if (failRoute) { err = Error::Failed; return false; }
        ++routedCount;
        return true;
    }
    Error getError() const { return err; }
    void clearError() { err = Error::NoError; ++clearedCount; }
};

int main() {
    bt::patch::Bridge bridge;
    assert(bridge.init(&fakeClock));
    assert(gLiveLocks == 3);

    // 1. Detect 0xE9 jumps and handle routing errors.
    {
        FakePatcher fp;
        FakePatcher::Request req{"_cs_validate_page"};
        uint8_t e9Code[8] = {0xe9, 0x11, 0x22, 0x33, 0x44};
        fp.addr = reinterpret_cast<mach_vm_address_t>(e9Code);
        assert(!bridge.routeSafe(fp, 0, 0, req));
        assert(bridge.snapshot().routeConflicts == 1 && fp.routedCount == 0);

        fp.addr = 0;
        assert(!bridge.routeSafe(fp, 0, 0, req));
        assert(fp.clearedCount == 1);

        uint8_t okCode[8] = {0x55, 0x48, 0x89, 0xe5};
        fp.addr = reinterpret_cast<mach_vm_address_t>(okCode);
        fp.failRoute = true;
        assert(!bridge.routeSafe(fp, 0, 0, req));
        assert(fp.clearedCount == 2);

        fp.failRoute = false;
        assert(bridge.routeSafe(fp, 0, 0, req));
        assert(fp.routedCount == 1);
        bridge.setCsRouted(true);
        bridge.setUsbRouted(true);
        assert(bridge.snapshot().csRouted && bridge.snapshot().usbRouted);
    }

    // 2. csValidatePage skips locking for other paths, preserves clean pages and revalidates modified pages.
    {
        void *mem = mmap(nullptr, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        assert(mem != MAP_FAILED);
        auto *page = static_cast<uint8_t *>(mem);
        memset(page, 0x90, PAGE_SIZE);
        assert(mprotect(page, PAGE_SIZE, PROT_READ) == 0);

        FakeVnode other{"/usr/sbin/syslogd", 1};
        int val = 0, taint = 0, nx = 0;
        bool origCalled = false;
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *, int *) {
            assert(!bridge.csLock->held);
            origCalled = true;
            *v = 1;
        }, &other, nullptr, 0, page, &val, &taint, &nx);
        assert(origCalled && val == 1);

        FakeVnode btd{"/usr/sbin/bluetoothd", 7};
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *, int *) {
            assert(bridge.csLock->held);
            *v = 1;
        }, &btd, nullptr, 0, page, &val, &taint, &nx);
        assert(!bridge.csLock->held && bridge.snapshot().patchedPages == 0);

        assert(mprotect(page, PAGE_SIZE, PROT_READ | PROT_WRITE) == 0);
        const auto &rule = bt::patch::mt7922::kTahoeRules[1];
        memcpy(page + 0x100, rule.find, rule.length);
        uint8_t origCopy[PAGE_SIZE];
        memcpy(origCopy, page, PAGE_SIZE);
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *d, int *v, int *t, int *) {
            assert(bridge.csLock->held);
            assert(memcmp(d, origCopy, PAGE_SIZE) == 0);
            *v = 1; *t = 0;
        }, &btd, nullptr, 4096, page, &val, &taint, &nx);
        assert(!bridge.csLock->held);
        assert(page[0x106] == 0x31 && page[0x107] == 0xc0);
        assert(bridge.snapshot().appliedMask == (1u << rule.bit));

        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *d, int *v, int *t, int *) {
            assert(bridge.csLock->held);
            assert(memcmp(d, origCopy, PAGE_SIZE) == 0);
            *v = 1; *t = 0;
        }, &btd, nullptr, 4096, page, &val, &taint, &nx);
        assert(page[0x106] == 0x31 && bridge.snapshot().pageRevalidations == 1);
        munmap(mem, PAGE_SIZE);
    }

    // 3. Check BAM remapping, non-MediaTek and inactive devices, and balanced copyProperty/copyParentEntry references.
    {
        IOService mtkDev, mtkIf, hidDev, hidIf, deadIf;
        mtkDev.setProperty("idVendor", 0x13d3, 32);
        mtkDev.setProperty("idProduct", 0x3585, 32);
        mtkIf.parent = &mtkDev;
        mtkIf.setProperty("idVendor", 0x13d3, 32);
        mtkIf.setProperty("idProduct", 0x3585, 32);
        bridge.handleUsbInterfacePublished(&mtkIf);
        uint32_t devPid = 0, ifPid = 0;
        assert(bt::patch::readU32Property(&mtkDev, "idProduct", devPid) && devPid == 0x3568);
        assert(bt::patch::readU32Property(&mtkIf, "idProduct", ifPid) && ifPid == 0x3568);
        assert(bridge.snapshot().bamRemaps == 1);

        // Never remap inactive interfaces or devices.
        deadIf.parent = &mtkDev;
        deadIf.inactive = true;
        deadIf.setProperty("idVendor", 0x13d3, 32);
        deadIf.setProperty("idProduct", 0x3585, 32);
        bridge.handleUsbInterfacePublished(&deadIf);
        assert(bt::patch::readU32Property(&deadIf, "idProduct", ifPid) && ifPid == 0x3585);
        assert(bridge.snapshot().bamRemaps == 1);

        hidDev.setProperty("idVendor", 0x046d, 32);
        hidDev.setProperty("idProduct", 0xc52b, 32);
        hidIf.parent = &hidDev;
        bridge.handleUsbInterfacePublished(&hidIf);
        assert(bt::patch::readU32Property(&hidDev, "idProduct", devPid) && devPid == 0xc52b);
        assert(bridge.snapshot().bamRemaps == 1);
        assert(gLiveParentRefs == 0);
    }
    assert(gLiveProps == 0);

    // 4. Check hostDeviceRequest device isolation, provider, wLength, readBytes and unlocked replay.
    {
        IOService client, mtkDev, hidDev;
        mtkDev.setProperty("idVendor", 0x13d3, 32);
        mtkDev.setProperty("idProduct", 0x3585, 32);
        hidDev.setProperty("idVendor", 0x046d, 32);
        hidDev.setProperty("idProduct", 0xc52b, 32);

        IOMemoryDescriptor hidDesc;
        hidDesc.bytes = {0x0b, 0x20, 0x07, 0, 0, 0, 0, 0, 0, 0};
        StandardUSB::DeviceRequest req{0x21, 0, 0, 0, 10};
        unsigned int len = 10;
        std::vector<uint16_t> sentOpcodes;
        auto fakeUsbSend = [&](void *, IOService *, StandardUSB::DeviceRequest &, void *d,
                               IOMemoryDescriptor *desc, unsigned int &,
                               IOUSBHostCompletion *, unsigned int) -> IOReturn {
            assert(!bridge.hciLock->held);
            if (desc) {
                assert(desc->bytes.size() >= 3);
                sentOpcodes.push_back(uint16_t(desc->bytes[0] | (desc->bytes[1] << 8)));
            } else if (d) {
                auto *b = static_cast<uint8_t *>(d);
                sentOpcodes.push_back(uint16_t(b[0] | (b[1] << 8)));
            }
            return kIOReturnSuccess;
        };

        // A null provider must leave hciFilter untouched.
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, nullptr, req, nullptr,
                                          &hidDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(hidDesc.prepareCount == 0 && bridge.snapshot().hciInspected == 0);

        // Forward non-MediaTek requests without preparing descriptors.
        sentOpcodes.clear();
        assert(bridge.handleDeviceRequest(fakeUsbSend, &hidDev, &client, req, nullptr,
                                          &hidDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(hidDesc.prepareCount == 0 && sentOpcodes.size() == 1 && sentOpcodes[0] == 0x200b);

        // Pass IN requests (bmRequestType=0xA1) through unchanged.
        sentOpcodes.clear();
        StandardUSB::DeviceRequest inReq{0xa1, 0, 0, 0, 10};
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, inReq, nullptr,
                                          &hidDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(hidDesc.prepareCount == 0 && sentOpcodes.size() == 1);

        // Honor wLength < 3 even when a large pooled descriptor contains stale data for a zero-length request.
        sentOpcodes.clear();
        StandardUSB::DeviceRequest zeroReq{0x21, 0, 0, 0, 0};
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, zeroReq, nullptr,
                                          &hidDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(hidDesc.prepareCount == 0 && bridge.snapshot().hciInspected == 0);

        // If readBytes returns zero, skip hciFilter but still pair complete with prepare.
        sentOpcodes.clear();
        IOMemoryDescriptor shortDesc;
        shortDesc.bytes = {0x0b, 0x20, 0x07, 0, 0, 0, 0, 0, 0, 0};
        shortDesc.shortRead = true;
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, req, nullptr,
                                          &shortDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(shortDesc.prepareCount == 1 && shortDesc.completeCount == 1);
        assert(bridge.snapshot().hciInspected == 0 && sentOpcodes.size() == 1);

        // MediaTek IOGeneralMemoryDescriptor requires balanced prepare/complete. Issue 0x2005 before 0x200B outside the lock.
        sentOpcodes.clear();
        IOMemoryDescriptor genDesc;
        genDesc.bytes = {0x0b, 0x20, 0x07, 0, 0, 0, 0, 0, 0, 0};
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, req, nullptr,
                                          &genDesc, len, nullptr, 1000, 7) == kIOReturnSuccess);
        assert(genDesc.prepareCount == 1 && genDesc.completeCount == 1 && !genDesc.prepared);
        assert((sentOpcodes == std::vector<uint16_t>{0x2005, 0x200b}));
        assert(gLiveTempDescs == 0);
        assert(bridge.isTrackedMtkAddr(7) && !bridge.isTrackedMtkAddr(9));

        // IOBufferMemoryDescriptor uses zero copy (prepareCount == 0).
        sentOpcodes.clear();
        IOBufferMemoryDescriptor bufDesc;
        bufDesc.bytes = {0x35, 0x20, 0x07, 0, 1, 2, 3, 4, 5, 6};
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, req, nullptr,
                                          &bufDesc, len, nullptr, 1000) == kIOReturnSuccess);
        assert(bufDesc.prepareCount == 0 && sentOpcodes.size() == 1 && sentOpcodes[0] == 0x2035);

        // Forget device state and the MediaTek address on destruction. A new 0x200B injects 0x2005 again.
        bridge.handleUsbDeviceTerminated(&mtkDev);
        assert(!bridge.isTrackedMtkAddr(7));
        sentOpcodes.clear();
        uint8_t rawScan[10] = {0x0b, 0x20, 0x07};
        assert(bridge.handleDeviceRequest(fakeUsbSend, &mtkDev, &client, req, rawScan,
                                          nullptr, len, nullptr, 1000, 7) == kIOReturnSuccess);
        assert((sentOpcodes == std::vector<uint16_t>{0x2005, 0x200b}));
        assert(bridge.isTrackedMtkAddr(7));
        assert(gLiveTempDescs == 0);
    }

    // 5. Onboard mSBC encoding with 0x0428 to 0x043D substitution, sync/async I/O, event translation, 0x2C airMode and isolation.
    {
        IOService client, mtkDev;
        mtkDev.setProperty("idVendor", 0x13d3, 32);
        mtkDev.setProperty("idProduct", 0x3568, 32);

        const uint8_t cmd0428[20] = {
            0x28, 0x04, 0x11, 0x33, 0x00,
            0x40, 0x1f, 0x00, 0x00, 0x40, 0x1f, 0x00, 0x00,
            0x0c, 0x00, 0x63, 0x00, 0x02, 0x80, 0x03
        };
        StandardUSB::DeviceRequest scoReq{0x21, 0, 0, 0, 20};
        std::vector<uint8_t> lastSent;
        uint16_t lastWLen = 0;
        auto captureSend = [&](void *, IOService *, StandardUSB::DeviceRequest &r, void *d,
                               IOMemoryDescriptor *desc, unsigned int &len,
                               IOUSBHostCompletion *comp, unsigned int) -> IOReturn {
            assert(!bridge.hciLock->held && !bridge.evtLock->held);
            lastWLen = r.wLength;
            if (desc) {
                lastSent = desc->bytes;
            } else if (d) {
                auto *b = static_cast<uint8_t *>(d);
                lastSent.assign(b, b + r.wLength);
            }
            len = r.wLength;
            if (comp && comp->action)
                comp->action(comp->owner, comp->parameter, kIOReturnSuccess, r.wLength);
            return kIOReturnSuccess;
        };

        // (a) Keep 0x0428 when the event hook is unavailable (evtRouted=false).
        unsigned int outLen = 20;
        assert(bridge.handleDeviceRequest(captureSend, &mtkDev, &client, scoReq,
                                          const_cast<uint8_t *>(cmd0428), nullptr,
                                          outLen, nullptr, 1000, 7) == kIOReturnSuccess);
        assert(lastWLen == 20 && lastSent[0] == 0x28 && lastSent[1] == 0x04);
        assert(bridge.snapshot().escoSent == 0);

        // (b) With event routing, replace async 0x0428 with 62-byte 0x043D, report 20 bytes and release temporary descriptors.
        bridge.setEvtRouted(true);
        assert(bridge.snapshot().evtRouted);
        struct CtlCbState { unsigned calls{}; uint32_t bytes{}; } ctlCb;
        auto ctlAction = [](void *o, void *p, IOReturn st, uint32_t n) {
            auto *s = static_cast<CtlCbState *>(o);
            auto *b = static_cast<bt::patch::Bridge *>(p);
            assert(st == kIOReturnSuccess && !b->evtLock->held);
            ++s->calls;
            s->bytes = n;
        };
        IOUSBHostCompletion userCtlComp{&ctlCb, ctlAction, &bridge};
        assert(bridge.handleDeviceRequest(captureSend, &mtkDev, &client, scoReq,
                                          const_cast<uint8_t *>(cmd0428), nullptr,
                                          outLen, &userCtlComp, 1000, 7) == kIOReturnSuccess);
        assert(lastWLen == 62 && lastSent.size() == 62 && lastSent[0] == 0x3d && lastSent[1] == 0x04);
        assert(ctlCb.calls == 1 && ctlCb.bytes == 20 && gLiveTempDescs == 0);
        assert(bridge.snapshot().escoSent == 1);

        // (c) Async event reads (EP 0x81) isolate device, process and direction. Translate 0x0F opcodes and 0x2C airMode 5 to 3.
        int fakeEvtPipe = 1;
        struct EvtCbState {
            unsigned calls{};
            bool sawPrepared{};
            IOMemoryDescriptor *desc{};
        } evtCb;
        auto evtAction = [](void *o, void *p, IOReturn, uint32_t) {
            auto *s = static_cast<EvtCbState *>(o);
            auto *b = static_cast<bt::patch::Bridge *>(p);
            assert(!b->evtLock->held);
            ++s->calls;
            if (s->desc) s->sawPrepared = s->desc->prepared;
        };
        IOUSBHostCompletion userEvtComp{&evtCb, evtAction, &bridge};

        // Bypass prepare for other processes, non-MediaTek addresses, OUT requests and oversized reads.
        IOMemoryDescriptor skipDesc;
        skipDesc.direction = kIODirectionIn;
        skipDesc.bytes = {0x0f, 0x04, 0x00, 0x01, 0x3d, 0x04};
        unsigned directEvtCalls = 0;
        auto directEvtOrig = [&](void *, IOMemoryDescriptor *, uint32_t,
                                 IOUSBHostCompletion *comp, uint32_t) -> IOReturn {
            assert(comp == &userEvtComp);
            ++directEvtCalls;
            return kIOReturnSuccess;
        };
        assert(bridge.handleEvtIoAsync(directEvtOrig, &fakeEvtPipe, &skipDesc, 272, &userEvtComp, 0, 7, false) == kIOReturnSuccess);
        assert(bridge.handleEvtIoAsync(directEvtOrig, &fakeEvtPipe, &skipDesc, 272, &userEvtComp, 0, 99, true) == kIOReturnSuccess);
        assert(bridge.handleEvtIoAsync(directEvtOrig, &fakeEvtPipe, &skipDesc, 2048, &userEvtComp, 0, 7, true) == kIOReturnSuccess);
        skipDesc.direction = kIODirectionOut;
        assert(bridge.handleEvtIoAsync(directEvtOrig, &fakeEvtPipe, &skipDesc, 272, &userEvtComp, 0, 7, true) == kIOReturnSuccess);
        assert(directEvtCalls == 4 && skipDesc.prepareCount == 0 && skipDesc.refCount == 1);

        // On 0x0F Command Status, change byte[4] from 0x3d to 0x28 in place and balance complete/release.
        IOMemoryDescriptor evt0fDesc;
        evt0fDesc.direction = kIODirectionIn;
        evt0fDesc.bytes = {0x0f, 0x04, 0x00, 0x01, 0x3d, 0x04};
        evtCb.desc = &evt0fDesc;
        auto completeEvtOrig = [&](void *, IOMemoryDescriptor *md, uint32_t,
                                   IOUSBHostCompletion *comp, uint32_t) -> IOReturn {
            assert(comp != &userEvtComp && md->prepared && md->refCount == 2);
            comp->action(comp->owner, comp->parameter, kIOReturnSuccess, static_cast<uint32_t>(md->bytes.size()));
            return kIOReturnSuccess;
        };
        assert(bridge.handleEvtIoAsync(completeEvtOrig, &fakeEvtPipe, &evt0fDesc, 272, &userEvtComp, 0, 7, true) == kIOReturnSuccess);
        assert(evt0fDesc.bytes[4] == 0x28 && !evt0fDesc.prepared && evt0fDesc.refCount == 1 && !evtCb.sawPrepared);

        // A synchronous 0x2C SyncConnComplete read maps airMode 5 to 3 and disarms the translator.
        IOMemoryDescriptor evt2cDesc;
        evt2cDesc.direction = kIODirectionIn;
        evt2cDesc.bytes = {
            0x2c, 0x11, 0x00, 0x00, 0x0e, 1, 2, 3, 4, 5, 6,
            0x02, 0x0c, 0x04, 0x3c, 0x00, 0x3c, 0x00, 0x05
        };
        uint32_t gotBytes = 0;
        auto syncEvtOrig = [&](void *, IOMemoryDescriptor *md, uint32_t, uint32_t &outN, uint32_t) -> IOReturn {
            outN = static_cast<uint32_t>(md->bytes.size());
            return kIOReturnSuccess;
        };
        assert(bridge.handleEvtIoSync(syncEvtOrig, &fakeEvtPipe, &evt2cDesc, 272, gotBytes, 0, 7, true) == kIOReturnSuccess);
        assert(gotBytes == 19 && evt2cDesc.bytes[18] == 0x03 && !evt2cDesc.prepared);
        const auto snapEsco = bridge.snapshot();
        assert(snapEsco.escoRenamed == 1 && snapEsco.escoAirFixed == 1 &&
               snapEsco.escoLastStatus == 0 && snapEsco.escoLastComplete == 0 &&
               snapEsco.escoLastRxLen == 60 && snapEsco.escoLastTxLen == 60 &&
               snapEsco.escoLastAirMode == 5);

        // (d) On async 0x043D submission failure, cancel pending state, free the buffer and fall back to 0x0428.
        unsigned submitAttempt = 0;
        auto failFirstSend = [&](void *, IOService *, StandardUSB::DeviceRequest &r, void *d,
                                 IOMemoryDescriptor *desc, unsigned int &len,
                                 IOUSBHostCompletion *, unsigned int) -> IOReturn {
            ++submitAttempt;
            if (submitAttempt == 1) {
                assert(r.wLength == 62 && desc != nullptr);
                return kIOReturnError;
            }
            assert(r.wLength == 20 && d != nullptr);
            len = 20;
            return kIOReturnSuccess;
        };
        assert(bridge.handleDeviceRequest(failFirstSend, &mtkDev, &client, scoReq,
                                          const_cast<uint8_t *>(cmd0428), nullptr,
                                          outLen, &userCtlComp, 1000, 7) == kIOReturnSuccess);
        assert(submitAttempt == 2 && gLiveTempDescs == 0 && !bridge.esco.isArmed());
        assert(bridge.snapshot().escoSent == 1);

        // (e) Pair failed async event submissions with complete and release.
        IOMemoryDescriptor failEvtDesc;
        failEvtDesc.direction = kIODirectionIn;
        failEvtDesc.bytes.assign(16, 0);
        auto failEvtOrig = [&](void *, IOMemoryDescriptor *, uint32_t,
                               IOUSBHostCompletion *, uint32_t) -> IOReturn {
            return kIOReturnError;
        };
        assert(bridge.handleEvtIoAsync(failEvtOrig, &fakeEvtPipe, &failEvtDesc, 272, &userEvtComp, 0, 7, true) == kIOReturnError);
        assert(failEvtDesc.prepareCount == 1 && failEvtDesc.completeCount == 1 &&
               !failEvtDesc.prepared && failEvtDesc.refCount == 1);
    }
    assert(gLiveProps == 0 && gLiveParentRefs == 0);

    // 6. Release all locks and notifiers.
    IONotifier n1{}, n2{};
    gLiveNotifiers = 2;
    bridge.usbIfNotifier = &n1;
    bridge.usbTermNotifier = &n2;
    bridge.release();
    assert(gLiveLocks == 0 && gLiveNotifiers == 0 && gLiveTempDescs == 0 && gLiveProps == 0);
    puts("Module B kernel adapter passed conflict, lock order, read-only page, device isolation, reference and cleanup checks");
    return 0;
}
