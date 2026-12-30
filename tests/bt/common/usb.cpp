// Mock only SDK types. Run the production adapter and record kernel calls and callback order.
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
using IOReturn=int;
enum { kIOReturnSuccess, kIOReturnTimeout, kIOUSBPipeStalled, kUSBIn, kUSBBulk,
       kUSBInterrupt, kIODirectionIn, kernel_task, gIOServicePlane, THREAD_UNINT,
       THREAD_TIMED_OUT, kMillisecondScale };
struct IOService { bool isInactive() const { return false; } };
namespace StandardUSB {
struct DeviceRequest { uint8_t type,code; uint16_t value,index,n; };
struct EndpointDescriptor { int type; uint8_t addr; };
struct Interface { int bInterfaceClass=224,bInterfaceSubClass=1,bInterfaceProtocol=1;
                   EndpointDescriptor ep[3]={{kUSBBulk,2},{kUSBInterrupt,0x81},{kUSBBulk,0x83}}; };
struct Config { unsigned bConfigurationValue=1; };
const EndpointDescriptor *getNextEndpointDescriptor(Config *,Interface *iface,const EndpointDescriptor *p) {
    return !p ? iface->ep : p==iface->ep+2 ? nullptr : p+1;
}
int getEndpointDirection(const EndpointDescriptor *p) { return p->addr&128 ? kUSBIn : 0; }
int getEndpointType(const EndpointDescriptor *p) { return p->type; }
uint8_t getEndpointAddress(const EndpointDescriptor *p) { return p->addr; }
}
struct IOUSBHostCompletion { void *owner; void (*action)(void *,void *,int,uint32_t); void *param; };
struct IOUSBHostIOSource { enum { kAbortSynchronous=1 }; };
bool active=false,held=false,allocated=false;
struct IOLock {};
IOLock *IOLockAlloc() { assert(!allocated); allocated=true; return new IOLock; }
void IOLockLock(IOLock *) { assert(!held); held=true; }
void IOLockUnlock(IOLock *) { assert(held); held=false; }
void IOLockWakeup(IOLock *,bool *,bool) { assert(held); }
void IOLockFree(IOLock *p) { assert(!active && !held); delete p; allocated=false; }
int IOLockSleepDeadline(IOLock *,bool *,uint64_t,int) { assert(held); return THREAD_TIMED_OUT; }
void clock_get_uptime(uint64_t *t) { *t=1; }
void absolutetime_to_nanoseconds(uint64_t t,uint64_t *n) { *n=t; }
void clock_interval_to_deadline(unsigned n,int,uint64_t *v) { *v=n; }
void IOSleep(unsigned) {}
struct IOBufferMemoryDescriptor {
    bool live=false;
    uint8_t data[4096]{};
    static IOBufferMemoryDescriptor *inTaskWithOptions(int,int,unsigned n) {
        assert(n==4096); return new IOBufferMemoryDescriptor;
    }
    int prepare(int) { live=true; return 0; }
    void complete(int) { assert(live && !active); live=false; }
    void release() { assert(!live); delete this; }
    void *getBytesNoCopy() { return data; }
};
struct IOUSBHostPipe {
    IOUSBHostCompletion cb{};
    bool stall=false,hang=false,owned=false;
    unsigned aborts=0;
    int io(IOBufferMemoryDescriptor *buf,unsigned n,IOUSBHostCompletion *c,unsigned t) {
        assert(buf->live && owned && !active && !t && n==4096);
        if (stall) return kIOUSBPipeStalled;
        cb=*c;
        active=hang;
        if (!hang) { buf->data[0]=14; cb.action(cb.owner,cb.param,0,6); }
        return 0;
    }
    int clearStall(bool sync) { assert(sync && stall); stall=false; return 0; }
    void abort(int mode) {
        assert(mode==1 && !held && active);
        cb.action(cb.owner,cb.param,-1,0);
        active=false;
        ++aborts;
    }
    void release() { assert(owned && !active); owned=false; }
};
struct IOUSBHostInterface : IOService {
    StandardUSB::Interface descriptor{};
    StandardUSB::Config config{};
    IOUSBHostPipe pipe{};
    bool owned=false,opened=false,deny=false;
    auto getConfigurationDescriptor() { return &config; }
    auto getInterfaceDescriptor() { return &descriptor; }
    bool open(IOService *) { assert(!opened); return opened=!deny; }
    void retain() { owned=true; }
    IOUSBHostPipe *copyPipe(int addr) {
        assert(addr==0x81 && opened && owned);
        pipe.owned=true;
        return &pipe;
    }
    void close(IOService *) { assert(!pipe.owned && opened && !allocated); opened=false; }
    void release() { assert(owned && !opened); owned=false; }
    int deviceRequest(StandardUSB::DeviceRequest r,uint8_t *,unsigned &got,unsigned) {
        assert(r.type==0x20 && !r.code && !r.value && !r.index);
        got=r.n; return 0;
    }
};
#define OSDynamicCast(t,p) static_cast<t *>(p)
struct OSIterator {
    IOUSBHostInterface voice{},hci{};
    unsigned current=0;
    IOUSBHostInterface *getNextObject() {
        ++current;
        return current==1 ? &voice : current==2 ? &hci : nullptr;
    }
    void release() { current=0; }
};
struct IOUSBHostDevice : IOService {
    unsigned bNumConfigurations=1;
    bool opened=false,ready=true;
    OSIterator children{};
    bool open(IOService *) { assert(!opened); opened=true; return true; }
    void setProperty(const char *,bool v) { ready=v; }
    auto getDeviceDescriptor() { return this; }
    auto getConfigurationDescriptor(int) { return &children.hci.config; }
    int setConfiguration(unsigned c) { assert(c==1); return 0; }
    auto getChildIterator(int) { return &children; }
    int deviceRequest(IOService *,StandardUSB::DeviceRequest,uint8_t *,unsigned &,unsigned) {
        return kIOReturnTimeout;
    }
    void close(IOService *) {
        assert(opened && !children.hci.owned && !children.voice.owned && !active);
        opened=false;
    }
};
#include "bt/common/usb.hpp"

int main() {
    IOService client;
    IOUSBHostDevice d;
    d.children.voice.descriptor.ep[2].type=0;
    auto &hci=d.children.hci;
    for (unsigned cycle=0;cycle<3;++cycle) {
        bt::USB usb{&client,&d};
        hci.deny=cycle==0;
        assert(usb.open() && !d.ready);
        assert(usb.configure()==!hci.deny);
        if (!hci.deny) {
            hci.pipe.stall=true;
            hci.pipe.hang=cycle==1;
            uint8_t data[257]{};
            unsigned n=0;
            assert(usb.control(0xc0,1,48,0,data,64,n,100) && !n);
            assert(!usb.control(0xc0,0x63,0,0,data,4,n,100));
            assert(usb.command(data,3,2000) && usb.submit());
            if (cycle==1) {
                assert(!usb.wait(data,n,2000));
                usb.cancel();
                assert(hci.pipe.aborts==1 && !active);
            } else {
                assert(usb.wait(data,n,2000) && n==6 && data[0]==14);
            }
        }
        usb.close();
        assert(!d.opened && !allocated && !active);
    }
    puts("USB endpoint, ownership, STALL, synchronous cancellation, callback and teardown order checks passed");
}
