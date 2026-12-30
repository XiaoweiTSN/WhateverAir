#pragma once
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/usb/USB.h>
#include <IOKit/usb/IOUSBHostDevice.h>
#include <IOKit/usb/IOUSBHostInterface.h>
#include <kern/clock.h>
#include "hci.hpp"

namespace bt {
// One owner and one outstanding read per start. Synchronous requests retain no caller buffers.
struct USB {
    IOService *client;
    IOUSBHostDevice *device;
    IOUSBHostInterface *interface{};
    IOUSBHostPipe *pipe{};
    IOLock *lock{};
    IOBufferMemoryDescriptor *buffer{};
    bool prepared{}, completed{};
    uint32_t received{};
    IOReturn result{};

    bool live() const {
        return !client->isInactive() && !device->isInactive() &&
               (!interface || !interface->isInactive());
    }
    bool open() {
        if (!device->open(client)) return false;
        device->setProperty("FirmwareLoaded",false);
        return true;
    }
    static uint8_t endpoint(IOUSBHostInterface *port) {
        auto cfg=port->getConfigurationDescriptor();
        auto desc=port->getInterfaceDescriptor();
        if (!cfg || !desc || desc->bInterfaceClass!=0xe0 ||
            desc->bInterfaceSubClass!=1 || desc->bInterfaceProtocol!=1) return 0;
        // The audio interface may also use the Bluetooth class. Require both ACL endpoints and an event endpoint.
        bool in=false, out=false;
        uint8_t events=0;
        const StandardUSB::EndpointDescriptor *ep=nullptr;
        while ((ep=StandardUSB::getNextEndpointDescriptor(cfg,desc,ep))) {
            const bool input=StandardUSB::getEndpointDirection(ep)==kUSBIn;
            auto type=StandardUSB::getEndpointType(ep);
            if (type==kUSBInterrupt && input) events=StandardUSB::getEndpointAddress(ep);
            if (type==kUSBBulk) (input ? in : out)=true;
        }
        return in && out ? events : 0;
    }
    bool configure() {
        auto desc=device->getDeviceDescriptor();
        if (!desc || !desc->bNumConfigurations) return false;
        auto cfg=device->getConfigurationDescriptor(0);
        if (!cfg || device->setConfiguration(cfg->bConfigurationValue)!=kIOReturnSuccess)
            return false;
        OSIterator *iter=device->getChildIterator(gIOServicePlane);
        if (!iter) return false;
        while (auto child=iter->getNextObject()) {
            auto port=OSDynamicCast(IOUSBHostInterface,child);
            if (!port) continue;
            auto address=endpoint(port);
            if (!address) continue;
            if (port->open(client)) {
                port->retain();
                interface=port;
                pipe=port->copyPipe(address);
            }
            break;
        }
        iter->release();
        if (!pipe || !(lock=IOLockAlloc())) return false;
        buffer=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,kIODirectionIn,4096);
        prepared=buffer && buffer->prepare(kIODirectionIn)==kIOReturnSuccess;
        return prepared;
    }
    void close() {
        if (prepared) buffer->complete(kIODirectionIn);
        if (buffer) buffer->release();
        if (lock) IOLockFree(lock);
        if (pipe) pipe->release();
        if (interface) {
            interface->close(client);
            interface->release();
        }
        device->close(client);
    }
    static uint64_t ms() {
        uint64_t t,ns;
        clock_get_uptime(&t);
        absolutetime_to_nanoseconds(t,&ns);
        return ns/1000000;
    }
    static void delay(unsigned n) { IOSleep(n); }
    bool control(uint8_t type,uint8_t request,uint16_t value,uint16_t index,
                 uint8_t *p,uint16_t n,unsigned &got,unsigned timeout) {
        StandardUSB::DeviceRequest setup{type,request,value,index,n};
        got=0;
        auto rc=device->deviceRequest(client,setup,p,got,timeout);
        if (rc==kIOReturnTimeout && type==0xc0 && request==1) {
            got=0;
            return true;
        }
        return rc==kIOReturnSuccess && got<=n;
    }
    bool command(uint8_t *p,uint16_t n,unsigned timeout) {
        StandardUSB::DeviceRequest setup{0x20,0,0,0,n};
        uint32_t got=0;
        return interface->deviceRequest(setup,p,got,timeout)==kIOReturnSuccess && got==n;
    }

    static void complete(void *owner,void *,IOReturn rc,uint32_t bytes) {
        auto &u=*static_cast<USB *>(owner);
        IOLockLock(u.lock);
        u.received=bytes;
        u.result=rc;
        u.completed=true;
        IOLockWakeup(u.lock,&u.completed,true);
        IOLockUnlock(u.lock);
    }
    bool submit() {
        IOUSBHostCompletion cb{this,complete,nullptr};
        completed=false;
        auto rc=pipe->io(buffer,4096,&cb,0);
        if (rc==kIOUSBPipeStalled && pipe->clearStall(true)==kIOReturnSuccess)
            rc=pipe->io(buffer,4096,&cb,0);
        return rc==kIOReturnSuccess;
    }
    bool wait(uint8_t *p,unsigned &n,uint64_t until) {
        auto now=ms();
        uint64_t deadline;
        clock_interval_to_deadline(now<until ? unsigned(until-now) : 0,kMillisecondScale,&deadline);
        IOLockLock(lock);
        while (!completed)
            if (IOLockSleepDeadline(lock,&completed,deadline,THREAD_UNINT)==THREAD_TIMED_OUT)
                break;
        bool ok=completed && result==kIOReturnSuccess && received<=257;
        if (ok) {
            n=received;
            memcpy(p,buffer->getBytesNoCopy(),n);
        }
        IOLockUnlock(lock);
        return ok;
    }
    void cancel() {
        // Wait for callbacks to exit before reusing the buffer or releasing the stack session. Do not hold the callback lock.
        pipe->abort(IOUSBHostIOSource::kAbortSynchronous);
    }
    void publish(const Report &r);
};
}
