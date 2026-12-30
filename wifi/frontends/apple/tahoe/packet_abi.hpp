#pragma once
#include <tahoe/io80211_awdl.h>
#include "packet_storage.hpp"

class WhateverAirPacket final : public IO80211NetworkPacket {
    OSDeclareDefaultStructors(WhateverAirPacket)
public:
    uint8_t *getVirtualAddress() override { return wa::tahoe::PacketStorage::base(*this); }
    unsigned getBufferSize() override { return wa::tahoe::PacketStorage::capacity; }
};
OSDefineMetaClassAndStructors(WhateverAirPacket,IO80211NetworkPacket)

class WhateverAirPacketPool final : public IOSkywalkPacketBufferPool {
    OSDeclareDefaultStructors(WhateverAirPacketPool)
public:
    IOReturn newPacket(IOSkywalkPacketDescriptor *d,IOSkywalkPacket **out) override {
        // Pool initialization returns IOReturn. Only packet initWithPool returns a boolean.
        return wa::tahoe::PacketStorage::bind<WhateverAirPacket>(this,d,out)
               ? kIOReturnSuccess : kIOReturnNoMemory;
    }
    static WhateverAirPacketPool *create(const char *name,OSObject *owner,unsigned count) {
        if (IOSkywalkPacketBufferPool::metaClass->getClassSize()!=sizeof(IOSkywalkPacketBufferPool) ||
            IO80211NetworkPacket::metaClass->getClassSize()!=sizeof(IO80211NetworkPacket)) return nullptr;
        const PoolOptions options{count,count,wa::tahoe::PacketStorage::capacity,1,4096,0,0};
        auto *p=new WhateverAirPacketPool;
        if (p && !p->initWithName(name,owner,0,&options)) { p->release(); return nullptr; }
        return p;
    }
};
OSDefineMetaClassAndStructors(WhateverAirPacketPool,IOSkywalkPacketBufferPool)
static_assert(sizeof(WhateverAirPacketPool)==0xc0 && sizeof(WhateverAirPacket)==0x78);
