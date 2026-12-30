#pragma once
// Model only IONetworkController media ownership and failure returns. Check vtables and imports
// in the final binary audit and system ioctl on hardware.
#include <cassert>
#include <cstdio>

namespace media {
using IOReturn=int;
constexpr int kIOReturnSuccess=0,kIOReturnUnsupported=-1,kIOReturnError=-2;
constexpr unsigned kIOMediumIEEE80211Auto=128,kIOMediumIEEE80211None=130;
constexpr unsigned kIONetworkLinkValid=1,kIONetworkLinkActive=2;
inline unsigned refuse=0, objects=0;
struct OSDictionary;
struct IONetworkMedium {
    unsigned type, speed, refs;
    static IONetworkMedium *medium(unsigned t,unsigned s) {
        if (refuse==t) return nullptr;
        ++objects;
        return new IONetworkMedium{t,s,1};
    }
    static bool addMedium(OSDictionary *,IONetworkMedium *);
    void release() {
        assert(refs);
        if (!--refs) { --objects; delete this; }
    }
};
struct OSDictionary {
    IONetworkMedium *items[2]{};
    unsigned count=0;
    static OSDictionary *withCapacity(unsigned n) {
        assert(n==2);
        return refuse==1 ? nullptr : new OSDictionary;
    }
    void release() {
        while (count) items[--count]->release();
        delete this;
    }
};
inline bool IONetworkMedium::addMedium(OSDictionary *table,IONetworkMedium *entry) {
    if (refuse==2+table->count) return false;
    assert(table->count<2 && entry);
    ++entry->refs;
    table->items[table->count++]=entry;
    return true;
}
struct Controller {
    IONetworkMedium *saved[2]{};
    const IONetworkMedium *selected=nullptr;
    unsigned status=0;
    virtual IOReturn selectMedium(const IONetworkMedium *)=0;
    bool setSelectedMedium(const IONetworkMedium *m) {
        assert(m && (m==saved[0] || m==saved[1]));
        if (refuse==5) return false;
        selected=m;
        return true;
    }
    bool publishMediumDictionary(const OSDictionary *table) {
        assert(table->count==2);
        if (refuse==4) return false;
        for (unsigned i=0;i<2;++i) {
            saved[i]=table->items[i];
            ++saved[i]->refs;
        }
        return true;
    }
    bool setLinkStatus(unsigned flags,const IONetworkMedium *m) {
        assert((flags==1 && !m) || (flags==3 && m==saved[1]));
        if (refuse==6) return false;
        status=flags;
        return true;
    }
    ~Controller() {
        for (auto *m:saved) if (m) m->release();
    }
};
struct Station final : Controller {
#include "frontends/apple/tahoe/station_media.inc"
};
}
