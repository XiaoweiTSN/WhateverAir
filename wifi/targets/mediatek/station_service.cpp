#include "platform/darwin/pci.hpp"
#include "platform/darwin/transfer.hpp"
#include "board.hpp"
#include "bridge/rsn.hpp"
#include "bridge/regdb.hpp"
#include "station_build.hpp"
#include "environment.hpp"

namespace {
constexpr wa::Region world() {
    wa::Region initial{};
    const char code[2]={'0','0'};
    wa::lookupRegion(code,initial);
    return initial;
}
constexpr auto region=world();
static_assert(region.count>0);

// Only target assembly sees PCI, chipset, authenticator and system frontend together.
struct Card final : wa::Radio {
    IOService &service;
    wa::darwin::TransferState storage{};
    wa::darwin::PciDevice pci;
    wa::darwin::DmaTransfer transfer;
    wa::Personal keys;
    wa::mt7922::StationBuild setup;
    wa::mt7922::Board board;
#ifdef WA_EVENT_PROBE
    bool bootPublished=false;
#endif
    Card(IOPCIDevice &dev,IOService &owner,const wa::Region &map)
        : Radio(map),service(owner),pci(dev,owner),transfer(dev,owner,storage),
          board(pci,transfer,keys) {}
    wa::Runtime *boot(wa::Host &front) override {
        return setup.apply(board.start(*this,front,setup.owners,setup.directOwners),wa::mt7922::stationScans());
    }
    bool updateRegion(const wa::Region &next) override {
        if (!board.updateRegion(next)) return false;
        commitRegion(next);
        service.setProperty("WACountry",next.code);
        return true;
    }
    bool stop(wa::Cause why) override { return board.stop(*this,why); }
    void observe() override {
        board.refresh(*this);
        service.setProperty("WADeviceStep",board.where);
        service.setProperty("WADeviceResult",board.detail);
        service.setProperty("WAFaultStep",board.faultStep);
        service.setProperty("WAFaultResult",board.faultResult);
        service.setProperty("WAMT7922",&board.hardware,sizeof board.hardware);
#ifdef WA_EVENT_PROBE
        if (!bootPublished && metrics.boots)
            bootPublished=service.setProperty("WAMT7922Boot",&board.firstBoot,sizeof board.firstBoot);
#ifdef WA_AWDL
        service.setProperty("WAMT7922Direct",&board.directProbe,sizeof board.directProbe);
        service.setProperty("WAMT7922Air",&board.airProbe,sizeof board.airProbe);
        service.setProperty("WAMT7922Visit",&board.visits,sizeof board.visits);
        service.setProperty("WAMT7922Step",&board.cost,sizeof board.cost);
#endif
#endif
#ifdef WA_BA_PROBE
        service.setProperty("WAMT7922Ba",&board.baProbe,sizeof board.baProbe);
#endif
#ifdef WA_RADIO_PROBE
        service.setProperty("WAMT7922Radio",&board.observation,sizeof board.observation);
#endif
        wa::mt7922::BoardSnapshot snapshot(metrics);
        service.setProperty("WABoard",&snapshot,sizeof snapshot);
    }
};
}

class WhateverAirMT7922 final : public IOService {
    OSDeclareDefaultStructors(WhateverAirMT7922)
    wa::tahoe::Native native{};
    bool attempted=false;
    Card *card=nullptr;
public:
    bool start(IOService *provider) override;
    IOWorkLoop *getWorkLoop() const override {
        auto *loop=native.workLoop();
        return loop ? loop : IOService::getWorkLoop();
    }
};
OSDefineMetaClassAndStructors(WhateverAirMT7922, IOService)

bool WhateverAirMT7922::start(IOService *provider) {
    if (__atomic_exchange_n(&attempted,true,__ATOMIC_ACQ_REL)) return false;
    auto *dev=OSDynamicCast(IOPCIDevice,provider);
    auto *category=OSDynamicCast(OSString,getProperty(kIOMatchCategoryKey));
    if (!dev || !category || !category->isEqualTo(kIODefaultMatchCategoryKey) ||
        !supportedBuild() || dev->isInactive() || dev->isOpen() ||
        !wa::mt792x::supportedPci(dev->configRead32(static_cast<UInt8>(0))) ||
        (dev->configRead32(static_cast<UInt8>(8))>>8)!=0x028000) return false;
    if (!IOService::start(provider)) return false;
    auto *space=IOMallocZero(sizeof(Card));
    if (!space) { IOService::stop(provider); return false; }

    // Retain queues, interrupt references and target objects from startup to shutdown. No live unload.
    retain();
    dev->retain();
    card=new(wa::Placement{space}) Card(*dev,*this,region);
    setProperty("WAInput",WA_INPUT);
    setProperty("WAStage","station");
#ifdef WA_SCHEDULE
    setProperty("WASchedule",WA_SCHEDULE);
#endif
    setProperty("WACountry",region.code);
    setProperty("WAIndoor",region.indoors,8);
    native.launch(*this,*card);
    publishNative(*this,native.trace);
    registerService();
    IOLog("WhateverAir: station " WA_INPUT " native=%s pair=%x held=%u\n",native.trace.step,
          native.trace.pair,native.trace.held);
    return true;
}
