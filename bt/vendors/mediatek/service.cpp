#include "bt/common/usb.hpp"
#include "mt7922.hpp"
#include <pexpert/pexpert.h>
#include "image.hpp"

class WhateverBT : public IOService {
    OSDeclareDefaultStructors(WhateverBT)
public:
    bool start(IOService *) override;
    void stop(IOService *) override;
};
OSDefineMetaClassAndStructors(WhateverBT,IOService)

void bt::USB::publish(const Report &r) {
    client->setProperty("ChipID",r.chip,32);
    client->setProperty("ChipRevision",r.revision,32);
    client->setProperty("FirmwareVersion",imageVersion);
    client->setProperty("ResetCount",r.resets,32);
    client->setProperty("RetryCount",r.retries,32);
    client->setProperty("SkippedSections",r.skipped,32);
    client->setProperty("DownloadedBlocks",r.blocks,32);
    client->setProperty("LastCommand",r.lastCommand,16);
    client->setProperty("Stage",r.stage);
    if (r.loaded) {
        client->setProperty("fw_name",imageName);
        device->setName("Bluetooth USB Host Controller");
    }
    client->setProperty("FirmwareLoaded",r.loaded);
    device->setProperty("FirmwareLoaded",r.loaded);
}

bool WhateverBT::start(IOService *provider) {
    auto device=OSDynamicCast(IOUSBHostDevice,provider);
    if (!device || !IOService::start(provider)) return false;
    auto off=bt::disabled([](const char *arg) {
        int value=0;
        return PE_parse_boot_argn(arg,&value,sizeof(value));
    });
    bt::USB usb{this,device};
    auto r=bt::load(usb,bt_image,imageSize,off);
#ifdef WBT_DEBUG
    IOLog("WhateverBT: %s chip=%x resets=%u retries=%u opcode=%x\n",
          r.stage,r.chip,r.resets,r.retries,unsigned(r.lastCommand));
#endif
    if (!r.loaded) IOService::stop(provider);
    return r.loaded;
}

void WhateverBT::stop(IOService *provider) {
    setProperty("FirmwareLoaded",false);
    IOService::stop(provider);
}
