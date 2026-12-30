#pragma once

namespace wa::tahoe {
// WCLConfigManager::loadHwMacAddr on 25G332 reads a 12-byte 0x167 result with address at +4. Return the
// controller's permanent address even after private address activation.
template<class Endpoint>
IOReturn hardwareAddress(Endpoint &e,void *out) {
    struct Address { uint32_t version; IOEthernetAddress mac; uint8_t pad[2]; };
    static_assert(sizeof(Address)==12 && offsetof(Address,mac)==4 && sizeof(IOEthernetAddress)==6);
    Address address{APPLE80211_VERSION, {}, {}};
    const bool ok=out && e.controller->getHardwareAddress(&address.mac)==kIOReturnSuccess;
    if (!out) return kIOReturnBadArgument;
    e.query();
    if (!ok) return kIOReturnNotReady;
    __builtin_memcpy(out,&address,sizeof address);
    return kIOReturnSuccess;
}
} // namespace wa::tahoe
