#include "pci.hpp"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMapper.h>
#include <libkern/OSByteOrder.h>
#ifdef WA_EVENT_PROBE
#include <kern/clock.h>
#include <mach/mach_time.h>
#endif

namespace wa::darwin {

bool PciDevice::open() {
    return !dev.isOpen() && dev.open(&client, 0);
}

bool PciDevice::close() {
    dev.close(&client);
    return !dev.isOpen(&client);
}

uint32_t PciDevice::identity() {
    return dev.configRead32(static_cast<UInt8>(0));
}

bool PciDevice::active() {
    return !client.isInactive() && !dev.isInactive();
}

bool PciDevice::powered() {
    UInt8 offset = 0;
    if (!dev.findPCICapability(kIOPCIPowerManagementCapability, &offset) ||
        offset < 0x40 || offset > 0xf8 || (offset & 3)) return false;
    return !(dev.configRead16(static_cast<UInt8>(offset + 4)) & 3);
}

uint16_t PciDevice::command() {
    return dev.configRead16(static_cast<UInt8>(kIOPCIConfigCommand));
}

void PciDevice::memory(bool enabled) {
    // Returns the old value. Read command back to confirm success.
    dev.setMemoryEnable(enabled);
}

uint64_t PciDevice::mapBar0() {
    constexpr UInt8 reg = kIOPCIConfigBaseAddress0;
    if (bar || !active() || !dev.isOpen(&client)) return 0;
    auto cfg = dev.configRead32(reg);
    if (cfg == UINT32_MAX || (cfg & 1)) return 0;
    bar = dev.mapDeviceMemoryWithRegister(reg);
    if (!bar) return 0;
    length = bar->getLength();
    auto address = bar->getVirtualAddress();
    if (!length || !address || (address & 3) || length > UINTPTR_MAX - address) {
        unmap();
        return 0;
    }
    base = reinterpret_cast<volatile void *>(address);
    return length;
}

void PciDevice::unmap() {
    base = nullptr;
    length = 0;
    if (bar) bar->release();
    bar = nullptr;
}

bool PciDevice::valid(uint32_t off) const {
    return base && !(off & 3) && static_cast<uint64_t>(off) + 4 <= length;
}

bool PciDevice::read32(uint32_t off, uint32_t &value) {
    if (!valid(off) || !active()) return false;
    value = OSReadLittleInt32(base, off);
    return true;
}

bool PciDevice::write32(uint32_t off, uint32_t value) {
    if (!valid(off) || !active()) return false;
    OSWriteLittleInt32(base, off, value);
    OSSynchronizeIO();
    return true;
}

void PciDevice::sleepMs(unsigned ms) { IOSleep(ms); }

#ifdef WA_EVENT_PROBE
uint64_t PciDevice::uptimeUs() const {
    uint64_t ns=0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns/1000;
}
#endif

int PciDevice::messageInterrupt() {
    // Enumerate only. Leave interrupt sources detached.
    for (int index = 0; index < 32; ++index) {
        int type = 0;
        if (dev.getInterruptType(index, &type) != kIOReturnSuccess) break;
        if (type & (kIOInterruptTypePCIMessaged | kIOInterruptTypePCIMessagedX)) return index;
    }
    return -1;
}

bool PciDevice::checkDma32() {
    // Check 32-bit I/O virtual addresses and segment lengths without publishing addresses, enabling bus
    // mastering or starting DMA.
    constexpr UInt32 bytes = 4096;
    auto *buffer = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut, bytes, 0xfffff000ULL);
    if (!buffer) return false;
    auto *mapper = IOMapper::copyMapperForDevice(&dev);
    auto *dma = IODMACommand::withSpecification(kIODMACommandOutputHost32, 32, bytes,
                                                IODMACommand::kMapped, 0, 16, mapper);
    bool ok = false;
    if (dma && dma->setMemoryDescriptor(buffer, false) == kIOReturnSuccess) {
        if (dma->prepare() == kIOReturnSuccess) {
            IODMACommand::Segment32 segment{};
            UInt64 offset = 0;
            UInt32 count = 1;
            ok = dma->gen32IOVMSegments(&offset, &segment, &count) == kIOReturnSuccess &&
                 count == 1 && offset == bytes && segment.fLength == bytes &&
                 segment.fIOVMAddr && !(segment.fIOVMAddr & 15) &&
                 segment.fIOVMAddr <= UINT32_MAX - (bytes - 1);
            if (dma->complete() != kIOReturnSuccess) ok = false;
        }
        if (dma->clearMemoryDescriptor(false) != kIOReturnSuccess) ok = false;
    }
    if (dma) dma->release();
    if (mapper) mapper->release();
    buffer->release();
    return ok;
}

} // namespace wa::darwin
