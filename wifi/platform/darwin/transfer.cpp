#include "transfer.hpp"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMapper.h>

namespace wa::darwin {

struct Mapping {
    IOBufferMemoryDescriptor *buffer;
    IODMACommand *dma;
    DmaPage view;
    bool attached;
    bool prepared;
};

static bool mapPage(Mapping &map, IOMapper *mapper) {
    constexpr unsigned bytes = Transfer::pageBytes;
    // Keep physical pages below 4 GiB too. On x86 descriptors and packets use ordinary cache-coherent
    // memory.
    map.buffer = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut, bytes, 0xfffff000ULL);
    if (!map.buffer) return false;
    auto *cpu = static_cast<uint8_t *>(map.buffer->getBytesNoCopy());
    if (!cpu || (reinterpret_cast<uintptr_t>(cpu) & (bytes - 1))) return false;
    bzero(cpu, bytes);
    map.dma = IODMACommand::withSpecification(kIODMACommandOutputHost32, 32, bytes,
                                               IODMACommand::kMapped, bytes, bytes, mapper);
    if (!map.dma || map.dma->setMemoryDescriptor(map.buffer, false) != kIOReturnSuccess)
        return false;
    map.attached = true;
    if (map.dma->prepare() != kIOReturnSuccess) return false;
    map.prepared = true;
    IODMACommand::Segment32 segment{};
    UInt64 offset = 0;
    UInt32 count = 1;
    if (map.dma->gen32IOVMSegments(&offset, &segment, &count) != kIOReturnSuccess ||
        count != 1 || offset != bytes || segment.fLength != bytes ||
        !segment.fIOVMAddr || (segment.fIOVMAddr & (bytes - 1)) ||
        segment.fIOVMAddr > UINT32_MAX - (bytes - 1)) return false;
    // Pages start zeroed at prepare. Detect bounce buffers before publishing addresses. If host
    // synchronization restores stale zeros over the marker, direct DDONE polling is unsafe.
    cpu[0] = 0x5a;
    cpu[bytes - 1] = 0xa5;
    const auto sync = map.dma->synchronize(kIODirectionIn);
    const bool shared = cpu[0] == 0x5a && cpu[bytes - 1] == 0xa5;
    cpu[0] = cpu[bytes - 1] = 0;
    if (sync != kIOReturnSuccess || !shared) return false;
    map.view = {cpu, segment.fIOVMAddr};
    return true;
}

bool DmaTransfer::reserve(unsigned pages) {
    if (!pages || pages > 512 || state.maps || !dev.isOpen(&client)) return false;
    state.maps = static_cast<Mapping *>(IOMallocZero(sizeof(Mapping) * pages));
    if (!state.maps) return false;
    state.count = pages;
    auto *mapper = IOMapper::copyMapperForDevice(&dev);
    bool ok = true;
    for (unsigned i = 0; ok && i < pages; ++i) {
        auto &m = state.maps[i];
        ok = !dev.isInactive() && !client.isInactive() && mapPage(m, mapper);
        for (unsigned j = 0; ok && j < i; ++j)
            ok = m.view.io != page(j).io && m.view.cpu != page(j).cpu;
    }
    if (mapper) mapper->release();
    return ok;
}

DmaPage DmaTransfer::page(unsigned index) const {
    return index < state.count ? state.maps[index].view : DmaPage{};
}

bool DmaTransfer::release() {
    if (!state.maps) return true;
    bool ok = true;
    for (unsigned i = state.count; i; --i) {
        auto &m = state.maps[i - 1];
        // Preserve references on mapping failure. Never return in-use pages to the allocator.
        if (m.prepared && m.dma->complete() != kIOReturnSuccess) {
            ok = false;
            continue;
        }
        m.prepared = false;
        if (m.attached && m.dma->clearMemoryDescriptor(false) != kIOReturnSuccess) {
            ok = false;
            continue;
        }
        if (m.dma) m.dma->release();
        if (m.buffer) m.buffer->release();
        m = {};
    }
    if (ok) {
        IOFree(state.maps, sizeof(Mapping) * state.count);
        state.maps = nullptr;
        state.count = 0;
    }
    return ok;
}

void DmaTransfer::master(bool enable) {
    dev.setBusLeadEnable(enable);
}

bool DmaTransfer::drained() {
    UInt8 offset = 0;
    if (dev.isInactive() || client.isInactive() || !dev.isOpen(&client) ||
        !dev.findPCICapability(kIOPCICapabilityIDPCIExpress, &offset) ||
        offset < 0x40 || offset > 0xf4 || (offset & 3)) return false;
    // Check PCIe Device Status Transactions Pending alongside device idle state.
    const UInt16 status = dev.configRead16(static_cast<UInt8>(offset + 10));
    return !(status & (1u << 5));
}

static void received(OSObject *, void *context, IOService *, int) {
    // Count only during ROM startup. Coalesce runtime wakeups. Leave MMIO, status clearing and RX to the
    // device task.
    auto &state=*static_cast<TransferState *>(context);
    __atomic_fetch_add(&state.irqs,1u,__ATOMIC_RELEASE);
    state.gate.raise();
}

bool DmaTransfer::bind(int index) {
    if (index < 0 || state.bound || !dev.isOpen(&client) || dev.isInactive() ||
        client.isInactive()) return false;
    state.source = index;
    if (dev.registerInterrupt(index, &client, received, &state) != kIOReturnSuccess) return false;
    state.bound = true;
    if (dev.enableInterrupt(index) != kIOReturnSuccess) return false;
    state.enabled = true;
    return true;
}

uint32_t DmaTransfer::interrupts() const {
    return __atomic_load_n(&state.irqs, __ATOMIC_ACQUIRE);
}

bool DmaTransfer::unbind() {
    if (!state.gate.quiet()) return false;
    if (!state.bound) return true;
    if (state.enabled && dev.disableInterrupt(state.source) != kIOReturnSuccess) return false;
    state.enabled = false;
    if (dev.unregisterInterrupt(state.source) != kIOReturnSuccess) return false;
    state.bound = false;
    return true;
}

void DmaTransfer::delayUs(unsigned us) { IODelay(us); }

} // namespace wa::darwin
