#pragma once

#include "platform/pci.hpp"
#include "platform/transfer.hpp"

namespace wa::mt792x {

constexpr bool supportedPci(uint32_t id) {
    return id == 0x792214c3 || id == 0x061614c3 || id == 0x79220b48;
}
constexpr uint32_t minBar0 = 0x100000;

enum class Failure : uint32_t {
    None, Busy, Identity, Inactive, Power, Command, Memory, Bar, Msi, Mapping,
    Ownership, Timeout, Window, ChipRead, ChipId, Unstable, DmaState, DmaActive,
    FirmwareStatus, Restore, Baseline, Transfer
};

enum Rollback : uint32_t {
    WindowUnconfirmed = 1,
    OwnershipUnconfirmed = 2,
    CommandUnconfirmed = 4,
    CloseUnconfirmed = 8,
    EngineUnconfirmed = 16,
    MasterUnconfirmed = 32,
    PendingUnconfirmed = 64,
    InterruptUnconfirmed = 128,
    ResetUnconfirmed = 256,
    RingUnconfirmed = 512,
    MappingUnconfirmed = 1024,
    PowerPolicyUnconfirmed = 2048,
};

#ifdef WA_EVENT_PROBE
// Microseconds since PCI takeover entry. Zero means the same microsecond and UINT32_MAX means unreached.
struct AttachProbe {
    uint32_t version=1, owner=0, fwState=UINT32_MAX, chip=0, revision=0, initialMaster=0;
    uint32_t dmaFlags=UINT32_MAX, attempts=0, polls=0, resetState=UINT32_MAX, before=UINT32_MAX, ready=UINT32_MAX;
    uint32_t sampleUs=UINT32_MAX, hostUs=UINT32_MAX, fwUs=UINT32_MAX, identityUs=UINT32_MAX;
    uint32_t giveUs=UINT32_MAX, takeUs=UINT32_MAX, resetUs=UINT32_MAX, resetDoneUs=UINT32_MAX;
    uint32_t checkedUs=UINT32_MAX, masterUs=UINT32_MAX, dmaUs=UINT32_MAX, romUs=UINT32_MAX, readyUs=UINT32_MAX;
};
static_assert(sizeof(AttachProbe)==25*4);
#endif

struct Evidence {
    Failure failure = Failure::None;
    uint32_t rollback = 0;
    uint64_t length = 0;
    int msi = -1;
    uint32_t attempts = 0;
    uint32_t polls = 0;
    uint32_t chip = 0;
    uint32_t revision = 0;
    uint32_t dmaFlags = 0;
    uint32_t fwState = UINT32_MAX;
    bool startedAsFirmware = false;
    bool dmaMapped = false;
    bool masterEnabled = false;
    bool opened = false;
    bool memoryChanged = false;
    bool acquired = false;
    bool identified = false;
    bool released = false;
    bool quarantined = false;
    bool requireRomCheck = false;
#ifdef WA_EVENT_PROBE
    AttachProbe probe{};
#endif
};

// Distinguish incomplete access from three known invalid values without inferring the cause of device loss.
enum class ReadFault : uint32_t { None, Unavailable, AllOnes, DeadFeed, DeadBeef };

// Borrow under exclusive ownership with PCI bus mastering off. Initial DMA state requires reset and
// quiescence before queue programming.
class Lease {
public:
    virtual bool read(uint32_t offset, uint32_t &value, ReadFault *fault = nullptr) = 0;
    virtual bool write(uint32_t offset, uint32_t value) = 0;
    virtual bool window(uint32_t page) = 0;
    virtual bool master(Transfer &io, bool enabled) = 0;
    virtual void sleepMs(unsigned ms) = 0;
#ifdef WA_EVENT_PROBE
    virtual uint32_t elapsedUs() const = 0;
#endif
protected:
    ~Lease() = default;
};

class Stage {
public:
    virtual bool run(Lease &access, Evidence &result) = 0;
protected:
    ~Stage() = default;
};

// Preserve initial checks without phase two. Require complete shutdown evidence before transfer. Cold
// checks cold startup. First resident Attach may follow a powered reboot.
enum class Origin { Cold, AfterReset, Attach };
Evidence inspect(Pci &bus, Stage *stage = nullptr, Origin origin = Origin::Cold);
const char *reason(Failure failure);

} // namespace wa::mt792x
