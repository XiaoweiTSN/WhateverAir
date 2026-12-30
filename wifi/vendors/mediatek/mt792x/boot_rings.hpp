#pragma once

#include "boot.hpp"
#include "runtime_wire.hpp"
#include "abi/mt7922.h"

namespace wa::mt792x::rom {

struct Packet {
    WaMtkRx message;
    uint32_t bytes, frame, body;
};

struct Receiver {
    virtual bool consume(unsigned ring, const Packet &packet, const uint8_t *data,
                         uint8_t expected, bool &matched) = 0;
protected:
    ~Receiver() = default;
};

struct RxProgress {
    uint32_t lane = 0;
    uint32_t tail = 0;
    uint32_t cpu = UINT32_MAX;
    uint32_t device = UINT32_MAX;
    bool available = false;
};

// Sole descriptor and doorbell owner. Cross-check first reply via MSI and RX completion. Poll events during
// boot and add RX2 during scans. Await each acknowledged command separately.
class Rings {
    Lease &bus;
    Transfer &io;
    BootTrace &t;
    AdapterAddress &adapter;
    unsigned commandHead = 0;
    unsigned scatterHead = 0;
    unsigned tails[3]{};
    unsigned waits = 4000;
    unsigned dataHead = 0;
    bool dataEnabled = false;
    uint32_t initialIrqs = 0;
    bool fail(const char *result);
    bool pause(unsigned iteration);
    bool transmit(const uint8_t *data, unsigned bytes, bool raw, TxTrace &stats);
    bool take(unsigned id, const uint8_t *&data, unsigned &bytes);
    bool giveBack(unsigned id);
    bool consume(bool aux, Command expected, bool &matched);
    bool receive(Command expected);
#if defined(WA_AWDL) || defined(WA_RADIO_PROBE)
    unsigned prefix(unsigned id) const;
#endif

public:
    Rings(Lease &access, Transfer &transfer, BootTrace &trace, AdapterAddress &mac)
        : bus(access), io(transfer), t(trace), adapter(mac) {}
    // One page per data token until matching TX_FREE. Resident RX2 expands from 32 to 128 slots (470 of 512
    // pages). Passive scanning keeps 246 pages.
    static constexpr unsigned dataPages = 128;
    static constexpr unsigned rxDataPages = 128;
    static constexpr unsigned rxExtraPages = rxDataPages - 32;
    static constexpr unsigned residentPages = 246 + rxExtraPages + dataPages;
    void enableData() { dataEnabled = true; }
    bool allocate();
    bool command(const uint8_t *data, unsigned length, TxTrace &tx);
    bool raw(unsigned number, const uint8_t *&data, unsigned &bytes);
    bool recycle(unsigned number);
    DmaPage dataPage(unsigned token);
    bool pushData(unsigned token, unsigned length, bool &full);
    bool txIdle(bool &idle);
    bool program();
    bool ready();
    bool dataIdle();
    bool drained(RxProgress &progress, bool &empty);
    bool pendingRx(bool network=true) const;
#ifdef WA_AWDL
    unsigned networkPrefix() const;
#endif
#ifdef WA_RADIO_PROBE
    struct ReadyRx { uint32_t rx0,rx2,rx4; };
    ReadyRx readyPrefix() const;
#endif
    bool kick();
    bool clear();
    bool arm();
    bool proof();
    bool mask();
    bool send(const Request &request);
    bool scatter(const uint8_t *bytes, unsigned size, uint32_t &sent);
    bool issue(runtime::Op op, uint8_t sequence, TxTrace &stats, uint16_t channels = 0);
    bool observe(unsigned number, Receiver &receiver, uint8_t expected, bool &matched, bool &received);
};

} // namespace wa::mt792x::rom
