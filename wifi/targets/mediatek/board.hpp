#pragma once
#include "machine.hpp"
#include "bridge/radio.hpp"
#include "platform/placement.hpp"

namespace wa::mt7922 {
// Target firmware and queues. Match generations published with WABoard in the same device pass.
struct HardwareTrace {
    uint32_t version=2;
    uint32_t error=0, rollback=0, initialMaster=0, pages=0, msi=0, ready=0, after=0;
    uint32_t bands=0, streams=0, he=0, coexLength=0, coexCount=0;
    uint32_t issued=0, drained=0, stale=0, returns=0, timeouts=0;
    uint32_t command=0, ext=0, event=0, status=0, malformed=0, errors=0;
    // Preserve the last device error across restarts and normal sleep.
    uint32_t faultPhase=0, faultPending=0, faultCommand=0, faultExt=0, faultEvent=0;
    uint32_t faultStatus=0, faultReady=0, faultDma=0;
    uint32_t received=0, returned=0;
    uint32_t pending=0, accepted=0, busy=0, success=0, failed=0, late=0;
    mt792x::InterruptStats runtime{};
    uint32_t wrongPeer=0, noPair=0, generation=0;
};
static_assert(sizeof(HardwareTrace)==52*4);

class Board {
    Pci &pci;
    Transfer &io;
    Authenticator &auth;
    Control control{};
    Counters ids{};
    alignas(Machine) uint8_t memory[sizeof(Machine)]{};
    Machine *current=nullptr;
    void snapshot(const Machine &);
public:
    HardwareTrace hardware{};
#ifdef WA_EVENT_PROBE
    // Record first takeover only. Power cycles, recovery and wake preserve reboot timing.
    mt792x::AttachProbe firstBoot{};
#ifdef WA_AWDL
    mt792x::DirectRxProbe directProbe{};
    mt792x::AirProbe airProbe{};
    mt792x::VisitTrace visits{};
    mt792x::CostTrace cost{};
#endif
#endif
#ifdef WA_BA_PROBE
    mt792x::BaRxProbe baProbe{};
#endif
#ifdef WA_RADIO_PROBE
    mt792x::RadioTrace observation{};
#endif
    const char *where="idle", *detail="none";
    const char *faultStep="none", *faultResult="none";
    Board(Pci &p,Transfer &d,Authenticator &a) : pci(p),io(d),auth(a) {}
    Board(const Board &)=delete;
    Runtime *start(Radio &radio,Host &host,BlockAckPolicy owners={},BlockAckPolicy directOwners={});
    bool updateRegion(const Region &next) { return current && current->updateRegion(next); }
    bool stop(Radio &radio, Cause why);
    void limitAggregation(unsigned frames) { if (current) current->aggregateLimit=frames; }
    void refresh(Radio &radio) {
        if (current) {
            current->session.snapshot(radio.metrics);
            radio.metrics.link.txBudget=current->stationDepth(Ac::BestEffort);
            snapshot(*current);
        }
        hardware.generation=radio.metrics.generation=radio.publication;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        directProbe.generation=radio.publication;
        airProbe.generation=radio.publication;
        visits.generation=radio.publication;
        cost.generation=radio.publication;
#endif
#ifdef WA_BA_PROBE
        baProbe.generation=radio.publication;
#endif
#ifdef WA_RADIO_PROBE
        observation.generation=radio.publication;
#endif
    }
};
}
