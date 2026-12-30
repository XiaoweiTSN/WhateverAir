#include "board.hpp"

namespace wa::mt7922 {
Runtime *Board::start(Radio &radio,Host &host,BlockAckPolicy owners,BlockAckPolicy directOwners) {
    if (current || radio.blocked) return nullptr;
    auto &summary=radio.metrics;
    const bool first=summary.boots==0;
    if (!control.apply(first ? Step::Init : Step::Resume,first ? 1 : 0)) {
        radio.blocked=true;
        summary.isolated=1;
        faultStep=where="session";
        faultResult=detail="control";
        ++summary.failures;
        return nullptr;
    }
    ++summary.boots;
    current=new(Placement{memory}) Machine(pci,io,radio,control,ids,host,auth);
    auto &m=*current;
    m.session.restoreStats(summary.station);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    m.pipe.visit.bind(visits,host.clock,summary.boots);
    m.pipe.visit.cost=&cost;
    m.pipe.visit.session=&radio.proximity.plan.session;
    m.tx.visit=&m.pipe.visit;
#endif
    const bool started=m.start(first ? mt792x::Origin::Attach : mt792x::Origin::AfterReset,owners,directOwners);
#ifdef WA_EVENT_PROBE
    if (first) {
        const auto &e=m.device.result();
        firstBoot=e.probe;
        firstBoot.fwState=e.fwState;
        firstBoot.chip=e.chip;
        firstBoot.revision=e.revision;
        firstBoot.initialMaster=e.masterEnabled;
        firstBoot.attempts=e.attempts;
        firstBoot.polls=e.polls;
        firstBoot.before=m.device.boot.before;
        firstBoot.ready=m.device.boot.ready;
    }
#endif
    if (started) {
        if (first) __builtin_memcpy(radio.address,m.device.address.bytes,6);
        if (__builtin_memcmp(radio.address,m.device.address.bytes,6)) {
            where="address";
            detail="address-changed";
        } else {
            summary.online=1;
            where="running";
            detail="ok";
            refresh(radio);
            return &m.session;
        }
    } else {
        where=m.device.boot.step;
        const auto failure=m.device.result().failure;
        detail=failure!=mt792x::Failure::None && failure!=mt792x::Failure::Transfer ?
               mt792x::reason(failure) : m.device.boot.result;
        if (first && failure==mt792x::Failure::Baseline)
            detail=m.device.result().masterEnabled ? "initial-master" : "chip-revision";
    }
    stop(radio,Cause::Hardware);
    return nullptr;
}

bool Board::stop(Radio &radio,Cause why) {
    if (!current) return !radio.blocked;
    auto &m=*current;
    auto &summary=radio.metrics;
    const bool failed=why==Cause::Hardware;
    if (failed) {
        ++summary.failures;
        if (summary.online) {
            where=m.device.boot.step;
            detail=m.device.boot.result;
            if (!__builtin_strcmp(detail,"ok")) detail="runtime-exit";
        }
        faultStep=where;
        faultResult=detail;
        const auto &p=m.pipe.trace;
        summary.faultBoot=summary.boots;
        hardware.faultPhase=uint32_t(m.session.station().state());
        hardware.faultPending=m.tx.trace.pending;
        hardware.faultCommand=p.errors ? p.faultCid : p.lastCid;
        hardware.faultExt=p.errors ? p.faultExt : p.lastExt;
        hardware.faultEvent=p.errors ? p.faultEvent : p.lastEvent;
        hardware.faultStatus=p.lastStatus;
    }
    summary.online=0;
    summary.exit=uint8_t(why);
    const bool safe=m.shutdown(why);
    if (failed) {
        hardware.faultReady=m.device.boot.failedState;
        hardware.faultDma=m.device.boot.engine;
    }
    ++summary.stops;
    refresh(radio);
    if (!safe) {
        radio.blocked=true;
        summary.isolated=1;
    }
    // Platform services manage DMA separately. Erase local copies and join requests even during isolation.
    current->~Machine();
    current=nullptr;
    erase(memory,sizeof memory);
    return safe;
}

void Board::snapshot(const Machine &m) {
    auto &s=hardware;
    const auto &e=m.device.result();
    const auto &b=m.device.boot;
    s.error=uint32_t(e.failure);
    s.rollback=e.rollback;
    s.initialMaster=e.masterEnabled;
    s.pages=b.pages;
    s.msi=b.msiProven;
    s.ready=b.ready;
    s.after=b.after;
    s.bands=b.bands;
    s.streams=b.streams;
    s.he=b.he;
    s.coexLength=b.coexLength;
    s.coexCount=b.coexCount;
    s.issued=m.scanner.issued;
    s.drained=m.scanner.drains;
    s.stale=m.scanner.stale;
    s.returns=m.scanner.returns;
    s.timeouts=m.scanner.timeouts;
    const auto &p=m.pipe.trace;
    s.command=p.lastCid;
    s.ext=p.lastExt;
    s.event=p.lastEvent;
    s.status=p.lastStatus;
    s.malformed=p.malformed;
    s.errors=p.errors;
    s.received=p.received;
    s.returned=p.returned;
    const auto &t=m.tx.trace;
    s.pending=t.pending;
    s.accepted=t.accepted;
    s.busy=t.busy;
    s.success=t.success;
    s.failed=t.failed;
    s.late=t.stale;
    s.runtime=m.interrupts.trace;
    s.wrongPeer=t.mismatch;
    s.noPair=t.unpaired;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    directProbe=m.pipe.directProbe;
    airProbe=m.pipe.airProbe;
#endif
#ifdef WA_BA_PROBE
    baProbe=m.pipe.baProbe;
#endif
#ifdef WA_RADIO_PROBE
    m.observation.snapshot(observation);
#endif
}
}
