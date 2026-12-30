#include "tests/wifi/vendors/mediatek/mt76/fixture.hpp"
#include "vendors/mediatek/mt792x/resident.hpp"

static void warmRestart(unsigned flags, bool oldRings = false) {
    Fixture f;
    f.dataPages = rom::Rings::dataPages;
    f.card.bar[0xe0010] = 0;
    f.card.bar[0xe00f0] = 3;
    f.card.bar[0xd4208] = flags;
    if (oldRings) {
        // Old ring bases may persist alongside enable bits.
        f.card.bar[0xd4400] = 0x800000;
        f.card.bar[0xd4500] = 0x801000;
    }
    f.onSleep = [&](unsigned) {
        auto &dma = f.card.bar[0xd4208];
        if (!(dma & 5) && (dma & 10)) {
            assert(f.card.resets && !f.card.master && !f.card.dmaResets);
            dma &= ~0xau;
        }
    };
    Resident radio(f,f,rom::images());
    const bool started = radio.start(Origin::Attach);
    if (!started)
        fprintf(stderr, "warm DMA=%#x admission=%s step=%s result=%s resets=%u\n",
                flags,reason(radio.result().failure),radio.boot.step,radio.boot.result,f.card.resets);
    assert(started);
    assert(radio.result().dmaFlags == flags && radio.result().fwState == 3);
    assert((f.card.ownership == std::vector<unsigned>{1,2}));
    assert(f.card.resets == 1 && f.card.dmaResets == 1 && f.masterAttempts == 1);
    assert(f.card.resolve(f.card.bar[0xd4400]) != f.card.resolve(f.card.bar[0xd4500]));
    assert(f.card.trace.size() == 235 && f.card.replies == 11 && radio.address.valid());
    assert(radio.boot.before == 1 && radio.boot.ready == 3 && radio.boot.msiProven);
    assert(radio.stop(true) && !f.config && !f.pinned && !f.held);
}

static void firstAttach() {
    // Initial PCI attachment may follow warm reboot. Determine reload from actual writes and pre-air ROM exchange.
    for (auto owner : {0u,4u}) for (unsigned state=0; state<8; ++state) {
        Fixture f;
        f.dataPages=rom::Rings::dataPages;
        f.card.bar[0xe0010]=owner;
        f.card.bar[0xe00f0]=0x8100|state;
        f.card.error=state&1 ? Error::None : Error::RomZero;
        Resident radio(f,f,rom::images());
        assert(radio.start(Origin::Attach));
        const std::vector<unsigned> expected=owner ? std::vector<unsigned>{2} : std::vector<unsigned>{1,2};
        assert(f.card.ownership==expected && f.card.resets==1 && f.masterAttempts==1);
        assert(f.card.trace.size()==235 && f.card.replies==11 && radio.address.valid());
        assert(radio.result().startedAsFirmware==bool(owner) && radio.result().fwState==state);
        assert(radio.stop(true) && f.card.resets==2 && f.card.bar[0xe0010]==4);
        assert(!f.held && !f.pinned && !f.mapped && !f.config && f.card.bar[0xfe24c]==Card::original);
    }
    for (unsigned fault=0;fault<13;++fault) {
        Fixture f;
        f.dataPages=rom::Rings::dataPages;
        f.card.bar[0xe0010]=0;
        f.card.bar[0xe00f0]=3;
        if (fault==0) f.config=4;
        if (fault==1) f.card.bar[0xd4208]=2;
        if (fault==2) f.card.bar[0x40204]=0x11;
        if (fault==3) f.card.bar[0x40200]=0x7921;
        if (fault==4) f.card.bar[0xe00f0]=UINT32_MAX;
        if (fault==5) f.card.ignoreGive=true;
        if (fault==6) f.card.ignoreTake=true;
        if (fault==7) f.card.disturbDma=true;
        if (fault==8) { f.injectAt=0x40204; f.injectSample=3; f.replacement=0x11; }
        if (fault==9) f.card.staleN9=true;
        if (fault==10) f.card.error=Error::NoReset;
        if (fault==11) { f.injectAt=0xe00f0; f.injectSample=2; f.replacement=0xdeadfeed; }
        // Firmware owns a ROM-like device with DMA active. Never write new rings if stale N9 survives reset.
        if (fault==12) {
            f.card.bar[0xe0010]=4;
            f.card.bar[0xe00f0]=1;
            f.card.bar[0xd4208]=5;
            f.card.staleN9=true;
        }
        Resident radio(f,f,rom::images());
        assert(!radio.start(Origin::Attach));
        assert(!f.masterAttempts && !f.card.bound && f.card.trace.empty() && !f.card.master);
        assert(f.card.bar[0xfe24c]==Card::original && !f.held && !f.mapped && !f.pinned);
        if (fault==1 || fault==7) {
            // BUSY at first read or handoff persists through reset and stop.
            assert(f.card.resets == 1 && !f.card.dmaResets && f.released);
            assert(radio.result().rollback & EngineUnconfirmed);
        } else {
            if (fault<5) assert(f.card.ownership.empty());
            if (fault<9) assert(!f.card.resets && !f.released);
        }
        if (fault==9 || fault==11 || fault==12)
            assert(!strcmp(radio.boot.result,"reset-rom") && f.released);
    }
    // On reopening a confirmed stopped resident session, never mask anomalies via the reboot path.
    for (unsigned dma : {0u,5u}) {
        Fixture f;
        f.dataPages=rom::Rings::dataPages;
        f.card.bar[0xe00f0]=dma ? 1 : 3;
        f.card.bar[0xd4208]=dma;
        Resident radio(f,f,rom::images());
        assert(!radio.start(Origin::AfterReset) && !f.card.resets && !f.masterAttempts);
    }
}

int main() {
    // Observed warm boot first read. PCI mastering off, host owns device, N9=3, TX/RX_EN=1, BUSY=0.
    warmRestart(5);
    warmRestart(5, true);
    // Test one-sided enable and drain only after stop. WFSYS reset cannot substitute for WFDMA stop.
    for (unsigned flags : {1u, 4u, 7u, 13u, 15u}) warmRestart(flags);
    firstAttach();
    // Model combined enable and disable writes. Inspect only Linux PTA_WIN_DIS without inferring firmware arbitration.
    for (const unsigned addr : {0x2086cu,0xa086cu,0x4206cu}) {
        Fixture test;
        const bool second=addr==0xa086c;
        test.card.bar[0xfe24c]=0x820e;
        test.card.write(addr,1);
        assert(!test.card.ptaChanges);
        test.card.write(addr,0x8001);
        test.card.write(addr,1);
        assert(test.card.ptaChanges==(second ? 2u : 1u));
    }
    // Resident RX2 uses 128 slots (470 pages <= 512), doorbell 127 and no TX0 page overlap.
    // Drain a 96-frame backlog through 128-slot wrap. Non-data mode retains 32 slots and 246 pages.
    {
        Fixture f;
        f.dataPages = rom::Rings::dataPages;
        Resident radio(f, f, rom::images());
        assert(radio.start(Origin::Cold));
        assert(radio.boot.pages == rom::Rings::residentPages && radio.boot.pages == 470);
        assert(f.card.bar[0xd4524] == 128 && f.card.bar[0xd4528] == 127 && f.card.bar[0xd452c] == 0);
        auto &rings = radio.queues();
        const auto rx2Base = f.card.bar[0xd4520];
        const auto *rx2Desc = reinterpret_cast<const uint32_t *>(f.card.resolve(rx2Base));
        for (unsigned i = 0; i < 128; ++i) {
            const auto rxIo = rx2Desc[4 * i];
            assert(rxIo == f.page(214 + i).io);
            for (unsigned j = 0; j < rom::Rings::dataPages; ++j)
                assert(rxIo != rings.dataPage(j).io);
        }
        assert(rings.dataPage(0).io == f.page(342).io && rings.dataPage(127).io == f.page(469).io);
        for (unsigned i = 0; i < 96; ++i) {
            auto *p = f.card.radio.record(f.card, 2, 64);
            p[4] = uint8_t(i);
        }
        bool empty = true;
        rom::RxProgress progress{};
        assert(rings.drained(progress, empty) && !empty && progress.lane == 2 && progress.available);
        for (unsigned i = 0; i < 96; ++i) {
            const uint8_t *p = nullptr;
            unsigned bytes = 0;
            assert(rings.raw(2, p, bytes) && p && bytes == 64 && p[4] == uint8_t(i));
            assert(rings.recycle(2));
        }
        assert(rings.drained(progress, empty) && empty && f.card.bar[0xd4528] == 95 && f.card.bar[0xd452c] == 96);
        for (unsigned i = 0; i < 64; ++i) {
            auto *p = f.card.radio.record(f.card, 2, 64);
            p[4] = uint8_t(100 + i);
        }
        for (unsigned i = 0; i < 64; ++i) {
            const uint8_t *p = nullptr;
            unsigned bytes = 0;
            assert(rings.raw(2, p, bytes) && p && bytes == 64 && p[4] == uint8_t(100 + i));
            assert(rings.recycle(2));
        }
        assert(rings.drained(progress, empty) && empty && f.card.bar[0xd4528] == 31 && f.card.bar[0xd452c] == 32);
        assert(radio.stop(true) && f.released);
    }
    for (auto error : {Error::None, Error::NoIrq, Error::NoMapping, Error::NoUnmap, Error::NoStart}) {
        Fixture f;
        f.dataPages = rom::Rings::dataPages;
        f.card.error = error;
        Resident radio(f, f, rom::images());
        assert(!radio.live());
        const bool ok = radio.start(Origin::Cold);
        assert(ok == (error == Error::None || error == Error::NoUnmap));
        if (ok) {
            assert(f.held && f.mapped && f.pinned && f.card.bound && f.card.master);
            assert(radio.live() && radio.address.valid() && radio.boot.pages == rom::Rings::residentPages);
            assert(!radio.start(Origin::Cold));
            auto &rings = radio.queues();
            for (unsigned n = 0; n < 2000; ++n) {
                bool idle = false, empty = false;
                rom::RxProgress progress{};
                assert(rings.txIdle(idle) && idle);
                assert(rings.drained(progress, empty) && empty);
                assert(rings.dataPage(n % f.dataPages).cpu);
                assert(!rings.dataPage(f.dataPages).cpu);
            }
            assert(f.masterAttempts == 1 && f.card.resets == 1 && !f.released);
        }
        const bool clean = error != Error::NoUnmap;
        assert(radio.stop(ok) == clean && !radio.live());
        assert(!f.card.ptaChanges);
        assert(radio.stop(ok) == clean && !radio.start(Origin::AfterReset));
        assert(!f.card.master && !f.mapped && f.held != clean);
        if (ok) assert(f.card.resets == 2 && f.masterAttempts == 1);
    }
}
