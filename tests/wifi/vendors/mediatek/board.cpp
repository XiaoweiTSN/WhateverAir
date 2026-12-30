#include "association.hpp"
#include "targets/mediatek/board.hpp"

namespace {
struct TestRadio : Radio {
    Fixture f;
    AccessPoint peer;
    Receiver front;
    NoCredentials auth;
    mt7922::Board board{f,f,auth};
    TestRadio() : Radio(china) { prepare(); }
    void prepare() {
        f=Fixture{};
        f.dataPages=rom::Rings::dataPages;
        f.card.peer=&peer;
    }
    Runtime *boot(Host &listener) override { return board.start(*this,listener); }
    bool updateRegion(const Region &next) override {
        if (!board.updateRegion(next)) return false;
        commitRegion(next);
        return true;
    }
    bool stop(Cause cause) override { return board.stop(*this,cause); }
    void observe() override { board.refresh(*this); }
};
}

int main() {
    TestRadio target;
    auto &h=target.front;
    const auto &s=target.metrics;
    const auto &hw=target.board.hardware;
    uint64_t clock=100;
    for (unsigned i=1;i<=36;++i) {
        if (i>1) target.prepare();
        if (!(i%2)) target.f.card.bar[0xe00f0]=0;
        Runtime *r=target.boot(h);
        assert(r && !target.boot(h) && s.online && s.boots==i && hw.pages>246 && hw.msi);
        assert(!h.link && !r->online() && r->idle());
        const auto &info=target.description();
        assert(!strcmp(info.identity.vendor,"MediaTek") && !strcmp(info.identity.model,"MT7922") &&
               !strcmp(info.identity.hardwareVersion,"MT7922 PCIe"));
        assert(info.hardware.bands==hw.bands && info.hardware.streams==hw.streams &&
               info.hardware.he==bool(hw.he) && info.enabled.bands==3);
#ifdef WA_HE80
        assert(info.enabled.streams==2 && info.enabled.widthMHz==80 && info.enabled.he==bool(hw.he));
#elif defined(WA_VHT80)
        assert(info.enabled.streams==2 && info.enabled.widthMHz==80 && !info.enabled.he);
#else
        assert(info.enabled.streams==1 && info.enabled.widthMHz==20 && !info.enabled.he);
#endif
        Join request{};
        request.length=4;
        request.protection=Protection::Open;
        memcpy(request.name,"test",4);
        assert(r->join(2*i,request,clock));
        for (unsigned n=0; n<15;++n) assert(r->update(clock+=5000));
        target.peer.announce(target.f.card);
        assert(r->update(clock+=5000) && h.link==2*i);
        ScanPlan plan{};
        plan.method=ScanMethod::Active;
        assert(plan.select(china));
        h.request=2*i+1;
        assert(r->scan(h.request,plan,clock));
        assert(target.stop(i%2 ? Cause::Sleep : Cause::Offline));
        assert(!s.online && s.stops==i && !h.link && !h.request && s.station.links==i);
        assert(target.stop(Cause::Sleep) && s.stops==i && !target.blocked);
        assert(!target.f.card.master && !target.f.held && !target.f.pinned && target.f.released);
    }
    target.prepare();
    target.f.card.error=Error::NoIrq;
    assert(!target.boot(h) && !target.blocked && s.failures==1);
    target.prepare();
    target.f.card.error=Error::NoUnmap;
    assert(target.boot(h) && !target.stop(Cause::Hardware));
    assert(s.isolated && target.blocked && !target.boot(h) && !target.stop(Cause::Offline));
    puts("Stopped mid-scan after 36 associations. Counters survived wake, reset failures remained isolated from recoverable errors");
}
