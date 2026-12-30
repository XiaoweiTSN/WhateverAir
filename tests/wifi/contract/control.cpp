#include "bridge/control.hpp"
#include <cassert>
using namespace wa;

int main() {
    for (unsigned mask=1;mask<=15;++mask) {
        Control shared;
        assert(shared.apply(Step::Init,8));
        const VisitScope scope{81,uint8_t(mask)};
        assert(!shared.reserve(1,9,149,10,30,30,scope));
        assert(shared.reserve(1,0,149,10,30,30,scope)==30 && shared.grant(1,149,12,28)==28);
        assert(!shared.apply(Step::VisitTx,1,14,149));
        assert(shared.apply(Step::Announce,1,14,149)==bool(mask&1));
        assert(shared.apply(Step::Indication,1,14,149)==bool(mask&2));
        assert(shared.apply(Step::DirectGroup,1,14,149)==bool(mask&4));
        assert(shared.apply(Step::Direct,1,14,149)==bool(mask&8));
        assert(shared.apply(Step::Revoke,1) && !shared.apply(Step::Direct,1,14,149));
    }
    Control travel;
    assert(travel.apply(Step::Init,8) && travel.advance(5,0)==Tick::Current);
    assert(!travel.reserve(1,9,149,10,30,10));
    assert(travel.reserve(1,9,149,10,30,28)==28);
    assert(!travel.apply(Step::Vacant) && !travel.grant(2,149,10,30));
    assert(travel.grant(1,149,14,38)==28 && !travel.grant(1,149,11,30));
    assert(!travel.apply(Step::VisitTx,1,13,149));
    assert(travel.apply(Step::VisitTx,1,14,149) && !travel.apply(Step::VisitTx,1,14,157));
    assert(!travel.apply(Step::VisitTx,2,26,149) && travel.apply(Step::VisitTx,1,25,149));
    assert(!travel.apply(Step::VisitTx,1,28,149) && travel.apply(Step::Returning,1));
    assert(!travel.apply(Step::Restore,1,0,161) && travel.apply(Step::Restore,1));
    assert(!travel.reserve(1,9,149,30,60,60) && travel.reserve(2,9,149,30,60,60)==60);
    assert(travel.apply(Step::Revoke,2) && !travel.grant(2,149,30,60));
    assert(travel.apply(Step::Stop) && travel.apply(Step::Quiet) && travel.apply(Step::Resume));
    assert(!travel.apply(Step::Restore,2) && travel.reserve(3,9,149,40,80,80)==80);
    assert(!travel.grant(2,149,50,70) && travel.grant(3,149,50,70));
    assert(travel.apply(Step::Restore,3) && travel.apply(Step::Vacant));
    // Preserve the high 32 bits of absolute deadlines across the C ABI. Expiry still requires actual return.
    constexpr uint64_t base=uint64_t(1)<<40;
    assert(!travel.reserve(4,9,149,100,200,0));
    assert(travel.reserve(4,9,149,base,base+100,base+41)==base+41);
    assert(travel.grant(4,149,base+1,base+90)==base+41);
    assert(travel.apply(Step::VisitTx,4,base+40,149) && !travel.apply(Step::VisitTx,4,base+41,149));
    assert(!travel.apply(Step::Vacant) && travel.apply(Step::Restore,4) && travel.apply(Step::Vacant));
    Control wide;
    assert(wide.apply(Step::Init,7));
    constexpr ChannelSpec full{5,36,50,160}, narrow{5,36,42,80};
    assert(full.packed()==0xa0053224 && narrow.packed()==0x50052a24);
    assert(!wide.apply(Step::Join,1,0,{5,36,36,80}));
    assert(wide.apply(Step::Join,1,0,full));
    assert(!wide.apply(Step::Tuned,1,0,36) && !wide.apply(Step::Tuned,1,0,narrow));
    assert(wide.apply(Step::Tuned,1,0,full) && wide.apply(Step::Open,1));
    assert(wide.apply(Step::Data,1,0,full) && !wide.apply(Step::Data,1,0,narrow));
    assert(!wide.apply(Step::Scan,1,400) && !wide.reserve(1,2,149,0,10,10));
    assert(wide.apply(Step::Beacon,1) && wide.away()==AwayPhase::Free);
    assert(wide.apply(Step::Scan,1,55) && wide.away()==AwayPhase::Away);
    assert(!wide.apply(Step::Vacant) && !wide.apply(Step::Data,1,0,full));
    assert(wide.apply(Step::Receive,1,0,full) && !wide.apply(Step::ScanStarted,1));
    assert(wide.advance(54,1)==Tick::Current && wide.advance(55,1)==Tick::Expired);
    assert(!wide.apply(Step::Complete,1) && !wide.apply(Step::Data,1,0,full));
    assert(!wide.scanReturned(1,narrow,60,19) && wide.scanReturned(1,full,60,19));
    assert(wide.away()==AwayPhase::Home && !wide.apply(Step::Vacant));
    assert(wide.apply(Step::Data,1,0,full) && !wide.apply(Step::Scan,2,1000));
    assert(wide.advance(78,0)==Tick::Current && wide.away()==AwayPhase::Home);
    assert(wide.advance(79,0)==Tick::Current && wide.apply(Step::Vacant));

    assert(wide.apply(Step::Scan,2,1000) && wide.apply(Step::KeepScanHome,2));
    assert(!wide.apply(Step::KeepVisitHome,2) && !wide.apply(Step::KeepScanHome,2));
    assert(!wide.apply(Step::AcceptResult,2) && !wide.apply(Step::Complete,2));
    assert(wide.apply(Step::Data,1,0,full) && wide.apply(Step::Address,1,0,full));
    assert(!wide.apply(Step::ScanStarted,1) && wide.apply(Step::ScanStarted,2));
    assert(!wide.apply(Step::Data,1,0,full) && wide.apply(Step::AcceptResult,2));
    assert(!wide.apply(Step::KeepScanHome,2) && !wide.apply(Step::ScanStarted,2));
    assert(!wide.apply(Step::Return,2,0,full) && wide.apply(Step::Complete,2));
    assert(!wide.apply(Step::Return,1,0,full) && !wide.apply(Step::Return,2,0,narrow));
    assert(wide.scanReturned(2,full,110,19) && wide.apply(Step::Data,1,0,full));
    assert(wide.advance(128,0)==Tick::Current && wide.away()==AwayPhase::Home);
    assert(wide.advance(129,0)==Tick::Current && wide.apply(Step::Vacant));

    // Equal external IDs must not let visits and scans grant or return each other's reservations.
    assert(wide.reserve(2,9,149,129,200,180)==180 && wide.apply(Step::KeepVisitHome,2));
    assert(!wide.apply(Step::KeepScanHome,2) && !wide.apply(Step::ScanStarted,2));
    assert(wide.apply(Step::Data,1,0,full) && !wide.apply(Step::VisitTx,2,130,149));
    assert(wide.grant(2,149,131,170)==170 && !wide.apply(Step::Address,1,0,full));
    assert(!wide.apply(Step::Return,2,0,full) && !wide.apply(Step::KeepVisitHome,2));
    assert(wide.advance(170,0)==Tick::Current && wide.apply(Step::Returning,2));
    assert(!wide.apply(Step::Vacant) && !wide.apply(Step::Data,1,0,full));
    // Return samples device time later in the tick. Zero rest needs no further advance.
    assert(wide.apply(Step::Restore,2,0,full) && wide.apply(Step::Data,1,0,full));
    assert(wide.away()==AwayPhase::Free && wide.apply(Step::Vacant));
    assert(wide.apply(Step::Scan,3,190) && wide.apply(Step::Cancel,3));
    assert(wide.scanReturned(3,full,176,0));
    assert(wide.away()==AwayPhase::Free && wide.apply(Step::Vacant));
    assert(wide.reserve(3,9,149,176,200,190)==190 && wide.apply(Step::Restore,3,0,full));
    assert(wide.apply(Step::Scan,4,200) && wide.apply(Step::Complete,4));
    assert(wide.scanReturned(4,full,UINT64_MAX-2,5));
    assert(wide.advance(UINT64_MAX-1,0)==Tick::Current && !wide.apply(Step::Vacant));
    assert(wide.advance(UINT64_MAX,0)==Tick::Current && wide.apply(Step::Vacant));

    Control clock;
    assert(clock.advance(0,0)==Tick::Invalid && !clock.apply(Step::Vacant));
    assert(clock.apply(Step::Init,2) && clock.apply(Step::Vacant));
    assert(clock.advance(10,0)==Tick::Current && clock.advance(9,0)==Tick::Invalid);
    assert(!clock.apply(Step::Scan,1,10) && clock.apply(Step::Scan,1,100));
    assert(clock.advance(150,2)==Tick::Invalid && clock.advance(99,1)==Tick::Current);
    assert(!clock.apply(Step::Vacant) && clock.apply(Step::AcceptResult,1));
    assert(clock.advance(100,1)==Tick::Expired && !clock.apply(Step::AcceptResult,1));
    assert(clock.advance(101,1)==Tick::Current && !clock.apply(Step::Cancel,1));
    assert(!clock.apply(Step::Vacant) && !clock.apply(Step::Return,1,0,161));
    assert(clock.apply(Step::Return,1) && clock.apply(Step::Vacant));
    assert(clock.apply(Step::Stop) && !clock.apply(Step::Vacant) && clock.advance(102,0)==Tick::Invalid);

    Control radio;
    assert(!radio.apply(Step::Scan,1,10));
    assert(radio.apply(Step::Init,1));
    assert(!radio.apply(Step::Init,2));
    assert(radio.apply(Step::Scan,1,10));
    assert(radio.apply(Step::Cancel,1));
    assert(!radio.apply(Step::Complete,1));
    assert(!radio.apply(Step::Join,5,0,36));
    assert(radio.apply(Step::Return,1));
    assert(!radio.apply(Step::Scan,1,10));
    assert(radio.apply(Step::Join,5,0,36));
    assert(!radio.apply(Step::Secure,5));
    assert(!radio.apply(Step::Tuned,5,0,1));
    assert(radio.apply(Step::Tuned,5,0,36));
    assert(radio.apply(Step::Secure,5));
    assert(!radio.apply(Step::Scan,2,20));
    assert(radio.apply(Step::Eapol,5,0,36));
    assert(!radio.apply(Step::Address,5,0,36));
    assert(!radio.apply(Step::Receive,5,0,36));
    assert(radio.apply(Step::Pair,5,1));
    assert(!radio.apply(Step::Installed,5,2));
    assert(radio.apply(Step::Installed,5,1));
    assert(radio.apply(Step::Handshake,5));
    assert(radio.apply(Step::Group,5,2));
    assert(radio.apply(Step::Installed,5,2));
    assert(!radio.apply(Step::Report,5));
    assert(radio.apply(Step::Beacon,5) && radio.apply(Step::Report,5));
    for (unsigned n = 2; n < 4098; ++n) {
        assert(radio.apply(Step::Scan,n,5000));
        assert(!radio.apply(Step::Data,5,0,36));
        assert(radio.apply(Step::Receive,5,0,36));
        assert(!radio.apply(Step::Receive,5,0,1) && !radio.apply(Step::Receive,4,0,36));
        assert(!radio.apply(Step::Complete,n-1));
        assert(radio.apply(n%2 ? Step::Complete : Step::TimedOut,n));
        assert(!radio.apply(Step::Return,n,0,1));
        assert(radio.apply(Step::Receive,5,0,36) && !radio.apply(Step::Data,5,0,36));
        assert(radio.apply(Step::Return,n,0,36));
        assert(radio.apply(Step::Data,5,0,36));
    }
    assert(radio.apply(Step::Group,5,3));
    assert(!radio.apply(Step::Data,5,0,36));
    assert(!radio.apply(Step::Receive,5,0,36));
    assert(radio.apply(Step::Leave,5));
    assert(radio.apply(Step::Join,6,0,11));
    assert(radio.apply(Step::Tuned,6,0,11));
    assert(radio.apply(Step::Open,6));
    assert(!radio.apply(Step::Installed,5,3));
    assert(!radio.apply(Step::Group,6,4));
    assert(radio.apply(Step::Address,6,0,11));
    assert(radio.apply(Step::Stop));
    assert(!radio.apply(Step::Resume));
    assert(radio.apply(Step::Quiet) && radio.apply(Step::Resume));
    assert(!radio.apply(Step::Data,6,0,11));
    assert(!radio.apply(Step::Join,6,0,11));
    assert(radio.apply(Step::Join,7,0,11));
    assert(radio.apply(Step::AbortJoin,7));
}
