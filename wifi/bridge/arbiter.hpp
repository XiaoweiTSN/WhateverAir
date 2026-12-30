#pragma once
#include <stdint.h>
#include <stddef.h>

namespace wa {
// Value interface to core/arbiter.rs. Project only current and adjacent opportunities. No pointers escape.
struct RadioRequest {
    enum Flag : uint32_t { Mandatory=1, InUse=2, HomeOnly=4, Scan=8, Directed=16, Between=32, HomeShared=64 };
    uint64_t now=0,deadline=0;
    uint32_t flags=0,reserved=0;
    struct Opportunity {
        enum Need : uint8_t { None, Announce, Listen, Data };
        uint64_t start=0,end=0,returnBy=0;
        uint8_t need=None,shared=0,channel=0,continuous=0;
        uint32_t reserved=0;
    } current{},next{};
};
struct RadioDecision {
    enum Action : uint32_t { Home, Finish, Scan, Share, Request, Wait } action{};
    enum Reason : uint32_t { Mandatory, InUse, Protected, Directed, FirstSlice, ScanDeadline,
                             NoDemand, TooShort, Current, Next, Expired } reason{};
    uint64_t start=0,end=0,returnBy=0;
};
static_assert(sizeof(RadioRequest)==88 && offsetof(RadioRequest,current)==24 && offsetof(RadioRequest,next)==56 &&
              sizeof(RadioRequest::Opportunity)==32 && offsetof(RadioRequest::Opportunity,returnBy)==16 &&
              offsetof(RadioRequest::Opportunity,need)==24 && offsetof(RadioRequest::Opportunity,continuous)==27 &&
              sizeof(RadioDecision)==32 && offsetof(RadioDecision,start)==8 && offsetof(RadioDecision,returnBy)==24);
extern "C" void wa_decide_radio(const RadioRequest *,RadioDecision *);

struct RadioBatch {
    uint64_t now=0,until=0;
    uint32_t granted=0,published=0,admitted=0,installed=0,scheduled=0,shared=0,heard=0,
             known=0,live=0;
};
struct RadioAdmission { uint32_t allowed=0,projected=0,offSlot=0; };
static_assert(sizeof(RadioBatch)==56 && offsetof(RadioBatch,live)==48 &&
              sizeof(RadioAdmission)==12 && offsetof(RadioAdmission,offSlot)==8);
extern "C" void wa_admit_direct(const RadioBatch *,RadioAdmission *);
}
