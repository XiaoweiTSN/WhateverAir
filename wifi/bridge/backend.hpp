#pragma once
#include "port.hpp"
#include "signal.hpp"
#include "scan_plan.hpp"

namespace wa {
struct RadioBackend : StationRadio {
    // Forward system requests only. Backends without additional link settings may omit this.
    virtual bool applyLink(const LinkPolicy &) { return true; }
    virtual bool changeAddress(const MacAddress &,const MacAddress &) { return false; }
    // Polling backends may omit interrupts. Next check in monotonic microseconds, 0 for immediate service
    // and UINT64_MAX for no timer.
    virtual bool subscribe(Signal) { return true; }
    virtual uint64_t nextPollUs() const { return UINT64_MAX; }
    // Deliver events on the device task. Return queue memory before the coordinator issues cancellation.
    virtual bool poll(uint64_t now) = 0;
    // Host-driven backends advance after arbitration. Firmware-managed backends can report events via poll
    // alone.
    virtual bool progress(uint64_t) { return true; }

    // Read once when accepting an association scan. Subsequent slices must preserve the cursor's meaning.
    virtual ScanSchedule scanSchedule(ScanSchedule defaults) { return defaults; }
    // Implement both scan methods together. Cancellation still waits for the original operation to return.
    virtual Submission startScan(const ScanWork &) { return Submission::Refused; }
    virtual bool cancelScan(uint64_t) { return false; }
    // Latest slice start in monotonic microseconds. Reserve only remaining scans and home intervals. Zero
    // forbids yielding.
    virtual uint64_t latestScanResumeUs(const ScanPlan &,const ScanSchedule &,uint32_t /*cursor*/) const { return 0; }
};
}
