#include "console.hpp"

namespace wa::tahoe {
namespace {
constexpr uint32_t Failed = 0xe00002bc, Timeout = 0xe00002d6;
constexpr unsigned Power = 1, Quality = 39, ResetInterface = 49, DriverAvailable = 55, Bss = 201, Deauth = 203;
constexpr unsigned Association = 211, First = 212, Connect = 213, Abort = 214, Link = 216, Done = 237;
}

void Console::received(unsigned id) {
    ++trace.received;
    if (id==Done) ++trace.scanAcks;
    if (id==ResetInterface) ++trace.firmwareReceived;
    if (id==DriverAvailable) ++trace.availabilityReceived;
}

bool Console::emit(Mail &m, unsigned id, void *p, unsigned n) {
    if (!m.post(id,p,n,id!=Power)) { ++trace.postErrors; return false; }
    ++trace.posted;
    return true;
}

// Tahoe resetInterfaceHandler accepts only four-byte 0 or 1. Completion prompts WCLConfigManager to read
// the permanent MAC. Event 55 only reports availability.
bool Console::firmwareLoaded(Mail &m) {
    uint32_t complete=1;
    if (!emit(m,ResetInterface,&complete,sizeof complete)) return false;
    ++trace.firmwarePosts;
    return true;
}

bool Console::notifyDriver(Mail &m,bool ready) {
    events::DriverAvailability event{};
    event.version=3;
    event.available=ready;
    event.reason=ready ? 0xe0821803 : 0xe0821804;
    if (!emit(m,DriverAvailable,&event,sizeof event)) return false;
    if (ready) ++trace.readyPosts;
    else ++trace.downPosts;
    return true;
}

void Console::power(bool on) {
    if (trace.enabled==on) return;
    powerChanged = true;
    trace.enabled = on;
    if (on) ++trace.on;
    else { ++trace.off; interrupt(Cause::Offline); }
}

void Console::sleep(bool asleep) {
    if (asleep==(trace.sleeps!=trace.wakes)) return;
    if (asleep) { ++trace.sleeps; interrupt(Cause::Sleep); }
    else ++trace.wakes;
}

void Console::interrupt(Cause why) {
    erase(elements,sizeof elements);
    cancel();
    retiring = true;
    disconnect = connected() || pending();
    drop = why;
    erase(&join,sizeof join);
}

void Console::close() {
    interrupt(Cause::Offline);
    trace.paired = 0;
    erase(&scanRequest,sizeof scanRequest);
    erase(&next,sizeof next);
    erase(selected,sizeof selected);
    clearView();
}

void Console::clearView() {
    lastTx={};
    erase(&ap,sizeof ap);
    phy = {};
    erase(&latest,sizeof latest);
    erase(&update,sizeof update);
    reported = aid = 0;
    trace.authorized = trace.protection = trace.channel = 0;
}

Admission Console::scan(const uint8_t *p, size_t n, const Region &map,uint64_t acceptedUs,ScanAttributes &native) {
    if (!operational()) return Admission::Unavailable;
    if (retiring) return Admission::Busy;
    if (!wa_scan_plan(p,n,&decoded,&native)) return Admission::Bad;
    // Never widen unsupported LPSC-only requests into ordinary active scans.
    if (native.flags&0x10) return Admission::Refused;
    // On 25G332 the 20-second dual-band limit starts at 441 submission, including queue time.
    if (acceptedUs>UINT64_MAX-20000000u) return Admission::Bad;
    decoded.deadlineUs=acceptedUs+20000000u;
    if (!decoded.awayMs) decoded.awayMs=defaultAwayMs;
    decoded.select(map);
    if (decoded.probes()) decoded.probe=elements[activeElements].probe;
    const bool directed = decoded.directed();
    Admission result = Admission::Yes;
    if (!search) {
        search = ++serial;
        scanRequest = decoded;
    } else if (!queuedScan && decoded.supersedes(scanRequest)) {
        cancelSearch = queuedScan = true;
        next = decoded;
    } else result = Admission::Busy;
    if (result==Admission::Yes) {
        ++trace.scans;
        trace.directed += directed;
    }
    erase(&decoded,sizeof decoded);
    return result;
}

bool Console::cancel() {
    if (!search) return false;
    cancelSearch = true;
    if (queuedScan) {
        // Two admitted requests need separate final events. The queued one holds no hardware.
        erase(&next,sizeof next);
    }
    return true;
}

void Console::terminal(Mail &m, Engine &e) {
    const bool cancelled = cancelSearch || !operational();
    auto result = cancelled ? Result::Cancelled : e.scanEnd;
    if (!cancelled && e.resultFailed) result=Result::Failed;
    trace.duplicates += e.results.duplicates;
    trace.omitted += e.results.omitted + e.results.invalid;
    e.clearScan();
    erase(&scanRequest,sizeof scanRequest);
    search = 0;
    cancelSearch = false;
    if (queuedScan) {
        queuedScan = false;
        search = ++serial;
        scanRequest = next;
        cancelSearch = next.method==ScanMethod::None;
        erase(&next,sizeof next);
    }
    if (result==Result::Complete) ++trace.completed;
    else if (result==Result::Cancelled) ++trace.cancelled;
    else ++trace.scanFailures;
    uint32_t status = wa_tahoe_status(uint8_t(result));
    if (emit(m,Done,&status,4)) ++trace.scanPosts;
}

Admission Console::changeAddress() {
    if (!operational()) return Admission::Unavailable;
    if (pending() || abortJoin || retiring || (disconnect && drop!=Cause::Switched))
        return Admission::Busy;
    if (connected()) { disconnect = true; drop = Cause::Switched; }
    cancel();
    return Admission::Yes;
}

Admission Console::associate(const uint8_t *p, size_t n) {
    if (!operational()) return Admission::Unavailable;
    if (pending() || abortJoin || retiring || (disconnect && drop!=Cause::Switched))
        return Admission::Busy;
    const unsigned result = wa_tahoe_join(p,n,&join);
    if (result!=1) {
        erase(&join,sizeof join);
        if (result==2) { ++trace.unsupported; return Admission::Refused; }
        ++trace.invalid;
        return Admission::Bad;
    }
    ++trace.joins;
    join.extras=elements[activeElements];
    target = ++serial;
    __builtin_memcpy(selected,join.bssid,6);
    if (connected()) { disconnect = true; drop = Cause::Switched; }
    cancel();
    return Admission::Yes;
}

void Console::leave(bool abort) {
    if (abort && !abortJoin) { ++trace.aborts; abortJoin = true; }
    if (!pending() && !connected()) return;
    disconnect = true;
    drop = abort ? Cause::Aborted : Cause::Requested;
    erase(&join,sizeof join);
    cancel();
}

bool Console::signal(Mail &m,bool up) {
    events::Link message{};
    __builtin_memcpy(message.bssid,ap.bssid,6);
    message.up = up;
    message.reason = 255;
    m.linkChanged(up ? connection : 0);
    if (!up) m.quality(-2);
    if (!emit(m,Link,&message,sizeof message)) return false;
    ++trace.linkUpdates;
    return true;
}

void Console::finish(Mail &m,Cause why,uint16_t reason) {
    waiting454=confirmed454=false;
    completion={};
    trace.lastCause = uint8_t(why);
    trace.lastStatus = reason;
    if (why==Cause::PeerLeft) {
        events::Lost failure{};
        failure.reason = reason;
        __builtin_memcpy(failure.bssid,aid ? ap.bssid : selected,6);
        emit(m,Deauth,&failure,sizeof failure);
    }
    if (connected()) {
        connection = 0;
        ++trace.leaves;
        signal(m,false);
    } else if (pending()) {
        target = 0;
        erase(&join,sizeof join);
        if (!abortJoin) {
            ++trace.failures;
            events::Completion event{};
            event.status = why==Cause::Rejected && reason ? reason : 1;
            event.reason = why==Cause::NoReply || why==Cause::KeyTimeout ? 1004 : reason;
            event.peers[0].driver = event.reason==1004 ? Timeout : Failed;
            __builtin_memcpy(event.peers[0].bssid,selected,6);
            if (emit(m,Connect,&event,sizeof event)) ++trace.joinReplies;
        }
        erase(selected,sizeof selected);
    }
    clearView();
}

void Console::report(Mail &m, Engine &e) {
    const auto reject=[&] {
        // On critical event delivery failure, revoke authorization, let the device task drain and report
        // one final failure.
        disconnect=true;
        drop=e.leaveReason=Cause::Notification;
        e.associationReady=e.refreshed=e.linked=false;
    };
    if (e.associationReady && pending()) {
        ap = e.ap;
        phy = e.phy;
        aid = e.aid;
        trace.channel = ap.channel;
        trace.protection = uint8_t(ap.protection);
        events::Association event{};
        __builtin_memcpy(event.bssid,ap.bssid,6);
        if (!emit(m,Association,&event,sizeof event)) return reject();
        ++trace.associates;
    }
    e.associationReady = false;
    const bool fresh = e.refreshed && aid;
    e.refreshed = false;
    if (fresh) {
        latest = e.sample;
        ap.signal = e.ap.signal;
        if (!reported || latest.observations-reported>=8) {
            if (emit(m,Bss,latest.observation,latest.length)) ++trace.beaconUpdates;
            else if (pending()) return reject();
        }
    }
    if (e.linked && pending() && aid && latest.observations && !disconnect) {
        phy = e.phy;
        connection = target;
        target = 0;
        trace.authorized = 1;
        const bool up=signal(m,true);
        events::First first{};
        __builtin_memcpy(first.peer.bssid,ap.bssid,6);
        events::Completion event{};
        __builtin_memcpy(event.peers[0].bssid,ap.bssid,6);
        if (!up || !emit(m,First,&first,sizeof first) || !emit(m,Connect,&event,sizeof event)) {
            target=connection;
            connection=0;
            trace.authorized=0;
            if (up) signal(m,false);
            else m.linkChanged(0);
            return reject();
        }
        erase(selected,sizeof selected);
        trace.lastCause = trace.lastStatus = 0;
        ++trace.connects;
        ++trace.joinReplies;
        e.linked = false;
    }
    if (connected() && latest.observations && (!reported || latest.observations-reported>=8)) {
        const auto rssi = latest.signal;
        update.valid = 1;
        update.signal = update.chain0 = update.chain1 = int8_t(rssi);
        update.received = update.scheduled = latest.observations-reported;
        update.beacons = update.snapshot = update.counters = 1;
        reported = latest.observations;
        m.quality(rssi >= -75 ? 100 : rssi >= -85 ? 70 : 30);
        if (emit(m,Quality,&update,sizeof update)) ++trace.lqmPosts;
    }
}

void Console::exchange(Engine &e, Mail &m, bool ready,uint64_t now) {
    if (connection && connection==e.running) lastTx=e.lastTx;
    e.rateChanged=false;
    txBytes = e.txBytes;
    rxBytes = e.rxBytes;
    const bool stopped = !ready || !operational() || retiring;
    if (stopped) {
        if (!retiring) interrupt(ready ? Cause::Offline : Cause::Hardware);
        e.discard(drop);
        e.leaveReason = Cause::None;
    }
    if (powerChanged) {
        powerChanged = false;
        emit(m,Power,nullptr,0);
    }
    // Cancellation need not await firmware cleanup. Attribute results to at most one scan at a time.
    while (search) {
        if (!e.search) {
            e.search = search;
            e.plan = scanRequest;
        }
        // On 25G332 event 201 updates candidates. Deliver previously validated results during cancellation
        // only before 237. Never publish into another generation after disablement or device loss.
        while (!stopped && e.search==search && e.newBss() && operational() && !retiring) {
            const auto msg=e.results.messages[e.reportedBss];
            auto *p=e.results.bytes+msg.offset;
            if (!emit(m,Bss,p,msg.size)) {
                e.resultFailed=true;
                break;
            }
            ++e.reportedBss;
            ++trace.results;
            trace.visible+=p[0x26]!=0;
        }
        e.cancelSearch = cancelSearch || stopped || e.resultFailed;
        if (!e.activeSearch && e.cancelSearch) e.scanned(search,Result::Cancelled);
        if (!e.scanReady) break;
        terminal(m,e);
    }
    if (e.running && e.lost) {
        if (e.running==connection && e.roam.moving && !disconnect) {
            completion={};
            completion.set(ap,e.ap,1,now-e.roam.started);
            emit(m,80,&completion,sizeof completion);
#ifdef WA_EVENT_PROBE
            ++e.roam.trace.failed;
            e.roam.trace.elapsedMs=completion.elapsedMs;
#endif
        }
        if (e.running==connection || e.running==target)
            finish(m,disconnect ? drop : e.reason,e.status);
        e.clearLink();
    }
    if (disconnect || stopped) {
        if (e.running) {
            e.leaveReason = drop;
            e.associationReady = e.linked = e.refreshed = false;
            return;
        }
        if (connected()) finish(m,drop,0);
        if (pending() && (stopped || drop!=Cause::Switched)) {
            finish(m,drop,0);
            e.desired = 0;
            erase(&e.join,sizeof e.join);
        }
        disconnect = false;
        drop = Cause::None;
    }
    if (abortJoin) {
        abortJoin = false;
        if (emit(m,Abort,nullptr,0)) ++trace.abortReplies;
    }
    retiring = false;
    if (stopped) return;
    if (pending() && !e.running && !e.desired) {
        e.desired = target;
        e.join = join;
        erase(&join,sizeof join);
    }
    if (connection && connection==e.running) {
        auto &roam=e.roam;
        if (roam.moving || roam.failed) {
            e.associationReady=e.refreshed=false;
            if (roam.moving && !e.linked) return;
            const bool changed=e.linked && __builtin_memcmp(ap.bssid,e.ap.bssid,6);
            completion={};
            completion.set(ap,e.ap,changed ? 0 : 1,now-roam.started);
#ifdef WA_EVENT_PROBE
            roam.trace.elapsedMs=completion.elapsedMs;
            if (changed) ++roam.trace.success;
            else if (e.linked) ++roam.trace.rollback;
            else ++roam.trace.failed;
#endif
            if (e.linked) {
                ap=e.ap;
                aid=e.aid;
                phy=e.phy;
                latest=e.sample;
                reported=0;
                trace.channel=ap.channel;
                e.linked=false;
            }
            roam.forced=roam.failed=roam.moving=false;
            erase(&roam.request,sizeof roam.request);
            if (changed) {
                roam.nextScan=roam.lastFull=roam.partial=roam.period=0;
                emit(m,Bss,latest.observation,latest.length);
                events::Link link{};
                __builtin_memcpy(link.bssid,ap.bssid,6);
                link.up=1;
                link.reason=255;
                waiting454=true;
                if (emit(m,Link,&link,sizeof link)) ++trace.linkUpdates;
                else { waiting454=false; completion.status=1; }
            }
            if (!waiting454) emit(m,80,&completion,sizeof completion);
        }
        if (waiting454 && confirmed454) {
            waiting454=confirmed454=false;
            emit(m,80,&completion,sizeof completion);
        }
    }
    if (e.running && (e.running==target || e.running==connection)) report(m,e);
}
}
