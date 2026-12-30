#include "scan_run.hpp"

namespace wa::mt792x {
// Connac2 firmware chooses dwell. Start with one channel. Merge at most two idle continuation channels with
// matching band and probe mode.
bool ScanRun::choose(const ScanPlan &request,unsigned cursor) {
    unsigned skip=cursor;
    for (batch=0;segment(request,batch,part);++batch) {
        if (skip>=part.count) { skip-=part.count; continue; }
        const auto left=part.count-skip;
        for (unsigned ch=1;ch<sizeof request.channels;++ch) {
            if (request.channels[ch]!=part.mode) continue;
            if (skip) { --skip; continue; }
            if (!first) {
                first=uint8_t(ch);
                const auto ms=part.mode==2 ? request.activeMs : request.passiveMs;
                // 441 specifies desired absence. pairBudget also includes commands, switching home and
                // drainage. Keep them separate.
                if (!pairBudget || uint64_t(ms)*2000>pairBudget ||
                    (request.awayMs && uint64_t(ms)*2>request.awayMs)) break;
            } else {
                if ((first<=14)==(ch<=14)) second=uint8_t(ch);
                break;
            }
        }
        if (!first) return false;
        const auto taken=second ? 2u : 1u;
        resume=part.last && taken==left ? 0 : cursor+taken;
        return true;
    }
    return false;
}

bool ScanRun::start(const ScanPlan &request,uint64_t requestId,uint64_t now,ChannelSpec channel,
                    bool shortTiming,bool sliced,unsigned cursor,uint32_t idleBudget,bool defer) {
    if (id || !requestId || (channel.primary && !region.permits(channel))) return false;
    batch=resume=first=second=0;
    began=now;
    pairBudget=sliced && cursor && !slow && !request.count && !request.directed() ? idleBudget : 0;
    if (sliced ? !choose(request,cursor) : (cursor || !segment(request,0,part)))
        return false;
    id = requestId;
    home = channel;
    shortSlot = shortTiming;
    plan = request;
    outcome = Finish::Pending;
#ifdef WA_RADIO_PROBE
    if (first && pipe.probe) pipe.probe->begin(now,first,part.mode,part.names,cursor,(token+1)&127);
#endif
    return defer || next(now);
}

bool ScanRun::next(uint64_t now) {
    token = (token + 1) & 127;
    auto *out = pipe.buffer + 64;
    const auto n = scanBody(region,plan,batch,token,out,sizeof pipe.buffer-64,part,first,second);
    if (!n) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    auto &v=pipe.visit;
    if (v.cost && first && home.primary) {
        auto &h=v.cost->home;
        auto &s=h.slice[h.slices++%HomeTrace::sliceCount];
        v.slice=&s;
        s={};
        s.id=id; s.boot=v.boot; s.home=home.primary;
        s.awayMs=plan.awayMs; s.requestedMs=part.mode==2 ? plan.activeMs : plan.passiveMs;
        s.restMs=plan.restMs;
        s.command(out);
        s.issue=v.now();
    }
#endif
    if (!pipe.ce(3,out,n)) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (v.slice) v.slice->queued=v.now();
#endif
#ifdef WA_RADIO_PROBE
    if (first && pipe.probe) pipe.probe->submitted();
#endif
    inFlight = true;
    done = false;
    settled = 0;
    deadline = now + 2000000u + uint64_t(part.count) * scanChannelUs;
    ++issued;
    return true;
}

bool ScanRun::end(Finish status) {
    if (!id || outcome != Finish::Pending || status == Finish::Pending) return false;
    outcome = status;
    return true;
}

bool ScanRun::cancel(uint64_t requestId) {
    // Drain after firmware reports a short scan. Preserve hardware status even if the frontend cancels now.
    if (!id || id != requestId) return false;
#ifdef WA_RADIO_PROBE
    // Preserve device failure separately from user timeout or cancellation while draining.
    if (first && (outcome==Finish::Pending || outcome==Finish::Failed)) pipe.observeCancel();
#endif
    return outcome == Finish::Cancelled || outcome == Finish::Failed ||
           (outcome == Finish::Pending && end(Finish::Cancelled));
}

void ScanRun::event(const WaMtkRx &msg) {
    if (!inFlight || done || msg.token != token) {
#ifdef WA_RADIO_PROBE
        if (first && pipe.probe) pipe.probe->outdated();
#endif
        ++stale;
        return;
    }
#ifdef WA_RADIO_PROBE
    if (first && pipe.probe) pipe.probe->matched();
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    auto &v=pipe.visit;
    if (auto *s=v.slice) {
        s->edge=v.edgeUs; s->poll=v.pollUs; s->taken=v.taken; s->matched=v.now();
        s->lane=v.ring; s->state=msg.state; s->completed=msg.completed;
    }
#endif
    done = true;
    if (outcome == Finish::Pending && (msg.state != 7 || msg.completed != part.count))
        end(Finish::Failed);
}

bool ScanRun::tick(uint64_t now) {
    if (!id) return true;
    // While main queues retry, keep only our scan plan. Cancellation requires no retune before firmware
    // acceptance.
    if (!inFlight) {
        if (outcome==Finish::Pending) return next(now);
        id=0;
        __builtin_memset(&plan,0,sizeof plan);
        return true;
    }
    if (now >= deadline) {
        ++timeouts;
        if (outcome == Finish::Pending) end(Finish::TimedOut);
        // Higher layers quiesce faulty devices. Never release the radio on timeout alone.
        return false;
    }
    if (!done) return true;
    // RX4 scan completion may precede RX2 broadcasts. Drain three queues and check device indices and DDONE
    // separately.
    if (!settled) { settled = now + scanDrainUs; return true; }
    if (now < settled) return true;
    bool empty = false;
    if (!pipe.drained(empty)) return false;
    if (!empty) return true;
#ifdef WA_RADIO_PROBE
    if (first && pipe.probe) pipe.probe->drained();
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (pipe.visit.slice) pipe.visit.slice->drained=pipe.visit.now();
#endif
    ++drains;
    inFlight = false;
    if (outcome == Finish::Pending && !first && !part.last) {
        ++batch;
        return next(now);
    }
    if (home.primary && !pipe.home(home,shortSlot)) return false;
    if (!pipe.ready()) return false;
    // Wait for synchronous commands between drain and return confirmation. Keep delivered results. Stop
    // merging only after over-budget pairs or short firmware scans. Normal cancellation preserves future
    // choices.
    if (second) {
        const auto recovered=clock ? clock->observed(now) : now;
        if (outcome==Finish::Failed || (recovered>=began && recovered-began>=pairBudget)) slow=true;
    }
    if (outcome == Finish::Pending && !end(Finish::Complete)) return false;
#ifdef WA_RADIO_PROBE
    if (first && pipe.probe) pipe.probe->returned();
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (pipe.visit.slice) pipe.visit.slice->ready=pipe.visit.now();
#endif
    ++returns;
    id = 0;
    __builtin_memset(&plan,0,sizeof plan);
    return true;
}
}
