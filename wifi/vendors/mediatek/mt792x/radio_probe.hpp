#pragma once
#if defined(WA_RADIO_PROBE) || (defined(WA_AWDL) && defined(WA_EVENT_PROBE))
#include <stdint.h>

namespace wa::mt792x {
// Bitmap offset uses two-byte units with a multicast flag in bit 0. Missing, duplicate or corrupt data
// cannot prove clear. Verify AP and primary first. Export local indications without AID or other stations'
// bits.
enum class TimHint : uint8_t { Unknown, Clear, Set };
inline TimHint stationTim(const uint8_t *p,unsigned n,unsigned aid) {
    if (!aid || aid>2007 || n<36) return TimHint::Unknown;
    const uint8_t *tim=nullptr;
    for (unsigned pos=36;pos<n;) {
        if (n-pos<2 || p[pos+1]>n-pos-2) return TimHint::Unknown;
        if (p[pos]==5) {
            if (tim || p[pos+1]<4) return TimHint::Unknown;
            tim=p+pos;
        }
        pos+=2u+p[pos+1];
    }
    if (!tim || !tim[3] || tim[2]>=tim[3]) return TimHint::Unknown;
    const unsigned byte=aid/8, offset=tim[4]&0xfe, count=tim[1]-3;
    if (offset+count>251) return TimHint::Unknown;
    const bool buffered=byte>=offset && byte-offset<count && (tim[5+byte-offset]&(1u<<(aid&7)));
    return buffered ? TimHint::Set : TimHint::Clear;
}
}
#endif

#ifdef WA_RADIO_PROBE
#include "bridge/queue_probe.hpp"

namespace wa::mt792x {
// Device-task updates only. Expose durations and counts without frames, addresses, AIDs, PNs or raw
// timestamps.
struct FirmwareTiming {
    uint32_t size=0, version=0, state=0, completed=0, entries=0, channel=0, idle=0, scan=0;
};

struct SliceTiming {
    uint32_t serial=0, link=0, home=0, channel=0, mode=0, names=0, cursor=0, token=0;
    uint32_t ageUs=0, startTick=0, flags=0, enterUs=0, sentUs=0, terminalUs=0, eventUs=0;
    uint32_t drainUs=0, homeUs=0, wakeUs=0, ackUs=0, pollGapUs=0;
    FirmwareTiming fw{};
    // Consecutive DDONE from each tail at cancellation. Count event positions independently per queue
    // starting at one.
    uint32_t cancelPrevPollUs=0, checked=0, checkedUs=0, ready0=0, ready2=0, ready4=0;
    uint32_t eventLane=0, eventRank=0, drainWaits=0, drainLane=0, drainReason=0, stale=0;
    uint32_t pmCount=0, pmStatus=0, pmPaired=0;
    uint32_t waitUs=0, initialHomeUs=0;
    uint32_t holdUs=0, pathUs=0, switchUs=0;
};

// Measure host retrieval, independent of airtime. Reserve zero for unpaired time buckets.
enum class RxPhase : uint8_t { None, Home, Scan, Drain, RxPath, Switch, Restore, BeforeWake, Wake };
enum class RxResult : uint8_t { None, Delivered, Blocked, Filtered, Dropped, SameRetry };
struct RxPoint {
    uint16_t frameBytes=0, pageBytes=0, vector=0;
    int8_t signal=0;
    uint8_t ring=0;
    RxPhase phase=RxPhase::None;
    RxResult result=RxResult::None;
};

// Use 100 ms buckets with counts saturating at 65535 and 32-bit deltas. Pair maximum host gap with the same
// two RXD Group 2 timestamps. Leave device timing unknown without both.
struct RadioInterval {
    uint32_t tick=0, hostGapUs=0, macGap=0, awayMaxUs=0, wakeMaxUs=0;
    uint16_t polls=0, raw=0, bigRaw=0, bad=0, bigBad=0, fcs=0, integrity=0, shape=0;
    uint16_t beacons=0, timSet=0, timClear=0, down=0, big=0, accepted=0, bigAccepted=0;
    uint16_t blocked=0, filtered=0, dropped=0, retry=0, more=0, txOk=0, pmSent=0, pmOk=0;
    uint16_t starts=0, events=0, homes=0, paired=0, weakest=0;
    uint32_t serviceGapUs=0, bigGapUs=0, bigMacGap=0, bigAtUs=0;
    uint16_t rx0=0, rx2=0, rx4=0, edgePolls=0, fullPolls=0, pausedPolls=0, bigFlags=0, bigStamped=0;
    uint32_t wakeQueueUs=0, wakeAtUs=0;
    uint16_t pmResults=0, pmCount=0, pmStatus=0, pmPaired=0;
    // Last frame in hostGapUs. Record deltas only after both frames pass identical unicast key and priority
    // checks.
    uint32_t gapAtUs=0, pnStep=0;
    uint16_t seqStep=0, gapFlags=0;
    // For gaps starting with a same-sequence retry, also compare with delivery preceding the retry run.
    // Preserve adjacent comparisons.
    uint32_t holdMaxUs=0, retrySpanUs=0, resumePnStep=0;
    uint16_t resumeSeqStep=0, sameRetries=0;
    RxPoint left{}, right{};
    uint16_t verifiedPhases=0, repeatPhases=0, retryOrigin=0, retryTrail=0;
    uint32_t pathMaxUs=0, switchMaxUs=0;
};

struct RadioTrace {
    uint32_t version=5, generation=0, tick=0, link=0, home=0, interval=0;
    SliceTiming first{}, expired{}, recent{};
    RadioInterval bins[40]{};
};
static_assert(sizeof(RxPoint)==10 && sizeof(SliceTiming)==192 &&
              sizeof(RadioInterval)==188 && sizeof(RadioTrace)==8120);

class RadioProbe {
    enum Stage : uint32_t { Sent=1, Matched=2, Drained=4, Home=8, Wake=16, Receipt=32,
                            Success=64, Cancelled=128, Expired=256 };
    QueueProbe &clock;
    RadioTrace data{};
    FirmwareTiming pending{};
    uint64_t bound=0, start=0, lastPoll=0, wakeOwner=0, previous=0;
    uint32_t serial=0, before=0, wakeSerial=0, mac=0, previousMac=0;
    uint64_t lastService=0, lastBig=0;
    uint32_t lastBigMac=0, lane=0, afterCheck[3]{};
    uint16_t aid=0, frameFlags=0, between=0;
    uint64_t holdStart=0;
    uint32_t held=0, pathDuration=0, switchDuration=0;
    RxPoint point{};
    uint16_t pageBytes=0, vector=0;
    uint8_t rxRing=0;
    RxPhase restorePhase=RxPhase::None;
    uint64_t commandStart=0;
    // Device task comparisons only. Omit addresses, contents and absolute packet numbers.
    struct {
        uint64_t pn, at;
        unsigned length;
        uint16_t sequence, retries, trail;
        RxPhase phase;
        uint8_t tid, addresses[18];
    } prior{};
    uint16_t priorFlags=0;
    bool newGap=false;
    bool bigStamped=false;
    bool active=false, stamped=false, previousStamped=false;

    static void add(uint16_t &v) { if (v<UINT16_MAX) ++v; }
    static uint32_t elapsed(uint64_t from,uint64_t to) {
        return to-from>UINT32_MAX ? UINT32_MAX : uint32_t(to-from);
    }
    static uint32_t tick(uint64_t time) { return uint32_t(time/100000); }
    RadioInterval &slot(uint64_t time) {
        const auto i=tick(time);
        auto &b=data.bins[i%40];
        if (b.tick!=i) { b={}; b.tick=i; }
        return b;
    }
    void save() {
        if (!data.first.serial || data.first.serial==serial) data.first=data.recent;
        if (data.recent.flags&Expired) data.expired=data.recent;
    }
    RxPhase phase() const {
        if (!active) return RxPhase::Home;
        const auto flags=data.recent.flags;
        if (flags&Wake) return RxPhase::Wake;
        if (flags&Home) return RxPhase::BeforeWake;
        if (flags&Drained) return restorePhase;
        return flags&Matched ? RxPhase::Drain : RxPhase::Scan;
    }
    void sequence(RadioInterval &b,const uint8_t *p,unsigned n,uint64_t pn,bool accepted) {
        if (point.phase==RxPhase::None || !pn || !p || n<24 || (p[1]&0x44)!=0x40 || (p[22]&15) ||
            (p[0]!=8 && (p[0]!=0x88 || n<26))) {
            prior={};
            return;
        }
        const uint8_t tid=p[0]==8 ? 16 : p[24]&15;
        const uint16_t seq=uint16_t((p[22]>>4) | (p[23]<<4));
        const auto bit=uint16_t(1u<<(unsigned(point.phase)-1));
        if (!accepted) {
            // Skip only consecutive filtered retries with Retry set and numbering matching the last
            // delivery exactly.
            if ((p[1]&8) && pn==prior.pn && seq==prior.sequence && tid==prior.tid &&
                n==prior.length && !__builtin_memcmp(prior.addresses,p+4,sizeof prior.addresses)) {
                add(prior.retries);
                prior.trail|=bit;
                b.repeatPhases|=bit;
                point.result=RxResult::SameRetry;
            } else prior={};
            return;
        }
        b.verifiedPhases|=bit;
        if (newGap && prior.pn && prior.tid==tid && pn>prior.pn) {
            const auto delta=uint16_t((seq+4096-prior.sequence)&4095);
            const auto step=pn-prior.pn>UINT32_MAX ? UINT32_MAX : uint32_t(pn-prior.pn);
            if (prior.retries) {
                b.resumeSeqStep=delta;
                b.resumePnStep=step;
            } else {
                b.gapFlags|=1;
                b.seqStep=delta;
                b.pnStep=step;
            }
        }
        prior={pn,previous,n,seq,0,0,point.phase,tid,{}};
        __builtin_memcpy(prior.addresses,p+4,sizeof prior.addresses);
    }
    void beacon(RadioInterval &b,const uint8_t *p,unsigned n) {
        add(b.beacons);
        data.interval=p[32]+256u*p[33];
        const auto hint=stationTim(p,n,aid);
        if (hint!=TimHint::Unknown) add(hint==TimHint::Set ? b.timSet : b.timClear);
    }

public:
    explicit RadioProbe(QueueProbe &source) : clock(source) {}
    void snapshot(RadioTrace &out) const {
        out=data;
        out.tick=tick(clock.stamp());
    }
    void pairwiseChange() { prior={}; }
    void clear() {
        pairwiseChange();
        point={};
        pageBytes=vector=rxRing=0;
        priorFlags=0;
        newGap=false;
        aid=0;
        data.home=data.interval=0;
        previous=lastService=lastBig=0;
        between=0;
        bigStamped=false;
        previousStamped=stamped=active=false;
    }
    void bind(uint16_t id,uint8_t ch) {
        clear();
        bound=clock.stamp();
        ++data.link;
        aid=id;
        data.home=ch;
        data.first={};
        data.recent={};
        // Retain the last actual timeout. link distinguishes reassociations. Never combine links in one
        // bucket.
        __builtin_memset(data.bins,0,sizeof data.bins);
    }
    void begin(uint64_t now,uint8_t channel,uint8_t mode,unsigned names,unsigned cursor,uint8_t token) {
        if (!data.home || !clock.clockUs) return;
        active=true;
        pending={};
        held=pathDuration=switchDuration=0;
        restorePhase=RxPhase::None;
        before=clock.scan.expired;
        start=now;
        lastPoll=clock.stamp();
        auto &s=data.recent;
        s={};
        s.serial=++serial;
        s.link=data.link;
        s.home=data.home;
        s.channel=channel;
        s.mode=mode;
        s.names=names;
        s.cursor=cursor;
        s.token=token;
        s.ageUs=elapsed(bound,lastPoll);
        if (!cursor && clock.admission.acceptedUs && clock.admission.acceptedUs<=now) {
            s.waitUs=elapsed(clock.admission.acceptedUs,now);
            s.initialHomeUs=clock.admission.homeLeftUs;
        }
        s.startTick=tick(start);
        s.enterUs=elapsed(start,lastPoll);
        save();
    }
    void poll() {
        if (!data.home) return;
        const auto now=clock.stamp();
        auto &b=slot(now);
        add(b.polls);
        if (lastService && elapsed(lastService,now)>b.serviceGapUs)
            b.serviceGapUs=elapsed(lastService,now);
        lastService=now;
        if (!active || (data.recent.flags&Home)) return;
        const auto gap=elapsed(lastPoll,now);
        lastPoll=now;
        if (gap>data.recent.pollGapUs) { data.recent.pollGapUs=gap; save(); }
    }
    // Reuse existing task decisions. Another receiveReady() call could drain RX.
    void service(bool edge,bool full,bool paused) {
        if (!data.home || !(edge || full || paused)) return;
        auto &b=slot(clock.stamp());
        if (edge) add(b.edgePolls);
        if (full) add(b.fullPolls);
        if (paused) add(b.pausedPolls);
    }
    void descriptor(unsigned number) {
        if (!data.home || (number!=0 && number!=2 && number!=4)) return;
        rxRing=uint8_t(number);
        auto &b=slot(clock.stamp());
        add(number==0 ? b.rx0 : number==2 ? b.rx2 : b.rx4);
        if (!active || !data.recent.checked || (data.recent.flags&Matched)) return;
        lane=number;
        ++afterCheck[lane/2];
    }
    void submitted() {
        if (!active) return;
        const auto now=clock.stamp();
        data.recent.flags|=Sent;
        data.recent.sentUs=elapsed(start,now);
        between|=8;
        add(slot(now).starts);
        save();
    }
    bool cancel() {
        if (!active || (data.recent.flags&(Cancelled|Expired))) return false;
        // The coordinator recorded final status before hardware cancellation. Elapsed time cannot
        // distinguish cancellation from timeout.
        data.recent.flags|=clock.scan.expired!=before ? Expired : Cancelled;
        data.recent.terminalUs=elapsed(start,clock.stamp());
        data.recent.cancelPrevPollUs=elapsed(start,lastPoll);
        save();
        return true;
    }
    void queued(uint32_t rx0,uint32_t rx2,uint32_t rx4) {
        auto &s=data.recent;
        s.checked=1;
        s.checkedUs=elapsed(start,clock.stamp());
        s.ready0=rx0;
        s.ready2=rx2;
        s.ready4=rx4;
        lane=0;
        afterCheck[0]=afterCheck[1]=afterCheck[2]=0;
        save();
    }
    void outdated() {
        if (active && !(data.recent.flags&Matched)) { ++data.recent.stale; save(); }
    }
    void waiting(unsigned number,bool ready,bool advanced) {
        auto &s=data.recent;
        if (!active || !(s.flags&Matched) || (s.flags&Drained)) return;
        ++s.drainWaits;
        s.drainLane=number;
        // Queue known pending. Without DDONE or device index differences only the CPU index can disagree.
        s.drainReason=ready || advanced ? uint32_t(ready)+2u*advanced : 4u;
        save();
    }
    // Inspect SCAN_DONE only after Rust validation. Publish after ScanRun matches the token. Read raw v4
    // values only for matching version, length, count and target channels. Assume no units.
    void detail(const uint8_t *p,unsigned n) {
        if (!active || (data.recent.flags&(Sent|Matched))!=Sent ||
            (n!=348 && n!=476) || p[0]!=data.recent.token) return;
        pending={n,p[6],p[5],p[4],p[16]};
        if (p[16]!=1) return;
        pending.channel=p[20];
        if (p[20]!=data.recent.channel || p[4]!=1 || p[5]!=7) return;
        pending.idle=p[84]+256u*p[85];
        if (n==476 && p[6]==4) pending.scan=p[348]+256u*p[349];
    }
    void matched() {
        if (!active) return;
        const auto now=clock.stamp();
        data.recent.flags|=Matched;
        if (data.recent.checked) {
            data.recent.eventLane=lane;
            data.recent.eventRank=afterCheck[lane/2];
        }
        data.recent.fw=pending;
        data.recent.eventUs=elapsed(start,now);
        add(slot(now).events);
        save();
    }
    void drained() {
        if (!active) return;
        data.recent.flags|=Drained;
        commandStart=clock.stamp();
        data.recent.drainUs=elapsed(start,commandStart);
        restorePhase=RxPhase::RxPath;
        save();
    }
    // Both commands may collect data during synchronous waits. Switch markers only after actual replies
    // using existing polls.
    void pathSet() {
        if (!active || restorePhase!=RxPhase::RxPath) return;
        const auto now=clock.stamp();
        pathDuration=elapsed(commandStart,now);
        commandStart=now;
        restorePhase=RxPhase::Switch;
    }
    void channelSet() {
        if (!active || restorePhase!=RxPhase::Switch) return;
        switchDuration=elapsed(commandStart,clock.stamp());
        restorePhase=RxPhase::Restore;
    }
    // Place timing outside both ARB writes to avoid extra work with TX/RX disabled.
    void beginHold() {
        if (active) holdStart=clock.stamp();
    }
    void endHold() {
        if (active) held=elapsed(holdStart,clock.stamp());
    }
    void returned() {
        if (!active) return;
        const auto now=clock.stamp();
        data.recent.flags|=Home;
        data.recent.homeUs=elapsed(start,now);
        data.recent.holdUs=held;
        data.recent.pathUs=pathDuration;
        data.recent.switchUs=switchDuration;
        auto &b=slot(now);
        add(b.homes);
        if (held>b.holdMaxUs) b.holdMaxUs=held;
        if (pathDuration>b.pathMaxUs) b.pathMaxUs=pathDuration;
        if (switchDuration>b.switchMaxUs) b.switchMaxUs=switchDuration;
        if (data.recent.homeUs>b.awayMaxUs) b.awayMaxUs=data.recent.homeUs;
        save();
    }
    void wake(uint64_t owner,uint32_t id) {
        if (!active || !(data.recent.flags&Home) || (data.recent.flags&Wake)) return;
        wakeOwner=owner;
        wakeSerial=id;
        const auto now=clock.stamp();
        data.recent.flags|=Wake;
        data.recent.wakeUs=elapsed(start,now);
        add(slot(now).pmSent);
        save();
    }
    void receipt(uint64_t owner,uint32_t id,bool ok,uint16_t detail,bool paired) {
        if (!active || !(data.recent.flags&Wake) || owner!=wakeOwner || id!=wakeSerial) return;
        const auto now=clock.stamp();
        auto &s=data.recent;
        s.flags|=Receipt;
        s.ackUs=elapsed(start,now);
        s.pmCount=detail&0x1fff;
        s.pmStatus=(detail>>13)&3;
        s.pmPaired=paired;
        auto &b=slot(now);
        const auto delay=s.ackUs-s.homeUs;
        // Split one PM0 interval around submission. Never combine peaks from different transmissions.
        if (!b.pmResults || delay>b.wakeMaxUs) {
            b.wakeMaxUs=delay;
            b.wakeQueueUs=s.wakeUs-s.homeUs;
            b.wakeAtUs=uint32_t(now%100000);
            b.pmCount=uint16_t(s.pmCount);
            b.pmStatus=uint16_t(s.pmStatus);
            b.pmPaired=paired;
        }
        add(b.pmResults);
        if (ok) { between|=16; s.flags|=Success; add(b.pmOk); }
        save();
        active=false;
    }
    void sent() { if (data.home) add(slot(clock.stamp()).txOk); }

    // Compare parser entry and exit without changing rejection criteria. See receive.rs for RXD bits and Group 2.
    void page(const uint8_t *p,unsigned n,bool bad) {
        stamped=false;
        vector=pageBytes=0;
        if (!data.home) return;
        auto &b=slot(clock.stamp());
        add(b.raw);
        if (n>=1400) add(b.bigRaw);
        if (bad) {
            add(b.bad);
            if (n>=1400) add(b.bigBad);
            if (n>=8 && (p[7]&8)) add(b.fcs);
            if (n>=8 && (p[7]&6)) add(b.integrity);
            if (n>=12 && ((p[10]&0x80) || (p[11]&3))) add(b.shape);
            return;
        }
        if (n<24) return;
        pageBytes=uint16_t(n);
        unsigned pos=24+((p[5]&0x40) ? 16 : 0)+((p[5]&8) ? 16 : 0);
        if (p[5]&0x10) {
            if (pos+8>n) return;
            __builtin_memcpy(&mac,p+pos,sizeof mac);
            stamped=true;
            pos+=8;
        }
        // MT7922 Group 3 first word holds rate code, mode and width. The high bit distinguishes an all-zero
        // encoding from an absent group.
        if ((p[5]&0x20) && pos+8<=n)
            vector=uint16_t(0x8000 | (p[pos]&127) | ((p[pos+3]&15)<<8) | ((p[pos+1]&0x70)<<8));
    }
    RadioInterval *frame(const uint8_t *p,unsigned n,uint8_t ch,int signal,const uint8_t *ap) {
        if (!data.home || data.home!=ch || n<24 || __builtin_memcmp(p+10,ap,6)) return nullptr;
        const auto now=clock.stamp();
        auto &b=slot(now);
        if (p[0]==0x80 && n>=36 && !(p[1]&0x47) && !__builtin_memcmp(p+16,ap,6)) beacon(b,p,n);
        if ((p[0]!=8 && p[0]!=0x88) || (p[1]&3)!=2 || (p[4]&1)) return nullptr;
        frameFlags=uint16_t((p[1]&8 ? 2 : 0) | (p[1]&32 ? 4 : 0));
        add(b.down);
        if (n>=1400) add(b.big);
        if (p[1]&8) add(b.retry);
        if (p[1]&32) add(b.more);
        if (signal<0 && signal>=-127 && -signal>b.weakest) b.weakest=uint16_t(-signal);
        newGap=previous && elapsed(previous,now)>b.hostGapUs;
        if (newGap) {
            b.hostGapUs=elapsed(previous,now);
            b.paired=previousStamped && stamped;
            b.macGap=b.paired ? mac-previousMac : 0;
            b.gapAtUs=uint32_t(now%100000);
            b.gapFlags=uint16_t(frameFlags | (priorFlags<<2));
            b.pnStep=b.seqStep=0;
            b.sameRetries=prior.retries;
            b.retrySpanUs=prior.retries ? elapsed(prior.at,previous) : 0;
            b.resumeSeqStep=b.resumePnStep=0;
            b.left=point;
            b.retryOrigin=prior.retries ? uint16_t(prior.phase) : 0;
            b.retryTrail=prior.trail;
        }
        point={uint16_t(n),pageBytes,vector,int8_t(signal<0 && signal>=-127 ? signal : 0),
               rxRing,phase(),RxResult::None};
        priorFlags=frameFlags;
        previous=now;
        previousMac=mac;
        previousStamped=stamped;
        return &b;
    }
    void deliver(RadioInterval *b,unsigned n,bool accepted,bool blocked,bool dropped,
                 const uint8_t *header=nullptr,uint64_t pn=0) {
        if (!b) return;
        point.result=accepted ? RxResult::Delivered : blocked ? RxResult::Blocked :
                     dropped ? RxResult::Dropped : RxResult::Filtered;
        if (blocked || dropped) prior={};
        else sequence(*b,header,n,pn,accepted);
        if (newGap) b->right=point;
        if (accepted) {
            add(b->accepted);
            if (n<1400) return;
            // Advance only on large frames accepted by the frontend. Use the same frame sample for all
            // deltas.
            add(b->bigAccepted);
            if (stamped) add(b->bigStamped);
            if (lastBig && elapsed(lastBig,previous)>b->bigGapUs) {
                b->bigGapUs=elapsed(lastBig,previous);
                b->bigAtUs=uint32_t(previous%100000);
                const bool paired=stamped && bigStamped;
                b->bigFlags=uint16_t(between | frameFlags | unsigned(paired));
                b->bigMacGap=paired ? mac-lastBigMac : 0;
            }
            lastBig=previous;
            lastBigMac=mac;
            bigStamped=stamped;
            between=0;
        } else if (blocked) add(b->blocked);
        else if (dropped) add(b->dropped);
        else add(b->filtered);
    }
};
}
#endif
