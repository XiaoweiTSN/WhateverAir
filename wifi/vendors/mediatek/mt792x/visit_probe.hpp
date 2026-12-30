#pragma once
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
#include "bridge/clock.hpp"
#include "home_probe.hpp"
#include <stdint.h>

namespace wa::mt792x {
// Record actual device task events without pointers, frame data, addresses or keys. Three rings overwrite
// independently. Sequence numbers survive recovery. boot identifies the originating device generation.
struct VisitTrace {
    static constexpr unsigned marksMax=1024, txMax=2048, rxMax=4096;
    uint32_t version=3,generation=0,marks=0,txCount=0,rxCount=0,orphans=0,mismatches=0,overwritten=0;
    enum Stage : uint8_t {
        Home=0, Begin, Enter, Tuned, Listening, Recall, Empty, BeforeBack, AfterBack, Restored,
        Closed, Prepare, Context, Pending, Applied, Declined, Move, Broadcast, EndMove, Wake,
        PathOut=20, SwitchOut, BssRemove, PathBack, SwitchBack, BssAdd, Rlm, StaRemove, StaCreate, StaAssociate,
        PriorContext, Drain, Reuse
    };
    enum Point : uint8_t { Mark, Submit, Dma, Reply, Done, Error };
    struct Event {
        uint64_t atUs,operation;
        uint32_t boot,value;
        uint8_t stage,point,from,to,wcid,sequence,ring,detail;
    } mark[marksMax]{};
    struct Tx {
        uint64_t submitUs,freeUs,operation;
        uint32_t boot,raw;
        uint16_t token,reported;
        uint8_t wcid,kind,triesWritten,flags;
    } tx[txMax]{};
    // Keep sequences only for local direct unicast. Take PHY and aggregation from RXD and leave missing
    // fields unknown.
    struct RxFormat {
        uint16_t number=0xffff,length=0;
        uint8_t phy=0,aggregation=0,tid=0xff,tim=0;
    };
    struct RxPage {
        uint64_t atUs,dispatchUs,operation;
        uint32_t boot,tick;
        uint16_t wcid;
        uint8_t channel,stage,ring,flags,bss,address;
        RxFormat format;
    } rx[rxMax]{};
};
static_assert(sizeof(VisitTrace)==32+1024*32+2048*40+4096*48);

// Independent of the three B-prime rings. reply marks first host recognition, not firmware completion time.
struct CostTrace {
    static constexpr unsigned commandCount=256,frameCount=512;
    static constexpr uint8_t powerOff=40,powerOn=41,cachedOff=42,cachedOn=43,rts=44;
    uint32_t version=9,generation=0,commands=0,frames=0,lost=0,mismatches=0,offHits=0,onHits=0;
    struct Command {
        uint64_t operation,submit,dma,reply,done,sleptUs;
        uint32_t boot,session,status;
        // Up to 1000 polling sleeps per command. Keep total duration and saturate peak at 65535 us.
        uint16_t sleeps,maxSleepUs;
        uint8_t kind,ok,sequence,ring,from,to,wcid,programmed;
    } command[commandCount]{};
    // depth records the applied limit. TXD permissions for rate selection and aggregation cannot establish
    // actual on-air rate.
    struct Plan {
        uint16_t length,reserveUs;
        uint8_t depth,pending,life,mode;
    };
    struct Frame {
        uint64_t id,operation,submit,free;
        uint32_t boot,session,raw;
        uint16_t token,reported;
        uint8_t wcid,tries,ring,flags;
        uint32_t visitRow;
        Plan plan;
    } frame[frameCount]{};
    uint32_t rtsHits=0,interrupted=0;
    // MT7922 host protection stages. Firmware-managed visits need not emulate them.
    enum GuardEvent : uint32_t { SyncStart=1, SyncEnd, Draining, Drained, Doze, Wake, Served };
    static constexpr unsigned guardCount=128;
    uint32_t guards=0,reserved=0;
    struct Guard {
        uint64_t at,operation,scan;
        uint32_t boot,session,event,state,policy,minHomeUs;
    } guard[guardCount]{};
    HomeTrace home{};
    uint32_t tails=0,misses=0;
    struct Tail {
        uint64_t operation,at,oldest,empty;
        uint32_t boot,channel,pending,resetWcid;
    } tail[64]{};
    // Record actual failure completions only. Successes cannot overwrite earlier bursts of failures.
    struct Miss {
        uint64_t id,operation,submit,free,epoch;
        uint32_t boot,session,slot,raw;
        uint16_t token,reported;
        uint8_t wcid,pending,depth,tries;
    } miss[256]{};
};
static_assert(sizeof(CostTrace::Command)==72 && sizeof(CostTrace::Frame)==64 &&
              sizeof(CostTrace::Guard)==48 && sizeof(CostTrace)==91720+64*48+256*64);

// Lives with Pipe. Board retains three published rings across shutdown for final PM0 inspection. One
// command at a time. ACK can arrive inside poll, so distinguish ACK from function return.
struct VisitProbe {
    using V=VisitTrace;
    VisitTrace *log=nullptr;
    CostTrace *cost=nullptr;
    HomeTrace::Slice *slice=nullptr;
    uint64_t edgeUs=0,pollUs=0,emptyUs=0;
    uint8_t homeCh=0;
    uint32_t homeRows[128]{};
    HomeTrace::Context network{};
    uint32_t waking=0;
    uint8_t pollPrefix=0;
    // Bind to the same PM0 host record. Prevent writeback after ring overwrite or reboot.
    void wakeSample(unsigned prefix,bool final=false,bool retry=false) {
        if (!cost || !waking) return;
        auto &h=cost->home;
        const auto i=(waking-1)%HomeTrace::txCount;
        if (h.txs-waking>=HomeTrace::txCount || h.tx[i].boot!=boot) { waking=0; return; }
        auto &s=h.wake[i];
        if (!s.samples) {
            s.submitted=uint8_t(prefix);
            s.pagesBefore=network.pages;
            s.retry=retry;
        } else if (!final && prefix) {
            // Count skipped observations without inferring distinct data pages.
            if (prefix>pollPrefix) pollPrefix=uint8_t(prefix);
            if (s.deferred<UINT16_MAX) ++s.deferred;
        }
        if (!final && prefix>s.peakBeforeReceipt) s.peakBeforeReceipt=uint8_t(prefix);
        ++s.samples;
        if (prefix) {
            if (!s.firstReady) s.firstReady=now();
            if (prefix>s.peak) s.peak=uint8_t(prefix);
        } else s.lastEmpty=now();
        if (final) {
            s.atFree=uint8_t(prefix);
            s.samePollPeak=pollPrefix;
            waking=0;
        }
    }
    struct { uint8_t wcid,tries; } stationTx[128]{};
    const uint64_t *session=nullptr;
    uint32_t current=0,active[128]{};
    CostTrace::Miss pendingMiss[128]{};
    const DeviceClock *clock=nullptr;
    uint64_t operation=0,taken=0;
    uint32_t boot=0,freeWord=0,homeContext=0;
    uint8_t from=0,to=0,stage=V::Home,point=0,ring=0,sequence=0,cmd=0,cmdWcid=0;
    // Closed.value records RX2 tail DDONE at visit PM0 confirmation. 0 unobserved, 1 pending, 2 ready.
    uint8_t observedProgrammed=0,wakeRx2=0;
    bool pair=false,back=false,draining=false;
    // Low bits match the TX page. Check full token, boot and outstanding state to protect later submissions
    // from stale completions.
    uint32_t pending[128]{};
    void bind(VisitTrace &trace,const DeviceClock &source,uint32_t epoch) {
        log=&trace; clock=&source; boot=epoch;
    }
    uint64_t now() const { return clock ? clock->observed(0) : 0; }
    void measuring(uint8_t kind,uint64_t op,uint8_t wcid=0) {
        if (!cost) return;
        if (current) ++cost->interrupted;
        auto &m=cost->command[cost->commands++%CostTrace::commandCount];
        current=cost->commands;
        m={};
        m.operation=op;
        m.boot=boot;
        m.session=session ? uint32_t(*session) : 0;
        m.status=UINT32_MAX;
        m.kind=kind;
        m.programmed=observedProgrammed;
        m.wcid=wcid;
        if (kind<CostTrace::powerOff) { m.from=from; m.to=to; }
    }
    CostTrace::Command &measurement() { return cost->command[(current-1)%CostTrace::commandCount]; }
    void measured(bool ok) {
        if (!current) return;
        auto &m=measurement();
        m.ok=ok;
        m.done=now();
        current=0;
    }
    void cached(bool save) {
        if (!cost) return;
        if (save) ++cost->onHits;
        else ++cost->offHits;
        // Idle home returns can recur every tick. Allocate rows only for excursions with visit IDs.
        if (!operation || current) return;
        measuring(save ? CostTrace::cachedOn : CostTrace::cachedOff,operation);
        measured(true);
    }
    void slept(uint64_t start) {
        if (!current) return;
        auto &m=measurement();
        const auto end=now();
        ++m.sleeps;
        if (end<start) return;
        const auto us=end-start;
        m.sleptUs+=us;
        if (us>m.maxSleepUs) m.maxSleepUs=us>UINT16_MAX ? UINT16_MAX : uint16_t(us);
    }
    void launched(uint64_t id,uint16_t token,uint8_t wcid,uint8_t tries,CostTrace::Plan plan,uint64_t epoch,uint32_t slot) {
        if (!cost || !id) return;
        auto &n=active[token%128];
        if (n) ++cost->lost;
        auto &f=cost->frame[cost->frames++%CostTrace::frameCount];
        f={id,operation,now(),0,boot,session ? uint32_t(*session) : 0,0,token,0,wcid,tries,0,0,
           operation && log ? log->txCount : 0,plan};
        pendingMiss[token%128]={id,operation,f.submit,0,epoch,boot,f.session,slot,0,token,0,
                                wcid,plan.pending,plan.depth,tries};
        n=cost->frames;
    }
    void retired(unsigned token,unsigned wcid,bool valid) {
        auto &n=active[token%128];
        if (!cost || !n) return;
        auto &m=pendingMiss[token%128];
        if (valid && m.boot==boot && m.token==token && ((freeWord>>13)&3)) {
            m.free=taken;
            m.raw=freeWord;
            m.reported=uint16_t(wcid);
            cost->miss[cost->misses++%256]=m;
        }
        auto &f=cost->frame[(n-1)%CostTrace::frameCount];
        if (cost->frames-n>=CostTrace::frameCount) { ++cost->lost; n=0; return; }
        if (!valid || f.boot!=boot || f.token!=token || f.free) { ++cost->mismatches; return; }
        f.free=taken;
        f.raw=freeWord;
        f.reported=uint16_t(wcid);
        f.ring=ring;
        f.flags=uint8_t(1u|(unsigned(pair)<<1));
        n=0;
    }
    void record(uint8_t step,uint32_t value=0,uint8_t detail=0,uint8_t edge=V::Mark) {
        if (!log) return;
        stage=step;
        point=edge;
        auto &e=log->mark[log->marks++%V::marksMax];
        e={now(),operation,boot,value,stage,point,from,to,cmdWcid,sequence,
           uint8_t(edge==V::Reply ? ring : 0),detail};
    }
    // Bind visit ID on acceptance. Preserve ownership for pre-switch cancellation without synthesizing
    // Begin.
    void accept(uint64_t id) {
        operation=id; back=draining=false;
        wakeRx2=0;
        stage=V::Home; from=to=point=0;
    }
    void start(uint8_t home,uint8_t target,uint8_t old,uint8_t programmed) {
        from=home; to=target;
        observedProgrammed=programmed;
        record(V::Begin,old,programmed);
        // Home preinstallation predates visit ID assignment. Preserve its original sequence outside switch
        // commands.
        if (home && homeContext) record(V::PriorContext,homeContext);
        homeContext=0;
    }
    void close(uint64_t id) {
        if (!id || id!=operation) return;
        record(V::Closed,wakeRx2);
        operation=0;
        stage=V::Home;
        from=to=point=0;
        back=false;
    }
    // Observe drain entry and empty time only. Look up WCID commands by operation ID in the command ring.
    void drainingSix(uint64_t oldest,unsigned count) {
        if (!cost || draining) return;
        cost->tail[cost->tails++%64]={operation,now(),oldest,0,boot,6,count,0};
    }
    void drainedSix() {
        if (!cost || !cost->tails) return;
        auto &v=cost->tail[(cost->tails-1)%64];
        if (v.operation==operation && !v.resetWcid && !v.empty) v.empty=now();
    }
    void contextLost(uint8_t channel,unsigned wcid) {
        if (cost) cost->tail[cost->tails++%64]={operation,now(),0,0,boot,channel,0,wcid};
    }
    void drain(uint32_t waiting,bool recalled) {
        if (!draining) record(V::Drain,waiting,recalled);
        draining=true;
    }
    void context(uint8_t old,uint8_t next,uint8_t change,uint8_t peer,bool removing) {
        from=old; to=next;
        record(V::Context,peer,change);
        if (!operation && log) homeContext=removing ? 0 : log->marks;
    }
    void command(uint8_t code,uint8_t id=0) {
        cmd=code; cmdWcid=id;
        measuring(code,operation,id);
    }
    void submitting(uint8_t seq) {
        if (current) { measurement().sequence=seq; measurement().submit=now(); }
        if (!cmd) return;
        sequence=seq;
        record(cmd,0,0,V::Submit);
    }
    void sent() {
        if (current) measurement().dma=now();
        if (cmd) record(cmd,0,0,V::Dma);
    }
    void reply(uint32_t status) {
        if (current && !measurement().reply) {
            auto &m=measurement();
            m.reply=now(); m.status=status; m.ring=ring;
        }
        if (cmd) record(cmd,status,0,V::Reply);
    }
    void finish(bool ok) {
        measured(ok);
        if (cmd) record(cmd,0,0,ok ? V::Done : V::Error);
        cmd=cmdWcid=sequence=0;
    }
    void descriptor(unsigned lane,uint64_t at) {
        ring=uint8_t(lane);
        taken=log ? (at ? at : now()) : 0;
    }
    HomeTrace::Tx &newTx(uint16_t token,uint8_t wcid,uint32_t serial,uint8_t tries) {
        auto &h=cost->home;
        const auto i=h.txs++%HomeTrace::txCount;
        h.wake[i]={};
        auto &e=h.tx[i];
        if (e.submitted && !e.taken) ++h.overwritten;
        e={};
        e.boot=boot; e.token=token; e.wcid=wcid; e.tries=tries; e.serial=serial;
        return e;
    }
    // Count pages only after DMA submission. Track ordinary announcements by actual submission and TX_FREE.
    void homeSubmitted(uint16_t token,uint8_t wcid,uint32_t serial,uint8_t tries,bool announcement,bool pm1) {
        if (!cost || (announcement && operation)) return;
        auto &e=newTx(token,wcid,serial,tries);
        e.id=slice ? slice->id : operation;
        e.kind=announcement ? HomeTrace::Announcement : pm1 ? HomeTrace::Doze :
               slice ? HomeTrace::ScanWake : HomeTrace::Wake;
        e.channel=homeCh;
        e.submitted=now();
        homeRows[token%128]=cost->home.txs;
        if (e.kind==HomeTrace::Wake && operation) waking=cost->home.txs;
    }
    void homeResult(HomeTrace::Tx &e,unsigned wcid,bool ok,uint64_t at) {
        e.raw=freeWord; e.reported=uint16_t(wcid); e.pair=pair; e.lane=ring; e.ok=ok;
        e.emptyPoll=emptyUs; e.edge=edgeUs; e.poll=pollUs; e.taken=taken; e.handled=at;
    }
    void homeReturned(unsigned token,unsigned wcid,uint32_t serial,bool ok) {
        auto &i=homeRows[token%128];
        if (!cost || !i) return;
        auto &h=cost->home;
        auto &e=h.tx[(i-1)%HomeTrace::txCount];
        const auto age=h.txs-i;
        i=0;
        if (age>=HomeTrace::txCount || e.token!=token || e.boot!=boot || e.serial!=serial || e.taken) return;
        homeResult(e,wcid,ok,now());
    }
    void submitted(uint16_t token,uint8_t wcid,uint8_t kind,uint8_t tries,bool pm1) {
        if (!log || !operation) return;
        const auto index=log->txCount++;
        auto &r=log->tx[index%V::txMax];
        if (r.operation && !(r.flags&1)) ++log->overwritten;
        r={now(),0,operation,boot,0,token,0,wcid,kind,tries,uint8_t(pm1 ? 4 : 0)};
        pending[token%128]=index+1;
    }
    void returned(unsigned token,unsigned wcid,bool valid) {
        retired(token,wcid,valid);
        if (!log) return;
        auto &number=pending[token%128];
        if (!number) {
            if (!valid && operation) ++log->orphans;
            return;
        }
        auto &r=log->tx[(number-1)%V::txMax];
        if (!valid || log->txCount-number>=V::txMax || r.token!=token || r.boot!=boot || (r.flags&1)) {
            ++log->mismatches;
            return;
        }
        r.freeUs=taken; r.raw=freeWord; r.reported=uint16_t(wcid);
        r.flags|=uint8_t(1u|(unsigned(pair)<<1)|(unsigned(ring)<<3));
        number=0;
    }
    // Measure dequeue through common-layer return. Only confirmed establishes an upper bound on mailbox
    // enqueue.
    void received(uint64_t handled,uint32_t tick,bool hasTick,uint8_t ch,uint16_t wcid,uint8_t bss,uint8_t address,
                  uint8_t type,bool retry,bool confirmed,bool duplicate,V::RxFormat format={}) {
        // Include direct traffic and AP beacons at home. Record individual regular packets only during
        // visits or commands.
        if (!log || (!operation && !cmd && type!=1 && type!=2 && type!=3 && type!=5)) return;
        auto &r=log->rx[log->rxCount++%V::rxMax];
        const auto flags=uint8_t(hasTick | (retry<<1) | (confirmed<<2) | (duplicate<<3) | (type<<4));
        r={taken,handled,operation,boot,tick,wcid,ch,uint8_t(operation || cmd ? stage : V::Home),
           ring,flags,bss,uint8_t(address|(point<<2)),format};
    }
};
}
#endif
