#pragma once
#include <stdint.h>

namespace wa::mt792x {
// Device task only. One record per scan command. Use boot and full operation ID across token wrap. Times
// use monotonic microseconds. The first interrupt may belong to unrelated work.
struct HomeTrace {
    static constexpr unsigned sliceCount=32,txCount=128,rxCount=128;
    uint32_t slices=0,txs=0,rxs=0,overwritten=0;
    struct Slice {
        uint64_t id,issue,queued,edge,poll,taken,matched,drained,path,channel,ready,returned;
        uint32_t boot,awayMs,requestedMs,restMs;
        uint16_t dwell,minimum,timeout,eventSize,idle[2],scan[2];
        uint8_t token,home,first,second,active,names,flags,count;
        uint8_t version,entries,lane,state,completed,valid,seen[2];

        // Follow hw_scan_req and hw_scan_done in mt76_connac_mcu.h. Use validated lengths and compare
        // fields per target without assuming statistical units.
        void command(const uint8_t *p) {
            token=p[0]; active=p[2]; names=p[4]; flags=p[6]; count=p[159];
            first=p[161]; second=count==2 ? p[163] : 0;
            dwell=word(p+154); minimum=word(p+828); timeout=word(p+156);
        }
        void detail(const uint8_t *p,unsigned n) {
            if (!queued || matched || (n!=348 && n!=476) || token!=p[0]) return;
            eventSize=uint16_t(n); version=p[6]; entries=p[16];
            if (!count || count>2 || entries!=count || p[4]!=count || p[5]!=7) return;
            for (unsigned i=0;i<count;++i) {
                const uint8_t ch=i ? second : first;
                const unsigned j=p[20+i]==ch ? i : 1u-i;
                if (j>=count || p[20+j]!=ch) continue;
                seen[i]=ch;
                idle[i]=word(p+84+2*j);
                if (n==476 && version==4) scan[i]=word(p+348+2*j);
                valid|=uint8_t(1u<<i);
            }
        }
        static uint16_t word(const uint8_t *p) { return uint16_t(p[0]|(unsigned(p[1])<<8)); }
    } slice[sliceCount]{};
    enum : uint8_t { Doze=1, Wake, ScanWake, Announcement, Echo };
    struct Tx {
        // Echo uses matched local measurement and sequence IDs. Other frames record operation IDs.
        uint64_t id,submitted,emptyPoll,edge,poll,taken,handled;
        uint32_t boot,raw,serial;
        uint16_t token,reported;
        uint8_t kind,lane,ok,tries,wcid,pair,channel,pad;
    } tx[txCount]{};
    struct Rx {
        uint64_t tag,operation,scan,emptyPoll,edge,poll,taken;
        uint32_t boot,tick;
        uint16_t sequence,head,wcid,bytes;
        uint8_t lane,channel,bss,tid,flags,reject,phy,aggregation;
    } rx[rxCount]{};
    // v7 tail entries share original ring indices. Record observed DDONE times and runs without inferring
    // DMA write times.
    struct WakeOrder {
        uint64_t firstReady, lastEmpty;
        uint32_t samples;
        uint8_t submitted, peak, atFree, retry;
        uint32_t pagesBefore;
        uint8_t peakBeforeReceipt, samePollPeak;
        uint16_t deferred;
    } wake[txCount]{};
    struct Context {
        uint64_t emptyCheck, stationSubmit, previousData;
        uint32_t previousTick, pages, malformed;
        int8_t signal;
        uint8_t hasTick, previousTid, reserved;
    } context[rxCount]{};
};
static_assert(sizeof(HomeTrace::Slice)==144 && sizeof(HomeTrace::Tx)==80 &&
              sizeof(HomeTrace::Rx)==80 && sizeof(HomeTrace::WakeOrder)==32 &&
              sizeof(HomeTrace::Context)==40 && sizeof(HomeTrace)==34320);
}
