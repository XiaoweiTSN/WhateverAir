#pragma once
#include "bridge/discovery_channel.hpp"

namespace wa::tahoe {
// 25G332 buffered bpfTapInput type 12. parseAwdlSyncParamsTlv reads low host-order microseconds at +0x30.
// Leave 41/43 byte order and Apple's 3500 us correction to their respective paths.
struct ActionMetadata {
    uint32_t words[18]{};
    ActionMetadata(const uint8_t *frame,unsigned channel,int signal,uint64_t receivedUs) {
        __builtin_memcpy(words,frame+10,6);
        words[3]=1;
        words[4]=channel;
        words[5]=channel<=14 ? 8 : 16;
        words[11]=uint32_t(signal);
        words[12]=uint32_t(receivedUs);
    }
};
static_assert(sizeof(ActionMetadata)==72);

#ifdef WA_EVENT_PROBE
struct PeerClock {
    static constexpr uint32_t Manager=1,Found=2;
    uint32_t flags=0,raw=0;
    int32_t diff=0;
    uint32_t number=0,start=0,counter=0,down=0;
    uint64_t sync=0;
};

// Number independently and export raw values only. The host matches frames by session, source and time.
struct StampTrace {
    uint32_t posts=0,reads=0,masters=0,overwritten=0;
    struct Post {
        uint64_t at,received,arrived,beforeSync;
        uint32_t session,peer,sample,source,channel,meta,number,start,flags,before;
        uint32_t issued,transmitted,counter,presence,period,down;
    } post[64]{};
    struct Read {
        uint64_t at,sync;
        uint32_t session,peer,flags,raw;
        int32_t diff;
        uint32_t number,start,after,counter,down;
    } read[96]{};
    struct Master {
        uint64_t at;
        uint32_t session,peer,stamp,number,down,selected;
    } master[16]{};
};
static_assert(sizeof(StampTrace)==16+64*96+96*56+16*32);

// Only this state crosses threads. SET 229 may reenter announcement delivery. Exchange scalars under the
// endpoint lock. Stage the target and anonymize with a session-local ID on device publication.
struct MasterTimes {
    struct Entry {
        StampTrace::Master row;
        MacAddress target;
    } entry[16]{};
    unsigned count=0;
    bool awaiting=false;
    void remember(uint64_t now,uint64_t session,const uint8_t *p) {
        auto &v=entry[count++%16];
        v.row={now,uint32_t(session),0,0,p[0]+256u*p[1],p[2]+256u*p[3],0};
        __builtin_memcpy(v.target.bytes,p+38,6);
        __builtin_memcpy(&v.row.stamp,p+20,4);
        awaiting=true;
    }
    void pair(bool selected) {
        if (awaiting && selected) entry[(count-1)%16].row.selected=1;
        awaiting=false;
    }
};

// Retain no system objects. Read back recent senders even before 143.
struct ClockWatch {
    struct Source {
        MacAddress mac{};
        uint32_t id=0,post=0;
        uint64_t at=0;
        PeerClock last{};
    } sources[16]{};
    uint64_t session=0;
    using Getter=void (*)(void *,MacAddress,PeerClock &);
    void enter(uint64_t id) {
        if (session==id) return;
        session=id;
        __builtin_memset(sources,0,sizeof sources);
    }
    void publish(MasterTimes &requests,StampTrace &out) const {
        // Late 134 updates the corresponding published 229 under its original sequence.
        out.masters=requests.count;
        for (unsigned i=0;i<16;++i) {
            auto &v=requests.entry[i];
            if (!v.row.peer && v.row.session==uint32_t(session)) {
                for (const auto &s:sources)
                    if (s.id && s.mac==v.target) { v.row.peer=s.id; break; }
            }
            if (v.row.peer || v.row.session!=uint32_t(session)) v.target={};
            out.master[i]=v.row;
        }
    }
    void record(StampTrace &out,Source &s,const PeerClock &r,uint64_t now,bool immediate) {
        const auto &last=s.last;
        if (!immediate && last.raw==r.raw && last.diff==r.diff && last.sync==r.sync &&
            last.flags==r.flags && last.counter==r.counter && last.down==r.down) return;
        out.read[out.reads++%96]={now,r.sync,uint32_t(session),s.id,r.flags,r.raw,r.diff,r.number,r.start,s.post,r.counter,r.down};
        s.last=r;
    }
    void sample(StampTrace &out,Getter get,void *context,uint64_t now) {
        if (!get) return;
        for (auto &s:sources) {
            if (!s.id || now<s.at || now-s.at>2000000) continue;
            PeerClock r{};
            get(context,s.mac,r);
            record(out,s,r,now,false);
        }
    }
    void submitted(StampTrace &out,const DiscoveryChannel &w,const DiscoveryChannel::Received &v,
                   uint64_t at,const MacAddress &mac,uint32_t meta,const PeerClock &prior,
                   uint64_t done,const PeerClock &after) {
        enter(v.session);
        const auto &a=w.trace.sample[(v.sample-1)%32];
        auto &s=sources[(a.peer-1)%16];
        if (s.id==a.peer) record(out,s,prior,at,false);
        else if (s.id) ++out.overwritten;
        s.mac=mac;
        s.id=a.peer;
        s.at=at;
        uint32_t issued,transmitted;
        __builtin_memcpy(&issued,v.frame+32,4);
        __builtin_memcpy(&transmitted,v.frame+36,4);
        out.post[out.posts++%64]={at,v.moment.us,(uint64_t(a.atHi)<<32)|a.at,prior.sync,uint32_t(session),
            a.peer,v.sample,uint32_t(v.moment.source),v.channel,meta,prior.number,prior.start,prior.flags,
            prior.raw,issued,transmitted,a.counter,a.presence,a.period,a.down};
        s.post=out.posts;
        record(out,s,after,done,true);
    }
};
#endif
}
