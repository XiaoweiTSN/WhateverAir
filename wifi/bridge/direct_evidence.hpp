#pragma once
#include "discovery.hpp"

namespace wa {
// Export numbers and locally encoded fixed fields only. Never copy whole templates. Submission times mark
// backend entry, not airtime.
struct DirectEvidence {
    uint32_t version=4,generation=0,frames=0,events=0,candidates=0,peak=0,controls=0,lastEntry=0;
    uint64_t sent=0,sentBytes=0,confirmed=0,confirmedBytes=0,
             delivered=0,deliveredBytes=0,posted=0,entryFull=0,retiringFull=0,laneFull=0,
             blockedAt=0,unblocked=0,longestUs=0,blockedUs=0;
    struct Frame {
        uint64_t built,submit,done,operation;
        uint32_t boot,session,plan,schedule,slot,source,serialId,result,bitmap,offset,
                 primary,parent,root,channel,size,revision,headerSize,tags;
        uint8_t header[160],directory[96]; // Type and length for up to 32 template TLVs.
        uint32_t electionLength,roles;
        uint32_t target,legacy; // 0 absent, 1 incomparable, 2 match, 3 conflict.
        uint32_t versionInfo,pathFlags; // Two bytes little-endian or UINT32_MAX when absent.
    } frame[64]{};
    enum Event : uint32_t { Request=1, Queued, Done, Received, Changed, Expired, Reset, Closed,
                            RxOpen, RxClose, RxHold, LocalDrop, RxReleased, Discarded };
    // v3 reset, closed, rxClose and discarded store the successor epoch in retry. Zero means no agreement.
    struct Action {
        uint64_t at,operation,epoch,retry;
        uint32_t boot,peer,tx,tid,dialog,event,state,code;
    } action[128]{};
    struct Candidate {
        uint64_t received,submitted;
        uint32_t boot,session,sample,peer,kind,channel;
        int32_t signal;
        uint32_t accepted,electionLength,roles;
    } candidate[64]{};
    struct Control {
        uint64_t at;
        uint32_t session,id,a,b,c,d;
    } control[64]{};
    // v4 adds announcements withheld during scans. peer reuses anonymous clock IDs. scanOp is zero between
    // slices.
    enum class Reject : uint32_t { Metadata=1, StaleScan, Protected, Inactive, ScanTagged, NoGrant,
                                   Session, Malformed, Address, BatchFull };
    uint64_t afRejects=0;
    struct Rejected {
        uint64_t at,scanOp;
        uint32_t boot,peer;
        uint16_t kind,channel;
        Reject reason;
    } afReject[16]{};

    void ba(uint64_t at,uint64_t op,uint32_t boot,unsigned peer,bool tx,unsigned tid,unsigned dialog,
            uint64_t epoch,Event event,unsigned state,unsigned code=0,uint64_t retry=0) {
        action[events++%128]={at,op,epoch,retry,boot,peer+1,unsigned(tx),tid,dialog,event,state,code};
    }
    // Compare only roles in TLV 24's first node field. Omit addresses, hashes and unverified vendor
    // extensions.
    static void election(const uint8_t *v,unsigned n,const uint8_t *src,const uint8_t *master,
                         uint32_t &length,uint32_t &roles) {
        length=n;
        if (n<6) return;
        roles=unsigned(!__builtin_memcmp(v,src,6)) | unsigned(!__builtin_memcmp(v,master,6))<<1;
    }
    void submitted(const DiscoveryPlan &p,const uint8_t *v,unsigned n,uint32_t boot,uint32_t slot,
                   uint64_t op,unsigned source,uint64_t built,uint64_t submit,uint32_t id,
                   uint32_t parent,uint32_t root,uint32_t revision,uint32_t target=0) {
        const unsigned fixed=96+4u*p.air.timing.count;
        if (fixed>n || fixed>160 || !p.air.timing.count || v[40]!=4 || v[41]!=41+2*p.air.timing.count ||
            v[42]) return;
        const unsigned split=43+v[41];
        const unsigned extra=v[split]==5 ? 24 : 0;
        if (fixed+extra>n || (extra && (v[split+1]!=21 || v[split+2])) ||
            v[split+extra]!=18 || v[split+extra+1]!=9+2*p.air.timing.count) return;
        auto &r=frame[frames++%64];
        r={};
        r.target=target;
        r.legacy=extra ? 1 : 0;
        r.versionInfo=r.pathFlags=UINT32_MAX;
        r.built=built; r.submit=submit; r.operation=op;
        r.boot=boot; r.session=uint32_t(p.session); r.plan=uint32_t(p.generation);
        r.schedule=uint32_t(p.scheduleGeneration); r.slot=slot; r.source=source; r.serialId=id;
        r.bitmap=p.bitmap; r.offset=p.offset; r.primary=p.air.primary;
        r.parent=parent; r.root=root; r.channel=v[43]; r.size=n; r.revision=revision;
        // Copy FC, duration and sequence through the field before the root address, then locally generated
        // fields after it.
        r.headerSize=fixed;
        __builtin_memcpy(r.header,v,4);
        __builtin_memcpy(r.header+22,v+22,42);
        // Preserve the redacted 4/18 layout by skipping TLV 5 with its root address.
        __builtin_memcpy(r.header+70,v+70,split-70);
        __builtin_memcpy(r.header+split,v+split+extra,fixed-split);
        for (unsigned pos=fixed+extra;pos+3<=n;) {
            const unsigned len=v[pos+1]+256u*v[pos+2];
            if (pos+3+len>n) break;
            if (r.tags<32) __builtin_memcpy(r.directory+3*r.tags,v+pos,3);
            ++r.tags;
            if (v[pos]==24) election(v+pos+3,len,v+10,v+64,r.electionLength,r.roles);
            const auto *value=v+pos+3;
            if (v[pos]==24 && len==40 && extra) {
                const auto *old=v+split+3;
                const unsigned hop=(value[17]|value[18]|value[19]) ? 255 : value[16];
                r.legacy=old[3]==hop && !__builtin_memcmp(old+5,value,6) &&
                         !__builtin_memcmp(old+11,value+20,8) ? 2 : 3;
            }
            if (v[pos]==21 && len==2) r.versionInfo=value[0]+256u*value[1];
            if (v[pos]==12 && len>=2) r.pathFlags=value[0]+256u*value[1];
            pos+=3+len;
        }
    }
    void complete(uint32_t id,bool umi,uint64_t stamp,uint32_t result) {
        for (unsigned k=0;k<64 && k<frames;++k) {
            auto &r=frame[(frames-1-k)%64];
            if (r.serialId!=id || (r.source==1)!=umi || r.done) continue;
            r.done=stamp;
            r.result=result+1;
            return;
        }
    }
    void congested(uint64_t now) { if (!blockedAt) blockedAt=now; }
    void released(uint64_t now) {
        if (!blockedAt || now<blockedAt) return;
        const auto elapsed=now-blockedAt;
        blockedUs+=elapsed;
        if (elapsed>longestUs) longestUs=elapsed;
        ++unblocked;
        blockedAt=0;
    }
};
static_assert(sizeof(DirectEvidence::Frame)==384 && sizeof(DirectEvidence::Action)==64 &&
              sizeof(DirectEvidence::Candidate)==56 && sizeof(DirectEvidence::Control)==32 &&
              sizeof(DirectEvidence::Rejected)==32 &&
              sizeof(DirectEvidence)==144+64*384+128*64+64*56+64*32+8+16*32);
}
