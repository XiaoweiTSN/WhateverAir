#pragma once
#include "bridge/direct_channel.hpp"

namespace wa::tahoe {
// One 25G332 manager writes 143 and consumes 51. Zero version and capabilities in 51. Return only the
// completed operation, destination and two extra bytes. Hold data until successful submission.
class PeerDirectory {
    static constexpr unsigned limit=Counters::peers;
    static constexpr unsigned fenceLimit=16;
    DirectPeer entries[limit]{};
    uint8_t tag[limit][2]{};
    struct Fence {
        MacAddress destination{};
        uint64_t at=0;
    } fences[fenceLimit]{};
    // On eviction from the 16-entry removal table, retain the greatest evicted time as a floor across
    // address rotation.
    uint64_t evictedAt=0;
#ifdef WA_EVENT_PROBE
    uint64_t requestedAt[limit]{};
#endif
    uint64_t issued=0;
    uint64_t fenceFor(MacAddress mac) const {
        for (const auto &f:fences) if (f.at && f.destination==mac) return f.at;
        return evictedAt;
    }
    void noteFence(MacAddress mac,uint64_t stamp) {
        if (!stamp || !mac.valid()) return;
        unsigned pick=fenceLimit;
        for (unsigned i=0;i<fenceLimit;++i) {
            if (fences[i].at && fences[i].destination==mac) {
                if (stamp>fences[i].at) fences[i].at=stamp;
                return;
            }
            if (!fences[i].at) pick=i;
            else if (pick==fenceLimit || (fences[pick].at && fences[i].at<fences[pick].at)) pick=i;
        }
        if (pick<fenceLimit) {
            if (fences[pick].at>evictedAt) evictedAt=fences[pick].at;
            fences[pick]={mac,stamp};
        }
    }
    static uint32_t read(const uint8_t *p) {
        uint32_t v;
        __builtin_memcpy(&v,p,4);
        return v;
    }
public:
    static constexpr unsigned length=464;
    void clear() {
        for (auto &p:entries) p={};
        for (auto &f:fences) f={};
        evictedAt=0;
    }
    const DirectPeer &at(unsigned i) const { return entries[i]; }
    const DirectPeer *find(MacAddress mac) const {
        for (const auto &p:entries) if (p.key && p.destination==mac) return &p;
        return nullptr;
    }
    bool admitted(MacAddress mac) const {
        auto *p=find(mac);
        return p && p->admitted;
    }
#ifdef WA_EVENT_PROBE
    uint64_t requested(unsigned i) const { return requestedAt[i]; }
#endif
    bool submit(const void *data,unsigned n,MacAddress local,uint64_t stamp=0) {
        const auto *p=static_cast<const uint8_t *>(data);
        if (!p || n!=length || read(p)!=1 || !local.valid() || issued==UINT64_MAX) return false;
        const auto op=read(p+4);
        if (op!=0 && op!=6 && op!=2) return false;
        DirectPeer next;
        __builtin_memcpy(next.destination.bytes,p+8,6);
        if (!next.destination.valid() || next.destination==local) return false;
        unsigned slot=limit;
        for (unsigned i=0;i<limit;++i) {
            if (entries[i].destination==next.destination) { slot=i; break; }
            if (slot==limit && !entries[i].key) slot=i;
        }
        if (slot==limit) return false;
        const auto &old=entries[slot];
        // On 25G332 fillInCacheParams sends 6 for cached or pending entries. A repeated 0 before packet
        // pull may replace an entry cleared without 2.
        if (old.removing) return false;
        next.removing=op==2;
        if (!next.removing) {
            next.count=p[0x45];
            if (next.count>sizeof next.slots) return false;
            for (unsigned i=0;i<next.count;++i) {
                auto *entry=p+0x4c+12*i;
                const auto ch=read(entry+4),band=read(entry+8)&0x2018;
                if (!ch || ch==0xff || ch==UINT32_MAX) continue;
                if (read(entry)!=1 || ch>255) return false;
                if (band && band!=(ch<=14 ? 8u : 16u)) continue;
                next.slots[i]=uint8_t(ch);
            }
            // Parse 143 HT (+16, 28 bytes) and VHT (valid at +45, 14 bytes at +46) capabilities.
            wa_wifi_parse_direct_caps(p+16,28,p[45] ? p+46 : nullptr,p[45] ? 14 : 0,&next.caps);
            if (!next.caps.active() && op==6 && old.key && old.caps.active())
                next.caps=old.caps;
        }
        next.key=++issued;
        next.lifetime=old.key && op!=0 ? old.lifetime : next.key;
        // Advance evidence floors only on removal (op 2) or replacement (op 0 over a valid entry). First
        // creation and op 6 preserve the floor. Re-creation after release inherits removal time.
        if (next.removing || (op==0 && old.key)) noteFence(next.destination,stamp);
        next.since=fenceFor(next.destination);
        if (old.key && op==6 && old.since>next.since) next.since=old.since;
        __builtin_memcpy(tag[slot],p+14,2);
#ifdef WA_EVENT_PROBE
        requestedAt[slot]=stamp;
#endif
        entries[slot]=next;
        return true;
    }
    bool event(unsigned i,uint64_t key,uint8_t (&out)[length]) const {
        if (i>=limit || !key || key!=entries[i].key || entries[i].admitted) return false;
        __builtin_memset(out,0,length);
        out[4]=entries[i].removing ? 3 : 1;
        __builtin_memcpy(out+8,entries[i].destination.bytes,6);
        __builtin_memcpy(out+14,tag[i],2);
        return true;
    }
    void posted(unsigned i,uint64_t key) {
        if (i>=limit || !key || key!=entries[i].key) return;
        if (entries[i].removing) entries[i]={};
        else entries[i].admitted=true;
    }
    bool abandon(uint64_t key) {
        for (auto &p:entries) if (key && p.key==key && !p.admitted && !p.removing) {
            p={};
            return true;
        }
        return false;
    }
};

// A buffer has one owner after inputPacket(). Once held by the manager, wait for its delivery or release
// even across disablement, sleep or address changes.
template<class Packet,unsigned N>
class PendingInput {
    Packet *held[N]{};
    bool stale[N]{};
    unsigned used=0;
public:
    bool available() const { return used<N; }
    void invalidate() { for (unsigned i=0;i<N;++i) if (held[i]) stale[i]=true; }
    template<class Finish>
    bool arrive(Packet *p,bool accepted,bool deferred,Finish done) {
        if (!p) return false;
        if (accepted && deferred) {
            for (unsigned i=0;i<N;++i) if (!held[i]) {
                held[i]=p;
                stale[i]=false;
                ++used;
                return true;
            }
            return false;
        }
        done(p,accepted);
        return accepted;
    }
    template<class Finish>
    void complete(Packet **packets,unsigned count,bool accepted,Finish done) {
        if (!packets) return;
        for (unsigned i=0;i<count;++i) {
            auto *p=packets[i];
            if (!p) continue;
            for (unsigned j=0;j<N;++j) if (p==held[j]) {
                held[j]=nullptr;
                --used;
                done(p,accepted && !stale[j]);
                break;
            }
        }
    }
    // Use only after complete manager deregistration.
    template<class Finish>
    void clear(Finish done) {
        for (auto &v:held) if (v) {
            auto *p=v;
            v=nullptr;
            --used;
            done(p,false);
        }
    }
};

// One work loop owns all pointers. The device task sees tokens only. Failed returns retain packets.
// Successful returns can reenter accept but cannot reuse old tokens.
template<class Packet,unsigned N>
class NativeReturns {
    struct Entry {
        Packet *packet;
        uint64_t token;
        bool done,posting,logged;
#ifdef WA_EVENT_PROBE
        bool reported;
#endif
        // On 25G332 PCIe packets carry 0x98 private bytes. Apple writes time and sequence on pull and reads
        // them on completion. Keep token-owned storage separate from native packet objects.
        alignas(8) uint8_t scratch[0x98];
    } entries[N]{};
    uint64_t serial=0;
public:
    bool empty() const {
        for (const auto &e:entries) if (e.packet) return false;
        return true;
    }
    bool available() const {
        for (const auto &e:entries) if (!e.packet) return true;
        return false;
    }
    uint64_t accept(Packet *p) {
        if (p && serial!=UINT64_MAX) for (auto &e:entries) if (!e.packet) {
            e.packet=p;
            e.token=++serial;
            return e.token;
        }
        return 0;
    }
    void withdraw(uint64_t token) {
        for (auto &e:entries) if (e.packet && e.token==token && !e.done) e={};
    }
    template<class Request>
    bool record(uint64_t token,Request request) {
        for (auto &e:entries) if (e.packet && e.token==token && !e.done && !e.logged) {
            e.logged=true;
            if (request(e.packet,e.scratch)) return true;
            if (e.token==token) e.logged=false;
            return false;
        }
        return false;
    }
    Packet *finish(uint64_t token,void **scratch=nullptr) {
        if (scratch) *scratch=nullptr;
        for (auto &e:entries) if (e.packet && e.token==token && !e.done) {
            e.done=true;
            if (scratch && e.logged) *scratch=e.scratch;
            return e.packet;
        }
        return nullptr;
    }
    void cancel() { for (auto &e:entries) if (e.packet) e.done=true; }
#ifdef WA_EVENT_PROBE
    void markReported(uint64_t token) {
        for (auto &e:entries) if (e.packet && e.token==token) { e.reported=true; break; }
    }
    uint64_t postingToken(Packet *p,bool &reported,bool &logged) const {
        for (const auto &e:entries) if (e.packet==p && e.posting) {
            reported=e.reported;
            logged=e.logged;
            return e.token;
        }
        return 0;
    }
#endif
    template<class Post>
    bool drain(Post post) {
        for (auto &e:entries) if (e.packet && e.done && !e.posting) {
            e.posting=true;
            if (!post(e.packet)) { e.posting=false; return false; }
            e={};
        }
        return true;
    }
};
}
