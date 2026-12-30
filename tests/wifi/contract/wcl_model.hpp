#pragma once
#include <algorithm>

namespace {
// WCLNetManager reads 434 on association or resume, then uses deltas between replies to derive two independent states.
struct TrafficModel {
    struct Report { uint64_t tx,rx,allTx,allRx,direct,nan,ns; };
    static_assert(sizeof(Report)==56);
    Report last;
    bool realtime=false,idle=false;
    explicit TrafficModel(Report initial) : last(initial) {}
    // Use consecutive successful samples from one object. The caller supplies the first. A generation change requires a new baseline.
    // The return value only tells whether to send 436 now. Failed queries never change state.
    bool read(Report next,bool accepted=true) {
        if (!accepted) return false;
        const auto previous=realtime;
        assert(next.ns>=last.ns && next.tx>=last.tx && next.rx>=last.rx &&
               next.allTx>=last.allTx && next.allRx>=last.allRx &&
               next.direct>=last.direct && next.nan>=last.nan);
        const auto seconds=uint32_t((next.ns-last.ns)/1000000000);
        const uint64_t stream=(next.tx-last.tx)+(next.rx-last.rx)+
                              (next.direct-last.direct)+(next.nan-last.nan);
        const uint64_t ordinary=(next.allTx-last.allTx)+(next.allRx-last.allRx);
        if (!realtime && stream>2u*seconds) realtime=true;
        else if (!stream) realtime=false;
        if (ordinary) idle=false;
        else if (seconds>=4) idle=true;
        last=next;
        return previous!=realtime;
    }
};

// Use only GET 12 replies and mail. Time is in monotonic microseconds from the simulated system.
struct WclModel {
    // Time the upper-layer WCL request with its original channel count, before driver deduplication.
    static unsigned waitSeconds(bool direct,unsigned channels,unsigned dwellMs,bool six) {
        return ((direct && (!channels || channels>=21) && dwellMs>=100) ? 60 : 20)+(six ? 10 : 0);
    }
    uint8_t caps[21]{};
    // IO80211 passes zero-based indices of set bits in GET 12 to airportd. Only bit 47 creates the region manager.
    bool hostLocale() const { return caps[47/8] & (1u<<(47%8)); }

    // Replay the 25G332 802.11d path with no higher-priority source and the device still in its default domain.
    const char *localeFromScan(const char *device, std::initializer_list<const char *> reports) const {
        if (!hostLocale() || memcmp(device,"XZ",2) || reports.size()<3) return nullptr;
        unsigned highest=1;
        const char *choice=nullptr;
        for (auto *code:reports) {
            unsigned votes=0;
            for (auto *other:reports) if (!memcmp(code,other,2)) ++votes;
            if (votes>highest) { highest=votes; choice=code; }
            else if (votes==highest && choice && memcmp(choice,code,2)) choice=nullptr;
        }
        return choice;
    }
    // Model only the ordinary single-AP path on 25G332 with roaming profiles, hotspot and IBSS disabled.
    Bytes singleApRequest(MacAddress current,bool latency) const {
        if (!(caps[3]&0x20) || !current.valid() || latency) return {};
        for (const auto &s:neighbours) {
            if (memcmp(current.bytes,s.row.data()+0x29,6) || s.row[0x27]>14) continue;
            Bytes req(188);
            memset(req.data()+100,0xff,6);
            req[144]=1;
            return req;
        }
        return {};
    }
    // This path has no delayed unlock timer. Only a change in combined state or forced WCL synchronization notifies the driver.
    unsigned sources=0, lockCommands=0;
    template<class F> void lockRoam(unsigned mask,bool on,F deliver,bool force=false) {
        const bool prior=sources!=0;
        if (on) sources|=mask;
        else sources&=~mask;
        if (prior==bool(sources) && !force) return;
        const uint8_t locked=sources!=0;
        ++lockCommands;
        deliver(locked);
    }
    bool saved=false,awaitCompletion=false;
    void reassocResult(IOReturn result,bool allowRetry) {
        saved=result==kIOReturnBusy && allowRetry;
        awaitCompletion=result==kIOReturnSuccess;
    }
    struct Sample {
        Bytes row;
        uint64_t seen=0,signalTime=0;
        int32_t rssi=0;
        bool onChannel=false;
    };
    std::vector<Sample> neighbours;
    Sample *find(const Bytes &shown) {
        for (auto &s:neighbours) {
            if (s.row[0x26]==shown[0x26] && !memcmp(&s.row[6],&shown[6],shown[0x26]) &&
                !memcmp(&s.row[0x29],&shown[0x29],6)) return &s;
        }
        return nullptr;
    }
    void beacon(const Bytes &row,uint64_t now) {
        assert(row.size()>=0x44 && row[0x26]<=32);
        auto *p=find(row);
        if (!p) { neighbours.emplace_back(); p=&neighbours.back(); }
        assert(now>=p->seen);
        p->row=row;
        p->seen=now;
        if (!(row[0x41]&0x40)) return;
        const bool on=row[0x40]&0x40;
        int32_t value;
        memcpy(&value,&row[0x30],4);
        if (!(row[0x40]&1) && p->rssi &&
            (!value || (p->onChannel && !on && (now-p->signalTime)/1000000<11))) return;
        p->onChannel=on;
        p->rssi=value;
        p->signalTime=now;
    }
    void reap(uint64_t now,MacAddress current) {
        neighbours.erase(std::remove_if(neighbours.begin(),neighbours.end(),[&](const Sample &s) {
            return memcmp(&s.row[0x29],current.bytes,6) && now>=s.seen && (now-s.seen)/1000000>30;
        }),neighbours.end());
    }
    // Construct only the verified 441 branch. Without LPSC, make no assumptions about the upper-layer fallback.
    bool makeScan(apple80211ScanRequest &out,std::initializer_list<uint8_t> channels,
                  unsigned kind,bool linked) const {
        if ((kind==7 || kind==8) ? !(caps[11]&1) : (kind!=1 && kind!=2)) return false;
        out={};
        auto *p=out.data;
        p[4]=1;
        p[8]=110;
        p[0x40]=uint8_t(kind>=7 ? kind-4 : kind);
        p[0x48]=linked ? 20 : 40;
        p[0x4c]=110;
        p[0x50]=45;
        assert(channels.size()<=255);
        p[0x54]=uint8_t(channels.size());
        unsigned i=0;
        for (const auto ch:channels) {
            auto *entry=p+0x58+12*i++;
            entry[0]=1;
            entry[4]=ch;
            entry[8]=ch<=14 ? 0x8a : 0x92;
        }
        return true;
    }
};
}
