#pragma once
#include "bridge/port.hpp"

namespace wa::mt792x {
// Firmware STA_REC and WTBL use eight-bit IDs. Width, rates and keys follow entries. Reserve verified 1/19
// for STA. Direct tests supply virtual entries explicitly. Zero means no independent group table.
struct WcidPair {
    uint8_t unicast,group;
    bool has(unsigned id) const { return id && (id==unicast || id==group); }
};

class WcidMap {
    struct Entry {
        WcidPair pair;
        uint64_t owner;
        unsigned flights;
        uint8_t aggregating=0;
    };
    Entry entries[1+Counters::peers]{};
    static bool supported(Flow f) { return f.valid() && f.path.peer<=Counters::peers; }
public:
    bool assign(Flow f,WcidPair pair) {
        if (!supported(f) || f.path.tid || !pair.unicast || pair.unicast==pair.group ||
            entries[f.path.peer].owner) return false;
        for (const auto &e:entries)
            if (e.owner && (e.pair.has(pair.unicast) || e.pair.has(pair.group))) return false;
        entries[f.path.peer]={pair,f.owner,0};
        return true;
    }
    WcidPair find(Flow f) const {
        if (!supported(f) || entries[f.path.peer].owner!=f.owner) return {};
        return entries[f.path.peer].pair;
    }
    bool matches(Flow f,unsigned id) const { return find(f).has(id); }
    bool aggregate(Flow f) const {
        return find(f).unicast && (entries[f.path.peer].aggregating & (1u<<f.path.tid));
    }
    bool permitAggregate(Flow f,bool on) {
        if (!find(f).unicast) return false;
        auto &mask=entries[f.path.peer].aggregating;
        if (on) mask|=1u<<f.path.tid;
        else mask&=~(1u<<f.path.tid);
        return true;
    }
    bool retain(Flow f,unsigned id) {
        if (!matches(f,id)) return false;
        ++entries[f.path.peer].flights;
        return true;
    }
    bool release(Flow f,unsigned id) {
        if (!matches(f,id) || !entries[f.path.peer].flights) return false;
        --entries[f.path.peer].flights;
        return true;
    }
    bool idle(Flow f) const { return find(f).unicast && !entries[f.path.peer].flights; }
    bool remove(Flow f) {
        if (!idle(f)) return false;
        entries[f.path.peer]={};
        return true;
    }
};
}
