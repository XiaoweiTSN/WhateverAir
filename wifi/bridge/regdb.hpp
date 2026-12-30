#pragma once
#include "region.hpp"

namespace wa {
namespace regdb {
struct ProfileRow {
    uint16_t rules[38];
    uint32_t wide2g;
    uint64_t wide5g;
};
struct Country { char code[3]; uint8_t profile; };
#include "regdb.inc"
static_assert(sizeof channels==sizeof(ProfileRow::rules)/sizeof(uint16_t));
}

// Accept canonical two-byte database keys only. Leave the caller's table unchanged on a miss.
inline constexpr bool lookupRegion(const char (&code)[2],Region &out) {
    for (const auto &entry:regdb::countries) {
        if (entry.code[0]!=code[0] || entry.code[1]!=code[1]) continue;
        const auto &row=regdb::profiles[entry.profile];
        // Traverse just the two valid prefixes to avoid a temporary Region on the kernel stack.
        out.count=out.wideCount=0;
        out.code[2]=0;
        out.code[0]=code[0];
        out.code[1]=code[1];
        out.indoors=true;
        for (unsigned i=0;i<sizeof regdb::channels;++i) {
            const unsigned v=row.rules[i];
            if (v) out.rules[out.count++]={regdb::channels[i],uint8_t(v),bool(v&256),bool(v&512),bool(v&1024)};
        }
        auto expand=[&](const auto &specs,uint64_t mask) {
            for (auto ch:specs) {
                if (mask&1) out.wide[out.wideCount++]=ch;
                mask>>=1;
            }
        };
        expand(regdb::wide2,row.wide2g);
        expand(regdb::wide5,row.wide5g);
        return true;
    }
    return false;
}
}
