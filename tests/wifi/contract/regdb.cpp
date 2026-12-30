#include <initializer_list>
#include "bridge/regdb.hpp"
#include <cassert>
#include <cstdio>

int main(int argc,char **argv) {
    wa::Region map{};
    for (auto name:{"cn","XZ","XB","X3","0A","ZZ"}) {
        const char code[]={name[0],name[1]};
        assert(!wa::lookupRegion(code,map));
    }
    for (int i=1;i<argc;++i) {
        const char code[]={argv[i][0],argv[i][1]};
        assert(wa::lookupRegion(code,map) && map.indoors);
        printf("%s",map.code);
        for (unsigned j=0;j<map.count;++j) {
            const auto &r=map.rules[j];
            printf(" %d %d %d %d %d",r.primary,r.halfDbm,r.active,r.indoor,r.dfs);
        }
        for (unsigned j=0;j<map.wideCount;++j) {
            const auto &c=map.wide[j];
            printf(" %d %d %d %d",c.band,c.primary,c.center,c.widthMHz);
        }
        puts("");
    }
}
