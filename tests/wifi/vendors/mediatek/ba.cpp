#include "vendors/mediatek/mt792x/ba.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
using namespace wa;
int main() {
    const uint8_t ap[]={2,4,6,8,10,12};
    for (unsigned i=0;i<64;++i) {
        uint8_t reference[40], wt[28], sta[12];
        memset(wt,0xcc,sizeof wt);
        memset(sta,0xcc,sizeof sta);
        assert(fread(reference,1,40,stdin)==40);
        Agreement a{{9,{Interface::Station,0,uint8_t(i&7)}},1,uint16_t(4095-i*29),uint8_t(64-i),bool(i&16)};
        assert(mt792x::encodeBa(a,i&8,ap,wt,sta));
        assert(!memcmp(reference,wt,28) && !memcmp(reference+28,sta,12));
        a.width=65;
        assert(!mt792x::encodeBa(a,true,ap,wt,sta));
        a.width=1;
        a.flow.path.tid=8;
        assert(!mt792x::encodeBa(a,true,ap,wt,sta));
    }
    assert(getchar()==EOF);
    puts("64 sets of two-stage TX/RX BA setup and teardown commands matched Linux byte for byte");
}
