#include "vendors/mediatek/mt792x/qos.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace wa;
int main() {
    for (unsigned i=0;i<16;++i) {
        uint8_t reference[44], actual[44];
        memset(actual,0xcc,sizeof actual);
        assert(fread(reference,1,sizeof reference,stdin)==sizeof reference);
        Wmm w{};
        w.active=1;
        w.ac[unsigned(Ac::BestEffort)]={15,511,uint16_t(i*257+2),4,0};
        w.ac[unsigned(Ac::Background)]={31,1023,uint16_t(i*257+3),5,0};
        w.ac[unsigned(Ac::Video)]={7,255,uint16_t(i*257+1),3,0};
        w.ac[unsigned(Ac::Voice)]={3,127,uint16_t(i*257),2,0};
        assert(mt792x::encodeEdca(w,actual) && !memcmp(actual,reference,sizeof actual));
        w.ac[3].cwMin=0;
        assert(!mt792x::encodeEdca(w,actual));
    }
    assert(getchar()==EOF);
    puts("Four WMM classes matched Linux queue mapping and MCU commands byte for byte");
}
