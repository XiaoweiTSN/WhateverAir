// The device model sees only USB requests and an independent raw image. Read sections from upstream without the loader parser.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <fstream>
#include "bt/vendors/mediatek/mt7922.hpp"

using Bytes = std::vector<uint8_t>;
struct Device {
    const Bytes &file;
    unsigned chip = 0x7922, rev = 0, resets = 0, writes = 0, probes = 0, busy = 0;
    unsigned opens = 0, closes = 0, cancelled = 0, failures = 0, reads = 0;
    unsigned section = 0, offset = 0, failAt = 0, fault = 0;
    uint64_t clock = 1;
    bool resident = false, dead = false, pending = false, ready = false, noise = false;
    bool badReset = false, badConfig = false, failOpen = false, stuck = false;
    uint32_t rst = 0x40;
    uint16_t opcode = 0;
    Bytes reply{};
    std::vector<unsigned> sequence{};
    std::vector<unsigned> uhw{};

    uint64_t ms() const { return clock; }
    void delay(unsigned n) { clock += n; }
    bool live() const { return !dead; }
    bool open() { assert(!opens++); return !failOpen; }
    bool configure() { return !badConfig; }
    void publish(const bt::Report &r) {
        assert(opens && !closes && !pending);
        ready = r.loaded;
        if (ready) assert(sequence.size() >= 3 && sequence.back() == 0x1009 && !dead);
    }
    void close() { assert(opens && !pending && !closes++); }
    bool command(uint8_t *p, unsigned n, unsigned timeout) {
        assert(!dead && !closes && !pending && timeout && n == 3u+p[2]);
        opcode = p[0] | p[1]<<8;
        if (opcode != 0xfc6f) {
            assert(n == 3);
            sequence.push_back(opcode);
            return true;
        }
        assert(p[3]==1 && p[5]==n-7 && !p[6] && reply.empty());
        unsigned status = 0;
        if (p[4]==6) {
            assert(section==2 && n==9 && !p[7] && p[8]==1);
        } else {
            assert(p[4]==1 && section<2);
            const unsigned map=96+section*64;
            auto word = [&](unsigned i) {
                unsigned x=0;
                for (int j=3;j>=0;--j) x=x*256+file[map+i+j];
                return x;
            };
            if (!p[7]) {
                ++probes; assert(offset==0);
                assert(n==61 && !p[8] && !memcmp(p+9,&file[map+12],52));
                if (busy) { --busy; status=1; }
                else if (resident) { status=2; ++section; }
            } else {
                unsigned left=word(16)-offset;
                assert(!resident);
                assert(p[7]==(!offset ? 1 : left<=250 ? 3 : 2));
                assert(n-8==(left<250 ? left : 250));
                assert(!memcmp(p+8,&file[word(4)+offset],n-8));
                offset+=n-8;
                ++writes;
                if (offset==word(16)) { offset=0; ++section; }
            }
        }
        reply={0xe4,5,2,p[4],1,0,uint8_t(status)};
        if (fault==4) reply[3]^=1;
        if (fault==5) reply[4]=9;
        if (fault==6 && p[4]==6) reply[6]=1;
        if (fault==7 && p[4]==6) reply={0xe4,7,2,6,3,0,0,4,4};
        return true;
    }
    bool control(unsigned type,unsigned req,unsigned value,unsigned index,uint8_t *p,
                 unsigned n,unsigned &actual,unsigned timeout) {
        assert(!dead && !closes && !pending && timeout);
        uint32_t addr=(value<<16)|index, x=0;
        actual=n;
        if (type==0xc0 && req==1) {
            assert(value==48 && index==0 && n==64 && !reply.empty());
            if (stuck) { actual=0; clock+=timeout; return true; }
            actual=reply.size();
            memcpy(p,reply.data(),actual);
            reply.clear();
            return true;
        }
        assert(n==4);
        if (type==0xc0 && req==0x63) {
            assert(addr==0x70010200 || addr==0x80021004);
            x=addr==0x70010200 ? chip : rev;
        } else if (type==0xde && req==1) {
            assert(addr==0x70002610 || addr==0x70002510);
            x=addr==0x70002610 ? rst : badReset ? 0 : 0x100;
        } else {
            assert(type==0x5e && req==2);
            memcpy(&x,p,4);
            uhw.push_back(addr);
            if (addr==0x74011890) assert(x==0x10001);
            else if (addr==0x74000024) assert(x==255);
            else {
                assert(addr==0x70002610 && (x==0x2060 || x==0x2061));
                rst=x;
                if (x&1) { assert(!resets++); section=offset=0; reply.clear(); }
            }
            return true;
        }
        memcpy(p,&x,4);
        return true;
    }
    bool submit() { assert(!pending && !dead && !closes); pending=true; return true; }
    void cancel() { assert(pending); pending=false; ++cancelled; }
    bool wait(uint8_t *p,unsigned &n,uint64_t until) {
        assert(pending && until>clock);
        ++reads;
        if (failAt==reads) { dead=true; return false; }
        if (failures) { --failures; clock=until; return false; }
        pending=false;
        if (noise) { noise=false; p[0]=0xff; p[1]=0; n=2; return true; }
        n=opcode==0x0c03 ? 6 : opcode==0x1001 ? 14 : 12;
        memset(p,0,n);
        p[0]=14; p[1]=n-2; p[2]=1; p[3]=opcode; p[4]=opcode>>8;
        if (opcode==0x1009 && fault!=1) p[6]=1;
        if (fault==2) p[3]^=1;
        if (fault==3) p[5]=1;
        if (fault==8) --n;
        if (fault==9) dead=true;
        return true;
    }
};

int main(int argc,char **argv) {
    assert(argc==2);
    std::ifstream f(argv[1],std::ios::binary);
    Bytes raw((std::istreambuf_iterator<char>(f)),{});
    assert(!raw.empty());
    auto boot=[&](Device &d) {
        auto r=bt::load(d,raw.data(),raw.size(),nullptr);
        assert(d.opens==1 && d.closes==!d.failOpen && !d.pending && r.loaded==d.ready);
        return r;
    };
    {
        const char *arg = "-wbtoff";
        Device d{raw};
        assert(!bt::load(d,raw.data(),raw.size(),bt::disabled([&](const char *s){
            return !strcmp(s,arg);
        })).loaded && !d.opens);
    }
    assert(!bt::disabled([](const char *){return false;}));
    assert(!bt::disabled([](const char *s){assert(!strcmp(s,"-wbtoff")); return false;}));
    for (auto i : {16,24,32,40,44,100,104,112}) {
        Bytes bad=raw;
        bad[i+3]^=0x80;
        assert((!bt::Image{bad.data(),bad.size()}.valid()));
        Device d{bad};
        assert(!bt::load(d,bad.data(),bad.size(),nullptr).loaded && !d.probes);
    }
    for (size_t n : {size_t(0),size_t(95),size_t(128),raw.size()-1}) {
        assert((!bt::Image{raw.data(),n}.valid()));
        Device d{raw};
        assert(!bt::load(d,raw.data(),n,nullptr).loaded && !d.probes);
    }
    // 0489:E0F2 covers multiple chips. Neither a generic match nor a compatible alias can select the image.
    for (unsigned id : {0x7961,0x7925,0x3568,0xe0f2,0x7922}) {
        Device d{raw}; d.chip=id; d.rev=id==0x7922;
        assert(!boot(d).loaded && !d.probes && !d.resets && d.uhw.empty());
    }
    Device cold{raw}; cold.busy=2; cold.noise=true;
    auto r=boot(cold);
    assert(r.loaded && r.retries==2 && !r.resets && cold.probes==4 && cold.writes);
    const std::vector<unsigned> expected={0xc03,0x1001,0x1009};
    assert(cold.sequence==expected);
    printf("Cold boot: %u blocks, %u busy retries\n",cold.writes,r.retries);
    Device hot{raw}; hot.resident=true; hot.fault=7;
    assert(boot(hot).loaded && !hot.writes && hot.sequence==expected);
    Device stale{raw}; stale.resident=true; stale.failures=1;
    r=boot(stale);
    assert(r.loaded && r.resets==1 && stale.cancelled==1 && stale.probes==4);
    assert((stale.sequence==std::vector<unsigned>{0xc03,0xc03,0x1001,0x1009}));
    assert((stale.uhw==std::vector<unsigned>{0x74011890,0x70002610,0x74011890,
        0x70002610,0x74000024,0x74011890}));
    Device busy{raw}; busy.busy=20;
    assert(boot(busy).loaded && busy.resets==1 && busy.probes==22);
    Device stuck{raw}; stuck.stuck=true;
    assert(!boot(stuck).loaded && stuck.resets==1 && stuck.probes==2);
    Device timeout{raw}; timeout.failures=2;
    assert(!boot(timeout).loaded && timeout.cancelled==2 && timeout.resets==1);
    Device reset{raw}; reset.failures=1; reset.badReset=true;
    assert(!boot(reset).loaded && reset.probes==2);
    for (unsigned i : {1,2,3,4,5,6,8,9}) {
        Device d{raw}; d.resident=true; d.fault=i;
        assert(!boot(d).loaded);
    }
    Device unplug{raw}; unplug.failAt=2;
    assert(!boot(unplug).loaded && unplug.cancelled==1 && !unplug.resets);
    Device again{raw}; assert(boot(again).loaded && again.writes && again.sequence==expected);
    Device config{raw}; config.badConfig=true;
    assert(!boot(config).loaded && !config.probes);
    Device taken{raw}; taken.failOpen=true;
    assert(!boot(taken).loaded && !taken.probes);
    puts("Image, identity, both WMT replies, warm reboot, unplug and handoff passed");
}
