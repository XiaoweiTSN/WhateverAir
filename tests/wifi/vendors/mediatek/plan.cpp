#include "vendors/mediatek/mt792x/plan.hpp"
#include "frontends/apple/tahoe/abi/scan_plan.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace wa;
using namespace wa::mt792x;
using wa::tahoe::wa_scan_plan;
static constexpr Region china =
#include "region_CN.inc"
;
static constexpr Region world =
#include "region_00.inc"
;

static void compare(bool supplements);

int main() {
    for (unsigned a=0;a<=2;++a) for (unsigned b=0;b<=2;++b)
        assert(bool(wa_scan_supersedes(a,b))==(a==1 && b==0));
    uint8_t out[1400]{}, wire[0x1550]{};
    assert(domain(china, out, sizeof out) == 12 + 8 * china.count);
    assert(out[0] == 'C' && out[1] == 'N' && out[8] == 13 && out[9] == 13 && !out[10]);
    assert(out[4] == (china.maxWidth(2) >= 40 ? 0 : 1));
    assert(out[5] == (china.maxWidth(5) >= 80 ? 2 : china.maxWidth(5) >= 40 ? 0 : 1));
    assert(domain(world, out, sizeof out) == 12 + 8 * world.count);
    assert(out[4] == 1 && out[5] == 1);
    assert(china.permits(36) && china.permits(161) && !china.permits(56) && !china.permits(100));
    assert(!world.permits(36) && world.permits(6) && !world.permits(13));
    const unsigned expectedPower = powerCount(china);
    assert(expectedPower == (china.wideCount ? 32u : china.count));
    unsigned index = 0, total = 0;
    bool saw[256]{};
    uint8_t prevLow = 0, prevHigh = 0;
    while (index < expectedPower) {
        unsigned n = powerTable(china,index,out,sizeof out);
        assert(out[4] && out[4] <= 8 && n == 44u + out[4]*162u);
        assert(bool(out[6]) == (index == expectedPower));
        for (unsigned j=0; j<out[4]; ++j) {
            auto *row = out+44+j*162;
            const auto ch = row[0];
            assert(ch && !saw[ch] && row[1] <= 34);
            saw[ch] = true;
            assert(out[5] == (ch <= 14 ? 1 : 2));
            if (ch <= 14) { assert(ch > prevLow); prevLow = ch; }
            else { assert(ch > prevHigh); prevHigh = ch; }
            ++total;
        }
    }
    assert(total == expectedPower);
    for (unsigned i=0; i<china.count; ++i) assert(saw[china.rules[i].primary]);
    const uint8_t centers[] = {38, 42, 46, 151, 155, 159};
    for (uint8_t center : centers) assert(saw[center] == (china.wideCount != 0));
    const uint8_t dfsCenters[] = {54, 58, 62};
    for (uint8_t dfsCenter : dfsCenters) assert(!saw[dfsCenter]);
    // Wide-channel center power must equal the lowest constituent subchannel limit.
    {
        Region mixed = china;
        if (mixed.wideCount) {
            for (unsigned i=0; i<mixed.count; ++i)
                if (mixed.rules[i].primary == 157) mixed.rules[i].halfDbm = 26;
            PowerEntry entries[96]{};
            const auto n = powerEntries(mixed, entries);
            bool checked155 = false, checked159 = false;
            for (unsigned i=0; i<n; ++i) {
                if (entries[i].channel == 155) { assert(entries[i].halfDbm == 26); checked155 = true; }
                if (entries[i].channel == 159) { assert(entries[i].halfDbm == 26); checked159 = true; }
                if (entries[i].channel == 151) assert(entries[i].halfDbm == 34);
            }
            assert(checked155 && checked159);
        }
    }
    ScanPlan p{};
    wire[0x40] = 1;
    wire[4]=1;
    wire[8]=40;
    wire[0x44]=6;
    wire[0x45]=1;
    wire[0x48]=20;
    wire[0x4c]=110;
    wire[0x50]=45;
    wire[0x1318] = 10;
    for (unsigned i = 0; i < 10; ++i) {
        auto *e = wire + 0x131c + i * 56;
        e[0] = 1; e[4] = i != 0; e[8] = i;
    }
    // Raw mode 2 is passive. Other modes allow probes subject to regional rules.
    wa::tahoe::ScanAttributes native{};
    assert(!wa_scan_plan(wire,sizeof wire,&p,nullptr));
    for (uint8_t mode=0;mode<=5;++mode) {
        wire[0x40]=mode;
        const bool accepted=wa_scan_plan(wire,sizeof wire,&p,&native);
        assert(accepted==(mode>=1 && mode<=4));
        if (!accepted) { assert(!p.select(china)); continue; }
        assert(native.mode==mode && native.privateScan && native.flags==0x106);
        assert(p.probes()==(mode!=2) && p.select(china));
        assert(p.channels[36]==(mode==2 ? 1 : 2) && p.channels[52]<=1);
    }
    wire[0x40]=1;
    assert(wa_scan_plan(wire,sizeof wire,&p,&native) && p.count == 9 && p.wildcard);
    assert(native.privateScan && native.flags==0x106 && p.awayMs==40 && p.activeMs==20 &&
           p.passiveMs==110 && p.restMs==45 && !p.deadlineUs);
    assert(p.select(china));
    Segment s{};
    for (unsigned i = 0; i < 5; ++i) {
        assert(scanBody(china,p,i,127,out,sizeof out,s) == 1186);
        assert(out[0] == 127 && s.last == (i == 4));
        assert(s.names == (i == 0 || i == 4 ? 0 : i == 3 ? 1 : 4));
        assert(s.count == (i == 4 ? 4 : 22));
    }
    assert(!scanBody(china,p,5,0,out,sizeof out,s));
    // Wildcard plus nine names requires four active rounds alongside four passive entries. Cursor 22 completes round one only.
    assert(remainingScanUs(p,22,80000,40000)==70*80000+69*40000);
    assert(remainingScanUs(p,91,80000,40000)==80000);
    assert(remainingScanUs(p,92,80000,40000)==UINT64_MAX);
    assert(remainingScanUs(p,87,0,0)==20000+4*110000+5*scanDrainUs);
    auto defaults=p;
    defaults.activeMs=defaults.passiveMs=0;
    assert(remainingScanUs(defaults,87,0,0)==5*(scanChannelUs+scanDrainUs));
    p.probeAddress[0]=3;
    assert(!scanBody(china,p,0,1,out,sizeof out,s));
    p.probeAddress[0]=2;
    p.probe.used=601;
    assert(!scanBody(china,p,0,1,out,sizeof out,s));
    assert(scanBody(china,p,4,1,out,sizeof out,s)==1186 && !out[2] && out[6]==32 &&
           !out[224] && !out[225] && !out[1116]);
    p.probe.used=0;
    p.probeAddress[0]=0;
    p.channels[52] = 2;
    assert(!scanBody(china,p,0,1,out,sizeof out,s));
    for (unsigned i = 0; i < sizeof wire; ++i) assert(!wa_scan_plan(wire,i,&p,&native));
    // 25G332 AutoJoin active scans mark only band and 20 MHz (0x0a/0x12) in explicit lists, omitting 0x80.
    {
        uint8_t autoWire[0x1550]{};
        autoWire[0x40] = 1;
        autoWire[4] = 1;
        const struct { uint8_t ch; uint16_t flags; } list[] = {
            {1, 0x0a}, {6, 0x10a}, {36, 0x12}, {52, 0x12}, {149, 0x112}, {161, 0x12},
        };
        autoWire[0x54] = sizeof list / sizeof list[0];
        for (unsigned i = 0; i < autoWire[0x54]; ++i) {
            auto *e = autoWire + 0x58 + i * 12;
            e[0] = 1;
            e[4] = list[i].ch;
            e[8] = uint8_t(list[i].flags);
            e[9] = uint8_t(list[i].flags >> 8);
        }
        ScanPlan ap{};
        assert(wa_scan_plan(autoWire, sizeof autoWire, &ap, &native) && ap.select(china));
        assert(ap.channels[1] == 2 && ap.channels[36] == 2 && ap.channels[161] == 2);
        assert(ap.channels[6] == 1 && ap.channels[52] == 1 && ap.channels[149] == 1);
        assert(scanBody(china, ap, 0, 7, out, sizeof out, s) == 1186 &&
               s.mode == 2 && s.count == 3 && !s.last && out[2] == 1 && out[5] == 2);
        assert(scanBody(china, ap, 1, 8, out, sizeof out, s) == 1186 &&
               s.mode == 1 && s.count == 3 && s.last && out[2] == 0 && out[5] == 0);
        // The same explicit list stays entirely passive in passive mode.
        autoWire[0x40] = 2;
        assert(wa_scan_plan(autoWire, sizeof autoWire, &ap, &native) && ap.select(china));
        for (const auto &item : list) assert(ap.channels[item.ch] == 1);
        assert(scanBody(china, ap, 0, 9, out, sizeof out, s) == 1186 &&
               s.mode == 1 && s.count == 6 && s.last && out[2] == 0 && out[5] == 0);
    }
    wire[0x54] = 1;
    assert(wa_scan_plan(wire,sizeof wire,&p,&native) && !p.select(china));
    compare(false);
    compare(true);
    assert(fgetc(stdin)==EOF && !ferror(stdin));
    puts("Verified 150 basic and 150 extended scan encodings, regional intersection, active batching, passive channels and power tables");
}

static void compare(bool supplements) {
    // Compare bytes to unmodified upstream scans. Model 64 consecutive device IDs for layout only.
    Region synthetic{};
    ScanPlan p{};
    Segment s{};
    uint8_t out[1400]{};
    synthetic.count = 64;
    for (unsigned i=0; i<64; ++i) synthetic.rules[i] = {uint8_t(i+1),1,true,false,false};
    unsigned counter = 0;
    for (unsigned pass=0; pass<5; ++pass) for (unsigned mode=0; mode<=5; ++mode) {
        const unsigned counts[] = {1,2,32,33,64};
        for (auto n : counts) {
            p = {};
            p.method = mode ? ScanMethod::Active : ScanMethod::Passive;
            for (unsigned i=1; i<=n; ++i) p.channels[i] = mode ? 2 : 1;
            if (pass%2) p.bssid[0]=2, p.bssid[5]=1;
            p.count = mode ? mode-1 : 0;
            if (supplements && mode && pass>=2) {
                const uint8_t ie[]={221,5,0x12,0x34,0x56,1,2};
                memcpy(p.probe.data,ie,sizeof ie);
                p.probe.used=pass==2 ? sizeof ie : 600;
                p.probe.data[599]=0xab;
            }
            if (supplements && mode && pass>=3) {
                p.probeAddress[0]=2;
                memset(p.probeAddress+1,0xaa,5);
            }
            for (unsigned i=0; i<p.count; ++i) {
                p.targets[i][0]=i==3 ? 32 : i+1;
                memset(p.targets[i]+1,0xf0+i,p.targets[i][0]);
            }
            uint8_t ref[1190];
            assert(fread(ref,1,sizeof ref,stdin)==sizeof ref);
            assert(scanBody(synthetic,p,0,++counter&127,out,sizeof out,s)==1186);
            assert(ref[1] == 3 && out[1] == 0);
            ref[1]=0;
            assert(!memcmp(ref,out,1186));
        }
    }
    assert(counter==150);
}
