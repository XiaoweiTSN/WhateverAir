// Module B host tests cover rules, APFS pages, per-device HCI filtering, concurrency and Tahoe rule integrity.
#include <cstdio>
#include "../../common/patch.hpp"
#include "bt/vendors/mediatek/patch/esco_msbc.hpp"
#include "bt/vendors/mediatek/patch/hci_filter.hpp"
#include "bt/vendors/mediatek/patch/mt7922_tahoe.hpp"
// The two 25G332 boots differed at the first capability query. USB SRS identification came too late.
static void testEarlyBluetooth() {
    using namespace mt7922;
    for (const auto &r : kTahoeRules) {
        if (r.bit != bit::kEarlySrsProfile && r.bit != bit::kEarlyUsbTransport) continue;
        const bool usb = r.bit == bit::kEarlyUsbTransport;
        const size_t at = usb ? 0x873 : 0x52d;
        const size_t witness = usb ? 0x969 : 0xa30;
        uint8_t page[4096]{};
        embedRule(page, at, r);
        assert(!matchesAny(page, sizeof page, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd));
        assert(r.witnessLength && r.witnessLength <= sizeof page - witness);
        memcpy(page + witness, r.witness, r.witnessLength);
        auto apply = [&] {
            return applyRules(page, sizeof page, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd);
        };
        page[usb ? 0x96c : 0xa44] ^= 1;
        assert(!apply());
        page[usb ? 0x96c : 0xa44] ^= 1;
        assert(apply() == (1u << r.bit));
        auto destination = [&](size_t next) {
            int32_t rel;
            memcpy(&rel, page + next - 4, sizeof rel);
            return uint32_t(next) + uint32_t(rel);
        };
        if (usb) {
            // Write zero to the original transport variable and return through the native epilogue.
            assert(page[0x87b] == 0x31 && page[0x87c] == 0xc0);
            assert(page[0x87d] == 0x89 && page[0x87e] == 0x05);
            assert(destination(0x883) == destination(0x970));
            assert(page[0x883] == 0xe9 && destination(0x888) == 0x986);
        } else {
            assert(page[0x535] == 0xe9 && destination(0x53a) == 0xa30);
            uint32_t chip;
            memcpy(&chip, page + 0xa44, sizeof chip);
            assert(page[0xa43] == 0xbe && chip == 0x1388);
            assert(page[0xa54] == 0xe9 && destination(0xa59) == 0x542);
        }
        assert(!apply());
        fillPage(page, 4);
        embedRule(page, sizeof page - r.length, r);
        assert(!apply());
    }
}

static void testRulesAndTableIntegrity() {
    // Validate nonempty Tahoe rules, unique bits, lengths and expected mask.
    uint32_t seenBits = 0;
    for (size_t i = 0; i < mt7922::kTahoeRuleCount; ++i) {
        const auto &r = mt7922::kTahoeRules[i];
        assert(r.bit < 32 && !(seenBits & (1u << r.bit)));
        seenBits |= (1u << r.bit);
        assert(r.name && r.find && r.replace && r.length > 0 && r.length <= 4096);
    }
    assert(expectedMask(mt7922::kTahoeRules, mt7922::kTahoeRuleCount) == 0xfdffu);

    // Multiple rules share a page as EnhancedConnections and EnhancedConnectionsV2 do on bluetoothd page 1040.
    uint8_t page[4096], orig[4096];
    fillPage(page, 1);
    const auto &r3 = mt7922::kTahoeRules[3];
    const auto &r4 = mt7922::kTahoeRules[4];
    embedRule(page, 0x448, r3);
    embedRule(page, 0x6bf, r4);
    memcpy(orig, page, 4096);
    uint32_t hit = applyRules(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount,
                              Binary::Bluetoothd);
    assert(hit == ((1u << r3.bit) | (1u << r4.bit)));
    assertRuleApplied(page, orig, 0x448, r3);
    assertRuleApplied(page, orig, 0x6bf, r4);

    // Preserve wildcard bytes such as RIP-relative offsets.
    fillPage(page, 2);
    const auto &r7 = mt7922::kTahoeRules[7];  // FindTransportUsbSrs
    embedRule(page, 0x100, r7, 0xab);
    memcpy(orig, page, 4096);
    hit = applyRules(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount,
                     Binary::Bluetoothd);
    assert(hit == (1u << r7.bit));
    assertRuleApplied(page, orig, 0x100, r7);
    assert(page[0x100 + 8] == 0xab && page[0x100 + 29] == 0x90 && page[0x100 + 3] == 0x0b);

    // Reject truncated cross-page patterns. Accept matches at offset zero and exactly at the page end.
    fillPage(page, 3);
    const auto &r0 = mt7922::kTahoeRules[0];  // BlueTool, 51 bytes
    memcpy(page + 4096 - r0.length + 1, r0.find, r0.length - 1);
    assert(!matchesAny(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount, Binary::BlueTool));
    embedRule(page, 4096 - r0.length, r0);
    assert(matchesAny(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount, Binary::BlueTool));
    // A BlueTool rule must never match Bluetoothd.
    assert(!matchesAny(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount, Binary::Bluetoothd));

    // Check SRS rules together, including disabled WBS VSC, SWB and UWBS, and Alt 4 selection.
    fillPage(page, 4);
    const auto &r8 = mt7922::kTahoeRules[8];    // BTDeviceDestroy
    const auto &r10 = mt7922::kTahoeRules[9];  // SrsDisableWbsVsc
    const auto &r11 = mt7922::kTahoeRules[10];  // SrsDisableSwbLc3
    const auto &r12 = mt7922::kTahoeRules[11];  // SrsDisableUwbs shares a page with r11.
    const auto &r13 = mt7922::kTahoeRules[12];  // SrsScoAlt4
    embedRule(page, 0x200, r8, 0x33);
    embedRule(page, 0x500, r10);
    embedRule(page, 0x560, r11);
    embedRule(page, 0x600, r12);
    embedRule(page, 0x700, r13);
    memcpy(orig, page, 4096);
    const uint32_t srsExpect = (1u << r8.bit) | (1u << r10.bit) | (1u << r11.bit) |
                               (1u << r12.bit) | (1u << r13.bit);
    assert(applyRules(page, 4096, mt7922::kTahoeRules, mt7922::kTahoeRuleCount, Binary::Bluetoothd) == srsExpect);
    assertRuleApplied(page, orig, 0x500, r10);
    assertRuleApplied(page, orig, 0x560, r11);
    assertRuleApplied(page, orig, 0x600, r12);
    assertRuleApplied(page, orig, 0x700, r13);
    const uint32_t native[] = {0x13d33568,0x0e8d7922,0x0489e0d8,0x0489e0f1,0x0489e0f2,0x0489e0f6};
    for (auto id : native) {
        assert(mt7922::isKnownMtkUsbId(id>>16,id&0xffff));
        assert(!mt7922::shouldRemapBam(id>>16,id&0xffff));
    }
    assert(sizeof(mt7922::kNativeBamIds) == sizeof(mt7922::UsbId)*6);
    assert(sizeof(mt7922::kNonBamMt7922Ids) == sizeof(mt7922::UsbId)*27);
    for (auto id : mt7922::kNonBamMt7922Ids) {
        assert(mt7922::isKnownMtkUsbId(id.vid,id.pid));
        assert(mt7922::shouldRemapBam(id.vid,id.pid));
    }
    assert(mt7922::shouldRemapBam(0x0e8d,0x223c));
    assert(!mt7922::isKnownMtkUsbId(0x046d, 0xc52b));  // Non-MediaTek peripheral
}

static void testHciFilterPerDevice() {
    HciFilter<2> f;
    const uintptr_t devA = 0x1000, devB = 0x2000, devC = 0x3000;

    // 1. Inject fallback 0x2005 only on the first 0x200B that lacks it.
    const uint8_t scanParam[10] = {0x0b, 0x20, 0x07, 0, 0, 0, 0, 0, 0, 0};
    auto p = f.inspect(devA, scanParam, sizeof(scanParam));
    assert(p.count == 1 && p.before[0].length == 9);
    assert(p.before[0].bytes[0] == 0x05 && p.before[0].bytes[1] == 0x20);
    assert(f.inspect(devA, scanParam, sizeof(scanParam)).count == 0);

    // 2. Initializing devA leaves devB alone. If devB sends 0x2005 first, 0x2041 preserves it.
    const uint8_t setRand[9] = {0x05, 0x20, 0x06, 1, 2, 3, 4, 5, 6};
    const uint8_t extScan[9] = {0x41, 0x20, 0x06, 1, 0, 1, 0, 0, 0};
    assert(f.inspect(devB, setRand, sizeof(setRand)).count == 0);
    assert(f.inspect(devB, extScan, sizeof(extScan)).count == 0);

    // 3. Tahoe sent 0x2035 before 0x2036 for three handles. Replay cached addresses exactly before 0x2039.
    uint8_t setAdvAddr[10] = {0x35, 0x20, 0x07, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    for (uint8_t h = 0; h < 3; ++h) {
        setAdvAddr[3] = h;
        setAdvAddr[4] = static_cast<uint8_t>(0x10 + h);
        assert(f.inspect(devA, setAdvAddr, sizeof(setAdvAddr)).count == 0);
    }
    uint8_t extAdvParams[28] = {};
    extAdvParams[0] = 0x36; extAdvParams[1] = 0x20; extAdvParams[2] = 25;
    extAdvParams[13] = 1;  // ownAddrType = random (data[10] == buf[13])
    for (uint8_t h = 0; h < 3; ++h) {
        extAdvParams[3] = h;
        assert(f.inspect(devA, extAdvParams, sizeof(extAdvParams)).count == 0);
    }
    // Handle 3 lacks 0x2035 and uses the fallback. Public handle 4 (ownAddrType=0) skips replay.
    extAdvParams[3] = 3; extAdvParams[13] = 3;
    assert(f.inspect(devA, extAdvParams, sizeof(extAdvParams)).count == 0);
    extAdvParams[3] = 4; extAdvParams[13] = 0;
    assert(f.inspect(devA, extAdvParams, sizeof(extAdvParams)).count == 0);

    // 0x2039 enables handles 0, 1, 3 and 4.
    const uint8_t extAdvEnable[3 + 2 + 4 * 4] = {
        0x39, 0x20, 18, 1, 4,
        0, 0, 0, 0,
        1, 0, 0, 0,
        3, 0, 0, 0,
        4, 0, 0, 0
    };
    p = f.inspect(devA, extAdvEnable, sizeof(extAdvEnable));
    assert(p.count == 3);
    assert(p.before[0].length == 10 && p.before[0].bytes[3] == 0 && p.before[0].bytes[4] == 0x10);
    assert(p.before[1].length == 10 && p.before[1].bytes[3] == 1 && p.before[1].bytes[4] == 0x11);
    assert(p.before[2].length == 10 && p.before[2].bytes[3] == 3 && p.before[2].bytes[9] == (0xc0 | 3));
    // Re-enabling that batch must not repeat the commands.
    assert(f.inspect(devA, extAdvEnable, sizeof(extAdvEnable)).count == 0);

    // 4. When 0x2036 precedes 0x2035, set addrSent=true and skip replay at 0x2039.
    extAdvParams[3] = 5; extAdvParams[13] = 1;
    assert(f.inspect(devA, extAdvParams, sizeof(extAdvParams)).count == 0);
    setAdvAddr[3] = 5;
    assert(f.inspect(devA, setAdvAddr, sizeof(setAdvAddr)).count == 0);
    const uint8_t en5[9] = {0x39, 0x20, 6, 1, 1, 5, 0, 0, 0};
    assert(f.inspect(devA, en5, sizeof(en5)).count == 0);

    // 5. 0x203C removes one handle, 0x203D removes all and 0x0C03 resets state but retains hasLastAddr.
    const uint8_t rm0[4] = {0x3c, 0x20, 1, 0};
    assert(f.inspect(devA, rm0, sizeof(rm0)).count == 0);
    extAdvParams[3] = 0; extAdvParams[13] = 1;
    f.inspect(devA, extAdvParams, sizeof(extAdvParams));
    const uint8_t en0[9] = {0x39, 0x20, 6, 1, 1, 0, 0, 0, 0};
    p = f.inspect(devA, en0, sizeof(en0));
    assert(p.count == 1 && p.before[0].bytes[4] == 0x10);

    const uint8_t resetCmd[3] = {0x03, 0x0c, 0};
    assert(f.inspect(devA, resetCmd, sizeof(resetCmd)).count == 0);
    // Resetting devA requires another 0x2005 for devA only.
    assert(f.inspect(devB, extScan, sizeof(extScan)).count == 0);
    assert(f.inspect(devA, scanParam, sizeof(scanParam)).count == 1);

    // 6. Check short packet bounds, forgetDevice and LRU eviction.
    const uint8_t shortEn[5] = {0x39, 0x20, 10, 1, 5};
    assert(f.inspect(devA, shortEn, sizeof(shortEn)).count == 0);
    const uint8_t tiny[2] = {0x03, 0x0c};
    assert(f.inspect(devA, tiny, sizeof(tiny)).count == 0);

    // devC evicts older devB. forgetDevice frees the slot.
    assert(f.activeDeviceCount() == 2);
    assert(f.inspect(devC, scanParam, sizeof(scanParam)).count == 1);
    assert(f.activeDeviceCount() == 2);
    f.forgetDevice(devA);
    assert(f.activeDeviceCount() == 1);
    assert(f.inspect(devA, scanParam, sizeof(scanParam)).count == 1);
}

static void testEscoMsbcFilter() {
    EscoMsbcFilter f;
    // 25G332 bluetoothd sends 20-byte 0x0428 for mSBC (codec 2) with 8000/8000, maxLat=12, Voice=0x0063, retx=2, pkt=0x0380.
    const uint8_t cmd0428[20] = {
        0x28, 0x04, 0x11, 0x33, 0x00,
        0x40, 0x1f, 0x00, 0x00, 0x40, 0x1f, 0x00, 0x00,
        0x0c, 0x00, 0x63, 0x00, 0x02, 0x80, 0x03
    };
    uint8_t out[EscoMsbcFilter::kEnhancedSetupLen]{};

    // 1. Pass CVSD (airMode=2, Voice=0x0060) through unchanged.
    uint8_t cvsd[20];
    memcpy(cvsd, cmd0428, 20);
    cvsd[15] = 0x60;
    assert(!f.buildEnhancedSetup(cvsd, 20, 1000, out));
    assert(!f.isArmed() && f.stats().skipped == 1 && f.stats().sent == 0);

    // 2. Convert transparent 0x0428 to exactly 62 bytes of 0x043D (60-byte mSBC, HCI 16 kHz 16-bit linear PCM at 32000 B/s).
    assert(f.buildEnhancedSetup(cmd0428, 20, 1000000ULL, out));
    assert(f.isArmed() && f.stats().sent == 1);
    assert(out[0] == 0x3d && out[1] == 0x04 && out[2] == 59);
    const uint8_t *p = out + 3;
    assert(p[0] == 0x33 && p[1] == 0x00);                             // handle
    assert(p[2] == 0x40 && p[3] == 0x1f && p[6] == 0x40 && p[7] == 0x1f); // tx/rx bw 8000
    assert(p[10] == 0x05 && p[15] == 0x05);                           // tx/rx coding = mSBC
    assert(p[20] == 60 && p[21] == 0 && p[22] == 60 && p[23] == 0);   // 60 B frame size
    assert(p[24] == 0x00 && p[25] == 0x7d && p[26] == 0 && p[27] == 0); // in bw 32000
    assert(p[28] == 0x00 && p[29] == 0x7d && p[30] == 0 && p[31] == 0); // out bw 32000
    assert(p[32] == 0x04 && p[37] == 0x04);                           // Linear PCM
    assert(p[42] == 16 && p[44] == 16 && p[46] == 2 && p[47] == 2);   // 16-bit 2's complement
    assert(p[50] == 0 && p[51] == 0 && p[52] == 1 && p[53] == 1);     // HCI path, unit 1
    assert(p[54] == 0x0c && p[55] == 0x00);                           // max latency 12
    assert(p[56] == 0x80 && p[57] == 0x03 && p[58] == 0x02);          // pktType 0x0380, retx 2

    // 3. Leave ACL lookalikes unchanged when length differs from 2 + ev[1].
    const uint8_t fakeAcl[10] = {0x0f, 0x04, 0x00, 0x01, 0x3d, 0x04, 0, 0, 0, 0};
    assert(!f.inspectEvent(fakeAcl, 10, 10, 1100000ULL).apply);
    assert(f.isArmed());

    // 4. Map 0x0F Command Status (status=0) back to 0x0428 and stay armed for 0x2C.
    const uint8_t evt0f[6] = {0x0f, 0x04, 0x00, 0x01, 0x3d, 0x04};
    auto p0f = f.inspectEvent(evt0f, 6, 6, 1200000ULL);
    assert(p0f.apply && p0f.offset == 4 && p0f.value == 0x28);
    assert(f.isArmed() && f.stats().renamed == 1 && f.stats().lastStatus == 0);

    // 5. Translate 0x2C airMode 5 (mSBC) to 3, disarm and record RX/TX lengths.
    const uint8_t evt2c[19] = {
        0x2c, 0x11, 0x00, 0x00, 0x0e, 1, 2, 3, 4, 5, 6,
        0x02, 0x0c, 0x04, 0x3c, 0x00, 0x3c, 0x00, 0x05
    };
    auto p2c = f.inspectEvent(evt2c, 19, 19, 1300000ULL);
    assert(p2c.apply && p2c.offset == 18 && p2c.value == 0x03);
    assert(!f.isArmed() && f.stats().airFixed == 1 && f.stats().lastComplete == 0);
    assert(f.stats().lastRxLen == 60 && f.stats().lastTxLen == 60 && f.stats().lastAirMode == 5);

    // 6. Allow retries on 0x0A Max SCO, disarm after 5 s and fall back permanently on 0x12.
    assert(f.buildEnhancedSetup(cmd0428, 20, 2000000ULL, out));
    const uint8_t evtBusy[6] = {0x0f, 0x04, 0x0a, 0x01, 0x3d, 0x04};
    auto pb = f.inspectEvent(evtBusy, 6, 6, 2100000ULL);
    assert(pb.apply && pb.offset == 4 && pb.value == 0x28);
    assert(!f.isArmed() && !f.stats().rejected && f.stats().busy == 1);

    assert(f.buildEnhancedSetup(cmd0428, 20, 3000000ULL, out));
    assert(!f.inspectEvent(evt0f, 6, 6, 3000000ULL + EscoMsbcFilter::kArmTimeoutNs + 1).apply);
    assert(!f.isArmed());

    assert(f.buildEnhancedSetup(cmd0428, 20, 9000000ULL, out));
    f.cancelPending();
    assert(!f.isArmed() && f.stats().sent == 3);

    assert(f.buildEnhancedSetup(cmd0428, 20, 10000000ULL, out));
    const uint8_t evtRej[6] = {0x0e, 0x04, 0x01, 0x3d, 0x04, 0x12};
    auto pr = f.inspectEvent(evtRej, 6, 6, 10100000ULL);
    assert(pr.apply && pr.offset == 3 && pr.value == 0x28);
    assert(f.stats().rejected && !f.isArmed());
    assert(!f.buildEnhancedSetup(cmd0428, 20, 11000000ULL, out));
    assert(f.stats().fallback == 1);
}

int main() {
    testRulesAndTableIntegrity();
    testEarlyBluetooth();
    const auto &rules = mt7922::kTahoeRules;
    assert(rules[1].bit == mt7922::bit::kDisableExtScans);
    assert(rules[2].bit == mt7922::bit::kDisableScanEnhancements);
    assert(rules[3].bit == mt7922::bit::kDisableEnhancedConnections);
    testPageStoreAndCleanGuard(rules, mt7922::kTahoeRuleCount, rules[1], rules[2], rules[3], rules[5]);
    testHciFilterPerDevice();
    testEscoMsbcFilter();
    HciFilter<4> filter;
    std::mutex hciMu;
    testConcurrencyTsan(rules, mt7922::kTahoeRuleCount, rules[1], [&](int t) {
        const uintptr_t devKey = 0x5000u + static_cast<uintptr_t>(t);
        const uint8_t scan[10] = {0x0b, 0x20, 0x07};
        const uint8_t rst[3] = {0x03, 0x0c, 0};
        for (int iter = 0; iter < 50; ++iter) {
            std::lock_guard<std::mutex> lk(hciMu);
            filter.inspect(devKey, rst, sizeof(rst));
            auto plan = filter.inspect(devKey, scan, sizeof(scan));
            assert(plan.count == 1);
        }
    });
    assert(filter.stats().randomAddrInjected == 200);
    puts("Module B passed rule, APFS clean-page, revalidation, overflow, per-device HCI, 0x043D mSBC and concurrency checks");
    return 0;
}
