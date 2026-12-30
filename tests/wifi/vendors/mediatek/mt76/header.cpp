// Compare real command headers and simulate fixed-length ROM replies.
#include "vendors/mediatek/mt792x/boot_wire.hpp"
#include "vendors/mediatek/mt792x/runtime_wire.hpp"
#include "vendors/mediatek/mt792x/abi/scan_session.h"
#include "vendors/mediatek/mt792x/abi/mt7922.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

using namespace wa::mt792x::rom;
static void session() {
    alignas(8) unsigned char storage[512];
    assert(!wa_scan_step(nullptr, sizeof storage, 0, 0));
    assert(!wa_scan_step(storage, 1, 0, 0));
    assert(!wa_scan_step(storage + 1, sizeof storage - 1, 0, 0));
    wa::ScanSession core;
    assert(!core.begin(0) && !core.begin(2) && !core.accepts(1) && !core.release(1));
    for (uint8_t tag = 1; tag <= 4; ++tag) {
        assert(core.begin(tag) && core.accepts(tag) && !core.release(tag));
        assert(!core.begin(tag) && !core.accepts(tag - 1) && !core.complete(tag - 1));
        assert(!core.cancel(tag + 1) && !core.release(tag + 1));
        if (tag < 4) assert(core.blocked(tag + 1));
        assert(tag == 3 ? core.cancel(tag) : core.complete(tag));
        assert(!core.accepts(tag) && !core.complete(tag) && !core.cancel(tag));
        if (tag < 4) assert(core.blocked(tag + 1));
        assert(core.release(tag) && !core.release(tag) && !core.accepts(tag));
    }
    assert(!core.begin(5));
    wa::ScanSession stopped;
    assert(stopped.begin(1));
    stopped.stop();
    assert(!stopped.accepts(1) && !stopped.begin(2) && !stopped.complete(1));
}

int main() {
    session();
    constexpr unsigned ids[] = {1,2,5,7,16,16,0x8a};
    unsigned cases = 0;
    uint8_t out[maxCommand + 1];
    for (unsigned i=0; i<7; ++i) {
        const Request cmd{static_cast<Command>(ids[i]), {
            i == 3 ? 0u : (i == 4 ? 1u : (i == 5 ? 0u : 0x01020304u)),0x0201feff,0x80000009}};
        assert(!encode(cmd,0,out,maxCommand) && !encode(cmd,16,out,maxCommand));
        for (unsigned n=1; n<=15; ++n) {
            memset(out,0xcc,sizeof(out));
            const auto size = encode(cmd,n,out,maxCommand);
            assert(size >= 64 && size <= maxCommand && out[size]==0xcc);
            uint8_t expected[maxCommand];
            assert(fread(expected,1,size,stdin)==size && !memcmp(out,expected,size));
            for (unsigned len=0;len<size;++len) assert(!encode(cmd,n,out,len));
            ++cases;
        }
    }
    assert(cases==105);
    using wa::mt792x::runtime::Op;
    uint8_t packet[1251], header[64];
    for (unsigned i = 0; i <= static_cast<unsigned>(Op::Rescan); ++i) {
        const auto op = static_cast<Op>(i);
        assert(!encode(op, 0, packet, sizeof(packet)) && !encode(op, 16, packet, sizeof(packet)));
        for (unsigned n = 1; n <= 15; ++n) {
            memset(packet, 0xcc, sizeof(packet));
            const auto bytes = encode(op, n, packet, sizeof(packet));
            assert(bytes >= 64 && bytes <= 1250 && packet[bytes] == 0xcc);
            assert(fread(header,1,64,stdin)==64 && !memcmp(packet,header,64));
            assert(!encode(op, n, packet, bytes-1));
            const bool checked = op == Op::Domain || op == Op::Listen || op == Op::Cancel ||
                op == Op::Repeat || op == Op::BriefLow || op == Op::BriefHigh || op == Op::Rescan;
            if (op == Op::Cancel) assert(bytes == 68 && !memcmp(packet + 64, "\3\0\0\0", 4));
            assert(passiveRequest(op, n, packet, bytes) == checked);
            if (scanning(op)) {
                for (auto other : {Op::Listen, Op::Repeat, Op::BriefLow, Op::BriefHigh, Op::Rescan})
                    assert(passiveRequest(other, n, packet, bytes) == (op == other));
            }
            if (checked && n == 1) {
                assert(!passiveRequest(op, 1, nullptr, bytes));
                assert(!passiveRequest(op, 2, packet, bytes));
                assert(!passiveRequest(op, 1, packet, bytes + 1));
                for (unsigned at = 0; at < bytes; ++at) {
                    assert(!passiveRequest(op, 1, packet, at));
                    for (unsigned bit = 1; bit <= 128; bit <<= 1) {
                        packet[at] ^= bit;
                        assert(!passiveRequest(op, 1, packet, bytes));
                        packet[at] ^= bit;
                    }
                }
            }
            ++cases;
        }
    }
    // Check every nonempty channel set from DMA data. Only list and count may differ from the template.
    for (unsigned mask = 1; mask <= 0x7ff; ++mask) {
        const auto n = encode(Op::Listen, 1, packet, sizeof packet, mask);
        assert(n == 1250 && passiveRequest(Op::Listen, 1, packet, n, mask));
        assert(!passiveRequest(Op::Listen, 1, packet, n, mask ^ (mask == 1 ? 2 : 1)));
        assert(packet[66] == 0 && packet[69] == 0 && packet[222] == 4);
        unsigned at = 0;
        for (unsigned ch = 1; ch <= 11; ++ch)
            if (mask & (1u << (ch - 1))) {
                assert(packet[224 + 2 * at] == 1 && packet[225 + 2 * at] == ch);
                ++at;
            }
        assert(packet[223] == at);
        if (mask == 0x421) {
            for (unsigned i = 0; i < n; ++i) {
                for (unsigned bit = 1; bit <= 128; bit <<= 1) {
                    packet[i] ^= bit;
                    assert(!passiveRequest(Op::Listen, 1, packet, n, mask));
                    packet[i] ^= bit;
                }
            }
        }
        const auto cancel = encode(Op::Cancel, 2, packet, sizeof packet, mask);
        assert(cancel == 68 && packet[64] == 1 && passiveRequest(Op::Cancel, 2, packet, cancel, mask));
        assert(!passiveRequest(Op::Cancel, 2, packet, cancel));
    }
    assert(!encode(Op::Listen, 1, packet, sizeof packet, 0x800));
    assert(!encode(Op::Domain, 1, packet, sizeof packet, 1));
    // commands.c covers the passive request. Check the other six configuration commands here.
    for (const auto op : {Op::Calibration, Op::Awake, Op::MacOn, Op::Domain, Op::RxPath, Op::MacOff}) {
        uint8_t reference[328]{};
        const auto bytes = encode(op, 1, packet, sizeof(packet));
        assert(bytes > 64 && bytes - 64 <= sizeof(reference));
        assert(fread(reference, 1, bytes - 64, stdin) == bytes - 64);
        if (op == Op::Domain) {
            // Only 2.4 GHz channels 1–11 are listed. Restrict the wider upstream default to 20 MHz for this test.
            assert(reference[4] == 0 && reference[5] == 3 && reference[6] == 3);
            reference[4] = 1;
            reference[5] = reference[6] = 0;
            // Emit an independent domain table for the builder to verify against the linked module.
            assert(bytes == 164 && fwrite(reference, 1, 100, stdout) == 100);
        }
        assert(!memcmp(packet + 64, reference, bytes - 64));
    }
    assert(getchar()==EOF && cases==285);
    Reply r{};
    uint8_t data[36] = {36,0,0,0x38};
    data[24]=12; data[28]=4; data[29]=1; data[32]=2;
    auto match=[&](unsigned size){ return decode(data,size,Command::Semaphore,1,r); };
    for (unsigned len=0;len<sizeof(data);++len) assert(match(len)==Match::Invalid);
    assert(match(36)==Match::Reply && r.status==2);
    data[2]=1; assert(match(36)==Match::Other); data[2]=0;
    data[28]=1; assert(match(36)==Match::Other); data[28]=4;
    data[29]=2; assert(match(36)==Match::Other); data[29]=1;
    data[24]=13; assert(match(36)==Match::Invalid); data[24]=8;
    assert(match(36)==Match::Invalid);
    assert(!fflush(stdout));
    fprintf(stderr, "Matched %u Linux command headers and 6 runtime configurations. Only domain bandwidth narrowed. Truncated and out-of-order replies rejected\n",cases);
}
