#include "frontends/apple/tahoe/projection.hpp"
#include <cassert>
#include <cstring>
#include <vector>

using wa::tahoe::Projection;
using Frame = std::vector<uint8_t>;

static Frame make(unsigned id, const Frame &ssid) {
    Frame out(36, 0);
    out[0] = 0x80;
    memset(out.data() + 4, 255, 6);
    out[10] = out[16] = 2;
    out[15] = out[21] = id;
    out[32] = 100;
    out.push_back(0);
    out.push_back(ssid.size());
    out.insert(out.end(), ssid.begin(), ssid.end());
    out.insert(out.end(), {3, 1, 6});
    return out;
}

static void send(Projection &output, uint8_t tag, Frame frame) {
    output.beacon(tag, frame.data(), frame.size(), 6, -51);
    std::fill(frame.begin(), frame.end(), 0xaa); // Simulate a descriptor that has been returned and overwritten.
}

static void filterCases() {
    Frame req(0x1550);
    auto put = [&](unsigned at, uint32_t v) { memcpy(req.data() + at, &v, 4); };
    WaFilter filter{};
    auto decode = [&] {
        filter = {};
        return wa_tahoe_request(req.data(), req.size(), &filter);
    };
    assert(!decode());
    put(0x40, 1);
    for (unsigned n = 0; n < req.size(); ++n) assert(!wa_tahoe_request(req.data(), n, &filter));
    assert(!wa_tahoe_request(req.data(), req.size() + 1, &filter));
    assert(!wa_tahoe_request(nullptr, req.size(), &filter) && !wa_tahoe_request(req.data(), req.size(), nullptr));
    assert(decode() == 1 && filter.mask == 0x7ff);
    put(0x40, 3);
    assert(decode() == 2);
    put(0x40, 4);
    assert(decode() == 2);
    put(0x40, 2);
    put(0x54, 401);
    assert(!decode());
    put(0x54, 1);
    put(0x58, 1);
    put(0x5c, 6);
    put(0x60, 0x200a);
    assert(decode() == 3);
    put(0x60, 0x10a);
    put(0x54, 400);
    assert(decode() == 1 && filter.mask == 32);
    put(0x54, 1);
    put(0x1c, 3);
    req[0x20] = 0x80;
    req[0x22] = 0xff;
    req[0x14] = 1;
    assert(!decode());
    req[0x14] = 2;
    req[0x19] = 3;
    assert(decode() == 1 && filter.count == 1);
    auto frame = make(3, {0x80, 0, 0xff});
    WaInventory seen{};
    uint8_t slot[0x844]{};
    auto matches = [&](const Frame &f) {
        return wa_tahoe_result(f.data(), f.size(), 6, -45, slot, sizeof slot, &seen, &filter);
    };
    req[0x20] = 0;
    assert(matches(make(4, {0x80, 0, 0xff})) == 1 && matches(make(3, {0, 0, 0xff})) == 1);
    assert(!seen.visible && !seen.bss && matches(frame) == frame.size() - 36 + 0x44);
    assert(seen.visible == 1 && seen.bss == 1);
    put(0x1318, 11);
    assert(!decode());
    put(0x1318, 10);
    for (unsigned i = 0; i < 10; ++i) {
        put(0x131c + 56*i, 1);
        put(0x1320 + 56*i, 1);
        req[0x1324 + 56*i] = i;
    }
    assert(decode() == 1 && filter.count == 11 && matches(make(3,{9})) > 1);
    assert(matches(make(3,{10})) == 1);
    put(0x1320 + 56*9, 33);
    assert(!decode());
    put(0x1320 + 56*9, 0);
    assert(decode() == 1 && matches(make(3,{10})) > 1);
}

int main() {
    filterCases();
    auto raw = make(1, {0xff, 0, 0x7f});
    WaInventory index{};
    uint8_t slot[0x846]{};
    const auto n = raw.size() + 0x44 - 36;
    for (unsigned len = 0; len < n; ++len)
        assert(!wa_tahoe_result(raw.data(), raw.size(), 6, -51, slot + 1, len, &index));
    assert(!wa_tahoe_result(nullptr, raw.size(), 6, -51, slot, 0x844, &index));
    assert(!wa_tahoe_result(raw.data(), raw.size(), 6, -51, nullptr, 0x844, &index));
    assert(!wa_tahoe_result(raw.data(), raw.size(), 6, -51, slot, 0x844, nullptr));
    assert(!wa_tahoe_result(raw.data(), raw.size(), 6, -51, slot, 0x845, &index));
    assert(!wa_tahoe_result(raw.data(), raw.size(), 5, -51, slot, 0x844, &index));
    assert(!wa_tahoe_result(raw.data(), raw.size(), 6, 0, slot, 0x844, &index));
    assert(!index.bss && !index.visible && !index.hiddenFrames);
    memset(slot, 0x5a, sizeof slot);
    assert(wa_tahoe_result(raw.data(), raw.size(), 6, -51, slot + 1, n, &index) == n);
    assert(slot[0] == 0x5a && slot[n + 1] == 0x5a && slot[1 + 0x26] == 3);
    assert(!memcmp(slot + 1 + 0x44, raw.data() + 36, n - 0x44));
    assert(!memcmp(slot + 1 + 0x29, raw.data() + 16, 6));
    assert(!memcmp(slot + 7, raw.data() + 38, 3));
    assert(wa_tahoe_status(0) == 0 && wa_tahoe_status(1) == 0xe00002ebU);
    assert(wa_tahoe_status(2) == 0xe00002bcU && wa_tahoe_status(3) == 0xe00002d6U);

    Projection output;
    send(output, 1, raw);
    send(output, 1, raw);
    send(output, 1, make(2, {0xff, 0, 0x7f}));
    send(output, 1, make(3, {}));
    output.finish(1, false);
    send(output, 2, make(3, {0, 0}));
    send(output, 2, make(3, {0xff}));
    output.finish(2, false);
    output.finish(3, true);
    send(output, 4, make(4, Frame(32, 0x82)));
    auto longest = make(4, Frame(32, 0x82));
    while (36 + 2048 - longest.size() > 257) {
        longest.insert(longest.end(), {221, 255});
        longest.resize(longest.size() + 255);
    }
    longest.insert(longest.end(), {221, static_cast<uint8_t>(36 + 2048 - longest.size() - 2)});
    longest.resize(36 + 2048);
    send(output, 4, longest);
    longest.insert(longest.end(), {2, 0});
    send(output, 4, longest);
    output.finish(4, false);
    const auto result = output.seal();
    assert(result.bss == 4 && result.names == 3 && result.hidden == 2 && !result.limited);
    assert(result.encoded == 8 && result.rescan == 2 && result.oversized == 1 && !result.errors);
    assert(result.complete == 11 && result.cancelled == 4);
    Projection many;
    for (unsigned id = 1; id <= 65; ++id) send(many, 1, make(id, {static_cast<uint8_t>(id)}));
    auto capped = many.seal();
    assert(capped.bss == 64 && capped.names == 64 && capped.limited == 3 && capped.encoded == 65);
    Projection outOfOrder;
    outOfOrder.finish(2, false);
    send(outOfOrder, 3, raw);
    outOfOrder.finish(1, true);
    outOfOrder.finish(1, false);
    send(outOfOrder, 1, raw);
    send(outOfOrder, 2, make(5, Frame(33, 12)));
    auto denied = outOfOrder.seal();
    assert(!denied.bss && !denied.names && !denied.encoded && denied.errors == 5);
}
