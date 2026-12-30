#include "frontends/apple/tahoe/menu.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace wa::tahoe;
using wa::RadioResult;
struct Mail {
    struct Item {
        unsigned id;
        std::vector<uint8_t> bytes;
    };
    unsigned changes = 0, refuse = 0;
    bool rejectSecond = false;
    std::vector<Item> items;
    bool power() { ++changes; return refuse != 4; }
    bool send(unsigned id, void *p, unsigned length) {
        if (refuse == id || (rejectSecond && id == 201 && items.size() == 1)) return false;
        auto *bytes = static_cast<const uint8_t *>(p);
        items.push_back({id, {bytes, bytes + length}});
        return true;
    }
    void flush(Menu &m) {
        for (const auto &item : items) m.received(item.id, item.bytes.data(), item.bytes.size());
        items.clear();
    }
};

static Admission submit(Menu &m, uint8_t mode = 1) {
    uint8_t req[0x1550]{};
    req[0x40] = mode;
    return m.submit(req, sizeof req);
}

static RadioResult complete(unsigned count) {
    RadioResult r{};
    r.ready = 1;
    r.opened = r.ok = r.sent = r.done = r.off = r.stopped = r.unmapped = r.released = 1;
    r.beacons = count;
    r.channels = 11;
    return r;
}

static RadioResult sample(Menu &m, unsigned count = 1) {
    uint8_t frame[44]{};
    frame[0] = 0x80;
    memset(frame + 4, 255, 6);
    frame[10] = frame[16] = 2;
    frame[32] = 100;
    frame[37] = 3;
    frame[40] = 0xfa;
    frame[41] = 3;
    frame[42] = 1;
    frame[43] = 6;
    for (unsigned i = 0; i < count; ++i) m.batch.beacon(1, frame, sizeof frame, 6, -60);
    m.batch.finish(1, false);
    return complete(count);
}

static void success(Menu &m, unsigned count = 1) {
    Mail mail;
    assert(submit(m) == Admission::Yes && m.claim() && !m.claim());
    assert(submit(m) == Admission::Busy);
    m.dispatch(mail);
    assert(mail.items.empty());
    auto result = sample(m, count);
    assert(m.batch.count + m.batch.duplicates + m.batch.omitted == count);
    m.returned(result, true);
    m.dispatch(mail);
    m.dispatch(mail);
    const auto cancellations = m.trace.cancellations;
    assert(m.abort() && m.trace.cancellations == cancellations && submit(m) == Admission::Busy);
    m.dispatch(mail);
    assert(mail.items.size() == m.batch.count + 1);
    assert(mail.items.back().id == 237 && mail.items.back().bytes == std::vector<uint8_t>(4));
    mail.flush(m);
    assert(!m.trace.phase && !m.trace.halted && !m.batch.count);
    assert(!m.batch.used && !m.batch.duplicates);
    for (auto byte : m.batch.bytes) assert(!byte);
    for (auto &item : m.batch.messages) assert(!item.offset && !item.size);
}

static void interruptedScan() {
    using wa::ScanIssue;
    for (unsigned when = 0; when < 4; ++when) {
        Menu w;
        auto &t = w.trace;
        t.paired = 1;
        success(w);
        Mail mail;
        assert(submit(w) == Admission::Yes && w.claim());
        auto r = sample(w);
        r.ok = r.off = r.done = r.channels = 0;
        r.issue = ScanIssue::Timeout;
        if (when == 1) assert(w.abort());
        w.returned(r, true);
        if (when == 2) assert(w.abort());
        w.dispatch(mail);
        if (when == 3) assert(w.abort());
        w.dispatch(mail);
        const bool cancel = when == 1 || when == 2;
        assert(mail.items.size() == 1 && mail.items.front().id == 237);
        assert(t.status == (cancel ? 0xe00002ebU : 0xe00002d6U));
        assert(submit(w) == Admission::Busy);
        mail.flush(w);
        assert(!t.phase && !t.halted && !t.afterError && t.completed == 1 && t.posted == 1);
        assert(t.scanErrors == !cancel && t.cancellations == cancel && t.clean == 2);
        success(w, 0);
        assert(!t.afterError && !t.afterCancel && !t.issue);
        success(w);
        assert(t.afterError == !cancel && t.afterCancel == cancel && t.clean == 4);
    }
    // A scan timeout cannot mask cleanup failure or inconsistent backend state.
    for (unsigned fault = 0; fault < 6; ++fault) {
        Menu w;
        w.trace.paired = 1;
        assert(submit(w) == Admission::Yes && w.claim());
        auto r = sample(w);
        r.issue = ScanIssue::Timeout;
        r.ok = 0;
        if (fault == 0) r.rollback = 1;
        if (fault == 1) r.isolated = 1;
        if (fault == 2) r.stopped = 0;
        if (fault == 3) r.unmapped = 0;
        if (fault == 4) r.released = 0;
        if (fault == 5) r.ok = 1;
        w.returned(r, true);
        assert(w.trace.halted && w.trace.failed && !w.trace.clean && submit(w) == Admission::Unavailable);
    }
}

static void denseScan() {
    Menu m;
    Mail mail;
    auto &t = m.trace;
    t.paired = 1;
    auto add = [&](unsigned id, uint8_t name, unsigned extra = 0) {
        std::vector<uint8_t> frame(39 + extra);
        frame[0] = 0x80;
        frame[10] = frame[16] = 2;
        frame[20] = id >> 8;
        frame[21] = id;
        frame[32] = 100;
        frame[37] = 1;
        frame[38] = name;
        for (size_t pos = 39; pos < frame.size();) {
            auto n = frame.size() - pos;
            if (n > 257) n = 257;
            assert(n >= 2);
            frame[pos] = 221;
            frame[pos + 1] = n - 2;
            pos += n;
        }
        m.batch.beacon(1, frame.data(), frame.size(), 6, -52);
    };
    auto finish = [&](unsigned frames) {
        m.batch.finish(1, false);
        m.returned(complete(frames), true);
        m.dispatch(mail);
        assert(mail.items.size() == t.encoded + 1 && mail.items.back().id == 237);
        mail.flush(m);
        assert(!t.errors && !t.halted && !t.phase && t.delivered == t.terminals);
    };
    assert(submit(m) == Admission::Yes && m.claim());
    for (unsigned i = 0; i < 100; ++i) add(1, 0);
    add(1, 1);
    add(2, 1);
    for (unsigned i = 3; i <= 100; ++i) add(i, i, i);
    finish(200);
    assert(t.duplicates == 99 && t.encoded == 101 && t.received == 101 && !t.omitted);
    assert(t.hidden == 100 && t.bss == 64 && t.names == 64 && t.limited == 3);
    // Fill the queue with long messages, leaving room for one short message. Restart immediately after full release.
    assert(submit(m) == Admission::Yes && m.claim());
    for (unsigned i = 1; i <= 25; ++i) add(i, i, 2045);
    add(26, 26);
    finish(26);
    assert(t.encoded == 25 && t.omitted == 1 && !t.limited && !t.duplicates);
    assert(submit(m) == Admission::Yes && m.claim());
    for (unsigned i = 0; i < 4096; ++i) add(i, 1);
    finish(4096);
    assert(t.encoded == Batch::storage / 72 && t.encoded + t.omitted == 4096);
    assert(t.bss == 64 && t.names == 1 && t.limited == 1);
    // The second enqueue fails. Return the first message, then report failure exactly once.
    const auto before = t.completed, posted = t.posted;
    assert(submit(m) == Admission::Yes && m.claim());
    add(1, 1);
    add(2, 2);
    add(3, 3);
    m.batch.finish(1, false);
    m.returned(complete(3), true);
    mail.rejectSecond = true;
    m.dispatch(mail);
    assert(mail.items.size() == 2 && mail.items.front().id == 201 && mail.items.back().id == 237);
    assert(t.status == 0xe00002bc && t.posted == posted + 1 && submit(m) == Admission::Busy);
    mail.flush(m);
    assert(!t.phase && !t.halted && t.completed == before && t.scanErrors == 1);
    assert(t.received == t.posted && t.terminals == t.delivered);
    success(m);
    assert(t.afterError == 1);
    m.received(237, nullptr, 0);
    assert(t.unrelated == 1 && !t.halted);
    mail.refuse = 4;
    m.power(false);
    m.dispatch(mail);
    m.power(true);
    m.dispatch(mail);
    assert(t.powerErrors == 2 && !t.halted);
    success(m);
}

int main() {
    interruptedScan();
    denseScan();
    Menu m;
    auto &t = m.trace;
    assert(submit(m) == Admission::Unavailable);
    t.paired = 1;
    assert(submit(m, 3) == Admission::Refused && t.refused && !t.cached);
    assert(submit(m, 4) == Admission::Refused && !t.cached);
    assert(submit(m, 0) == Admission::Bad && !t.phase);
    success(m, 0);
    success(m, 1);
    success(m, 27);
    assert(t.completed == 3 && t.visible == 2 && t.posted == 2 && t.received == 2);
    assert(t.duplicates == 26 && !t.omitted);
    // Cancel before, during and after device work. Exercise both notification and hardware cleanup finishing first.
    for (auto off : {false,true}) for (unsigned when = 0; when < 3; ++when)
    for (auto earlyMail : {false,true}) {
        Menu w;
        w.trace.paired = 1;
        Mail mail;
        assert(submit(w) == Admission::Yes);
        if (when) assert(w.claim());
        auto r = when ? sample(w) : RadioResult{};
        if (when == 2) w.returned(r, true);
        if (off) w.power(false);
        assert(w.abort() && w.abort() && w.trace.cancellations == 1);
        w.dispatch(mail);
        assert(mail.items.size() == 1 && mail.items[0].id == 237 && w.abort());
        assert(mail.items[0].bytes == std::vector<uint8_t>({0xeb,2,0,0xe0}));
        if (earlyMail) {
            mail.flush(w);
            assert(!w.abort());
        }
        if (off) {
            assert(submit(w) == Admission::Unavailable && mail.changes == 1);
            w.power(true);
            w.dispatch(mail);
            assert(mail.changes == 2);
        }
        if (when < 2) {
            assert(submit(w) == Admission::Busy && w.batch.plan.cancelled());
            if (!when) assert(w.claim());
            w.returned(r, when != 0);
        }
        if (!earlyMail) {
            assert(submit(w) == Admission::Busy);
            mail.flush(w);
        }
        assert(!w.trace.phase && !w.trace.failed && !w.trace.posted && !w.trace.halted);
        success(w);
        assert(w.trace.afterCancel == 1 && w.trace.afterOn == off);
    }
    for (unsigned fault = 0; fault < 11; ++fault) {
        Menu w;
        w.trace.paired = 1;
        Mail mail;
        assert(submit(w) == Admission::Yes && w.claim());
        auto r = sample(w);
        switch (fault) {
            case 0: r.unmapped = 0; break;
            case 1: r.isolated = 1; break;
            case 2: r.rollback = 1; break;
            case 3: r.channels = 10; break;
            case 4: r.beacons = 2; break;
            case 5: w.batch.finish(1, false); break;
            case 6: mail.refuse = 201; break;
            case 7: mail.refuse = 237; break;
            case 8: w.close(); break;
        }
        w.returned(r, true);
        w.dispatch(mail);
        if (fault < 7) assert(mail.items.size() == 1 && mail.items[0].id == 237 && mail.items[0].bytes[0]);
        if (fault == 9) mail.items[1].bytes.pop_back();
        if (fault == 10) mail.items.front().bytes.back() ^= 1;
        mail.flush(w);
        if (fault == 6) {
            assert(w.trace.scanErrors == 1 && !w.trace.halted && w.trace.status == 0xe00002bc);
            success(w);
            assert(w.trace.afterError == 1 && w.trace.completed == 1);
            continue;
        }
        assert(w.trace.halted && !w.trace.completed && submit(w) == Admission::Unavailable);
    }
    // Replay background scans that exhausted the old quota. Pass 32 before toggling power, then continue without relying on the toggle.
    while (t.completed < 32) success(m);
    success(m);
    assert(t.completed == 33 && t.clean == 33);
    for (unsigned cycle = 1; cycle <= 2; ++cycle) {
        m.power(false);
        assert(submit(m) == Admission::Unavailable);
        m.power(true);
        assert(!t.afterOn && t.on == cycle);
        success(m, 0);
        assert(!t.afterOn);
        success(m);
        assert(t.afterOn == 1);
    }
    // A queued message can complete across a power cycle without establishing success for a new scan.
    Mail old;
    assert(submit(m) == Admission::Yes && m.claim());
    m.returned(sample(m), true);
    m.dispatch(old);
    m.power(false);
    m.power(true);
    old.flush(m);
    assert(!t.afterOn && !t.phase);
    for (unsigned i = 0; i < 1024; ++i) success(m);
    assert(t.afterOn == 1024 && t.completed == t.clean && t.completed == t.accepted);
    assert(t.posted == t.received && t.terminals == t.delivered && !t.errors);
    // An old completion returned after wake cannot replace the first actual post-wake request.
    Mail delayed;
    assert(submit(m) == Admission::Yes && m.claim());
    m.returned(sample(m), true);
    m.dispatch(delayed);
    m.sleepChanged(1);
    assert(submit(m) == Admission::Unavailable);
    m.sleepChanged(2);
    delayed.flush(m);
    assert(!t.phase && !t.afterWake);
    success(m);
    assert(t.afterWake == 1);
    puts("Menu scans passed directed filtering, reordered cancellation and cleanup, power cycling, fault isolation and repeated requests");
}
