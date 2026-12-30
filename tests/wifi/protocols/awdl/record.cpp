// Compare complete and segmented reads field by field at input boundaries and against public samples.
#include "bridge/awdl.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>

using Bytes = std::vector<uint8_t>;
struct Parts {
    Bytes first, second;
    size_t unreadable = SIZE_MAX;
    mutable unsigned reads = 0;
};

extern "C" uint32_t at(const void *context, size_t i) {
    auto &p = *static_cast<const Parts *>(context);
    assert(i < p.first.size() + p.second.size());
    assert(++p.reads <= 5);
    if (i == p.unreadable)
        return UINT32_MAX;
    return i < p.first.size() ? p.first[i] : p.second[i - p.first.size()];
}

static void put16(uint8_t *p, size_t n) {
    p[0] = uint8_t(n);
    p[1] = uint8_t(n >> 8);
}

static size_t cases, valid, splits;

static WaRecord check(const uint8_t *p, size_t n, bool ok) {
    auto r = wa_awdl_record(p, n);
    assert(r.valid == ok && r.reserved[0] == 0 && r.reserved[1] == 0);
    if (ok) {
        assert(n >= 7 && r.data_offset <= n && r.owner_len + 7 == r.data_offset);
        assert(r.data_offset + r.data_len == n && r.kind == p[r.owner_len + 2]);
        assert(size_t(p[0] | (p[1] << 8)) == r.owner_len + 1);
        const auto *size = p + r.data_offset - 4;
        assert(size_t(size[0] | (size[1] << 8)) == r.data_len);
        ++valid;
    } else {
        const WaRecord blank{};
        assert(std::memcmp(&r, &blank, sizeof(r)) == 0);
    }
    ++cases;
    return r;
}

static void boundary() {
    for (unsigned a = 0; a <= 64; ++a) {
        for (unsigned b = 0; b <= 64; ++b) {
            uint8_t p[72]{};
            put16(p, a);
            put16(p + 2 + a, b);
            if (a)
                p[a + 1] = uint8_t(31 * a + b);
            for (unsigned n = 0; n <= 64; ++n)
                check(p, n, a && a + b + 6 == n);
        }
    }

    for (size_t a : {1, 2, 63, 64, 255, 256, 65534, 65535}) {
        for (size_t b : {0, 1, 255, 256, 65534, 65535}) {
            size_t n = a + b + 6;
            Bytes p(n + 1, 0xa7);
            put16(p.data(), a);
            put16(p.data() + a + 2, b);
            check(p.data(), n - 1, false);
            auto r = check(p.data(), n, true);
            assert(r.owner_len == a - 1 && r.data_len == b && r.kind == 0xa7);
            check(p.data(), n + 1, false);
        }
    }
}

static void sample(const Bytes &p, bool ok) {
    // Split two separate allocations at every offset, including empty segments and all truncation lengths.
    for (size_t n = 0; n <= p.size(); ++n) {
        auto expected = check(p.data(), n, ok && n == p.size());
        for (size_t i = 0; i <= n; ++i) {
            Parts parts{{p.begin(), p.begin() + i}, {p.begin() + i, p.begin() + n}};
            auto r = wa_awdl_record_read(&parts, n, at);
            assert(std::memcmp(&r, &expected, sizeof(r)) == 0);
            ++splits;
        }
    }
    // The Rust object lacks ASan instrumentation. Place each truncation point immediately before a guard page.
    auto page = size_t(getpagesize());
    assert(p.size() < page);
    auto start = static_cast<uint8_t *>(mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE,
                                             MAP_ANON | MAP_PRIVATE, -1, 0));
    assert(start != MAP_FAILED && mprotect(start + page, page, PROT_NONE) == 0);
    for (size_t n = 0; n <= p.size(); ++n) {
        auto first = start + page - n;
        std::memcpy(first, p.data(), n);
        check(first, n, ok && n == p.size());
    }
    assert(munmap(start, 2 * page) == 0);
}

static void invalidReader() {
    Parts p{{1, 0, 99}, {0, 0, 0, 0}};
    assert(!wa_awdl_record(nullptr, 0).valid && !wa_awdl_record(nullptr, 7).valid);
    assert(!wa_awdl_record_read(nullptr, 7, at).valid);
    assert(!wa_awdl_record_read(&p, 7, nullptr).valid);
    assert(!wa_awdl_record_read(&p, SIZE_MAX, at).valid && p.reads == 0);
    for (size_t i = 0; i < 5; ++i) {
        p.unreadable = i;
        p.reads = 0;
        assert(!wa_awdl_record_read(&p, 7, at).valid);
    }
}

int main(int argc, char **argv) {
    boundary();
    invalidReader();
    sample({1, 0, 0xff, 0, 0, 0, 0}, true);
    sample({3, 0, 0xc0, 7, 12, 4, 0, 0, 0, 1, 'x', 0xc0, 0}, true);
    sample({0, 0, 42, 0, 0, 0, 0}, false);
    for (int i = 1; i < argc; ++i) {
        std::ifstream file(argv[i], std::ios::binary);
        assert(file.good());
        Bytes p(std::istreambuf_iterator<char>(file), {});
        assert(!p.empty() && p.size() < 512);
        auto name = std::string(argv[i]);
        name = name.substr(name.find_last_of('/') + 1);
        assert(name.rfind("valid-", 0) == 0 || name.rfind("invalid-", 0) == 0);
        sample(p, name.rfind("valid-", 0) == 0);
    }
    std::printf(R"({"checks":%zu,"accepted":%zu,"splits":%zu})" "\n",
                cases, valid, splits);
}
