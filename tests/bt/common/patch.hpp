#pragma once
#include <cassert>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>
#include <sys/mman.h>

#include "bt/common/patch/page_store.hpp"
#include "bt/common/patch/rules.hpp"

using namespace bt::patch;

static void fillPage(uint8_t *page, uint8_t seed) {
    for (size_t i = 0; i < 4096; ++i)
        page[i] = static_cast<uint8_t>((seed * 31u + i * 17u) ^ 0x5au);
}

static void embedRule(uint8_t *page, size_t offset, const Rule &r, uint8_t wildcardByte = 0x42) {
    assert(offset + r.length <= 4096);
    for (size_t i = 0; i < r.length; ++i) {
        const uint8_t mask = r.findMask ? r.findMask[i] : 0xffu;
        page[offset + i] = static_cast<uint8_t>((r.find[i] & mask) | (wildcardByte & ~mask));
    }
}

static void assertRuleApplied(const uint8_t *page, const uint8_t *orig, size_t offset, const Rule &r) {
    for (size_t i = 0; i < r.length; ++i) {
        const uint8_t rmask = r.replaceMask ? r.replaceMask[i] : 0xffu;
        const uint8_t expected = static_cast<uint8_t>((orig[offset + i] & ~rmask) | (r.replace[i] & rmask));
        assert(page[offset + i] == expected);
    }
}

static void testPageStoreAndCleanGuard(const Rule *rules, size_t count, const Rule &a, const Rule &b,
                                       const Rule &c, const Rule &overflow) {
    // Writing even one byte to an unmatched read-only page triggers SIGSEGV.
    void *mem = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(mem != MAP_FAILED);
    auto *page = static_cast<uint8_t *>(mem);

    PageStore<2, 4096> store;
    fillPage(page, 10);
    assert(mprotect(page, 4096, PROT_READ) == 0);
    PageStore<2, 4096>::Key kClean{0x100, 1, 0};
    auto *ex = store.beforeValidate(kClean, page);
    assert(ex == nullptr);
    assert(store.afterValidate(kClean, ex, page, true,
                               rules, count,
                               Binary::Bluetoothd) == 0);
    assert(store.stats().patchedPages == 0);

    // Leave failed or tainted new pages unchanged, even if they match.
    assert(mprotect(page, 4096, PROT_READ | PROT_WRITE) == 0);
    fillPage(page, 11);
    embedRule(page, 0x10, a);
    uint8_t orig1[4096];
    memcpy(orig1, page, 4096);
    assert(mprotect(page, 4096, PROT_READ) == 0);
    PageStore<2, 4096>::Key k1{0x100, 1, 4096};
    ex = store.beforeValidate(k1, page);
    assert(store.afterValidate(k1, ex, page, false,
                               rules, count,
                               Binary::Bluetoothd) == 0);
    assert(store.stats().patchedPages == 0);

    // Test first application and both revalidation outcomes. Revalidating a clean page must reuse its slot.
    assert(mprotect(page, 4096, PROT_READ | PROT_WRITE) == 0);
    uint32_t hit = store.afterValidate(k1, nullptr, page, true,
                                       rules, count,
                                       Binary::Bluetoothd);
    assert(hit == (1u << a.bit));
    assert(store.stats().patchedPages == 1 && store.stats().appliedMask == hit);
    uint8_t patched1[4096];
    memcpy(patched1, page, 4096);
    assert(memcmp(orig1, patched1, 4096) != 0);

    // On revalidation, beforeValidate restores original bytes and afterValidate(true) reapplies changes.
    ex = store.beforeValidate(k1, page);
    assert(ex != nullptr && memcmp(page, orig1, 4096) == 0);
    // Make the original bytes read-only to catch redundant writes by beforeValidate.
    assert(mprotect(page, 4096, PROT_READ) == 0);
    assert(store.beforeValidate(k1, page) == ex);
    assert(mprotect(page, 4096, PROT_READ | PROT_WRITE) == 0);
    assert(store.afterValidate(k1, ex, page, true,
                               rules, count,
                               Binary::Bluetoothd) == 0);
    assert(memcmp(page, patched1, 4096) == 0 && store.stats().revalidations == 1);

    // Failed revalidation (tainted) must leave the restored original bytes intact.
    ex = store.beforeValidate(k1, page);
    assert(ex != nullptr && memcmp(page, orig1, 4096) == 0);
    store.afterValidate(k1, ex, page, false,
                        rules, count,
                        Binary::Bluetoothd);
    assert(memcmp(page, orig1, 4096) == 0 && store.stats().revalidations == 1);

    // After vnode reuse changes vid, beforeValidate returns nullptr and reclaims the old slot.
    PageStore<2, 4096>::Key k2{0x100, 2, 4096};
    fillPage(page, 12);
    embedRule(page, 0x20, b);
    auto *ex2 = store.beforeValidate(k2, page);
    assert(ex2 == nullptr);
    assert(store.afterValidate(k2, ex2, page, true,
                               rules, count,
                               Binary::Bluetoothd) == (1u << b.bit));
    assert(store.stats().patchedPages == 1 && store.find(k1) == nullptr && store.find(k2) != nullptr);

    // Two offsets with the same live vid occupy both slots.
    PageStore<2, 4096>::Key k3{0x100, 2, 8192};
    fillPage(page, 13);
    embedRule(page, 0x30, c);
    assert(store.beforeValidate(k3, page) == nullptr);
    assert(store.afterValidate(k3, nullptr, page, true,
                               rules, count,
                               Binary::Bluetoothd) == (1u << c.bit));
    assert(store.stats().patchedPages == 2);

    // Reject the third live page, increment overflows and retain both current pages.
    PageStore<2, 4096>::Key k4{0x100, 2, 12288};
    fillPage(page, 14);
    embedRule(page, 0x40, overflow);
    assert(mprotect(page, 4096, PROT_READ) == 0);
    assert(store.afterValidate(k4, nullptr, page, true,
                               rules, count,
                               Binary::Bluetoothd) == 0);
    assert(store.stats().overflows == 1 && store.stats().patchedPages == 2);
    assert(store.find(k2) != nullptr && store.find(k3) != nullptr && store.find(k4) == nullptr);

    munmap(mem, 4096);
}

template<class Exercise>
static void testConcurrencyTsan(const Rule *rules, size_t count, const Rule &sample, Exercise exercise) {
    std::mutex csMu;
    PageStore<32, 4096> store;
    uint8_t sharedPage[4096];
    fillPage(sharedPage, 7);
    embedRule(sharedPage, 0x80, sample);
    uint8_t expectedOrig[4096];
    memcpy(expectedOrig, sharedPage, 4096);

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            for (int iter = 0; iter < 50; ++iter) {
                std::lock_guard<std::mutex> lk(csMu);
                PageStore<32, 4096>::Key key{0x999, 1, 0};
                auto *ex = store.beforeValidate(key, sharedPage);
                assert(memcmp(sharedPage, expectedOrig, 4096) == 0);
                store.afterValidate(key, ex, sharedPage, true,
                                    rules, count,
                                    Binary::Bluetoothd);
            }
            exercise(t);
        });
    }
    for (auto &th : threads) th.join();
    assert(store.stats().patchedPages == 1 && store.stats().revalidations == 199);
}
