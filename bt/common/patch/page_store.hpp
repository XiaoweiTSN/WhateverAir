#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "rules.hpp"

namespace bt::patch {

// Keep original and modified copies of pages changed after code signature validation.
// 1. Write only changed bytes to avoid dirtying clean APFS decmpfs pages.
// 2. Restore original bytes before revalidation and reapply changes only if validation passes without taint.
// 3. On overflow, reject new pages and count them. Evicting an existing record could cause SIGBUS.
template<size_t kCapacity = 64, size_t kPageSize = 4096>
class PageStore {
public:
    struct Key {
        uintptr_t vnode{};
        uint32_t vid{};
        uint64_t offset{};
        bool operator==(const Key &o) const {
            return vnode == o.vnode && vid == o.vid && offset == o.offset;
        }
    };

    struct Record {
        bool used{};
        Key key{};
        uint32_t mask{};
        uint8_t original[kPageSize]{};
        uint8_t patched[kPageSize]{};
    };

    struct Stats {
        uint32_t appliedMask{};
        uint32_t patchedPages{};
        uint32_t revalidations{};
        uint32_t overflows{};
    };

    static constexpr size_t capacity() { return kCapacity; }
    static constexpr size_t pageSize() { return kPageSize; }

    void reset() {
        count_ = 0;
        stats_ = {};
        for (size_t i = 0; i < kCapacity; ++i) records_[i].used = false;
    }

    Record *find(const Key &key) {
        for (size_t i = 0; i < count_; ++i) {
            if (records_[i].used && records_[i].key == key)
                return &records_[i];
        }
        return nullptr;
    }

    // Before validation, return the existing record or nullptr for an untracked page.
    Record *beforeValidate(const Key &key, uint8_t *page) {
        Record *rec = find(key);
        if (rec && memcmp(page, rec->original, kPageSize) != 0)
            memcpy(page, rec->original, kPageSize);
        return rec;
    }

    // After validation, return newly matched rule bits or zero for unchanged pages and revalidation.
    uint32_t afterValidate(const Key &key, Record *existing, uint8_t *page,
                           bool valid, const Rule *rules, size_t ruleCount,
                           Binary target) {
        if (!valid) return 0;
        if (existing) {
            if (memcmp(page, existing->patched, kPageSize) != 0)
                memcpy(page, existing->patched, kPageSize);
            ++stats_.revalidations;
            return 0;
        }
        if (!matchesAny(page, kPageSize, rules, ruleCount, target))
            return 0;
        // Reuse free slots or stale slots whose vnode XNU recycled with a different vid to avoid exhausting the table.
        size_t slotIdx = kCapacity;
        for (size_t i = 0; i < count_; ++i) {
            if (!records_[i].used) {
                slotIdx = i;
                break;
            }
        }
        if (slotIdx == kCapacity) {
            for (size_t i = 0; i < count_; ++i) {
                if (records_[i].key.vnode == key.vnode &&
                    records_[i].key.vid != key.vid &&
                    records_[i].key.offset == key.offset) {
                    slotIdx = i;
                    break;
                }
            }
        }
        if (slotIdx == kCapacity && count_ < kCapacity) {
            slotIdx = count_;
        }
        if (slotIdx == kCapacity) {
            for (size_t i = 0; i < count_; ++i) {
                if (records_[i].key.vnode == key.vnode && records_[i].key.vid != key.vid) {
                    slotIdx = i;
                    break;
                }
            }
        }
        if (slotIdx >= kCapacity) {
            ++stats_.overflows;
            return 0;
        }
        Record &slot = records_[slotIdx];
        slot.used = false;
        memcpy(slot.original, page, kPageSize);
        const uint32_t hit = applyRules(page, kPageSize, rules, ruleCount, target);
        if (!hit || memcmp(slot.original, page, kPageSize) == 0) {
            updateUsedCount();
            return 0;
        }
        memcpy(slot.patched, page, kPageSize);
        slot.key = key;
        slot.mask = hit;
        slot.used = true;
        if (slotIdx == count_) ++count_;
        updateUsedCount();
        stats_.appliedMask |= hit;
        return hit;
    }

    Stats stats() const { return stats_; }

private:
    void updateUsedCount() {
        uint32_t active = 0;
        for (size_t i = 0; i < count_; ++i)
            if (records_[i].used) ++active;
        stats_.patchedPages = active;
    }
    Record records_[kCapacity]{};
    size_t count_{};
    Stats stats_{};
};

}  // namespace bt::patch
