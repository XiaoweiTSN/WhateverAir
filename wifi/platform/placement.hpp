#pragma once
#include <stddef.h>

namespace wa {
// Caller provides aligned empty storage. No user-space C++ allocator in the kernel.
struct Placement { void *bytes; };
}
inline void *operator new(size_t, wa::Placement slot) noexcept { return slot.bytes; }
