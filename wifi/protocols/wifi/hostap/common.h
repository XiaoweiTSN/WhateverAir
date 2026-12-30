#pragma once
// Only byte types and runtime calls required by the pinned hostap sources.
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define TEST_FAIL() 0
#define __must_check __attribute__((warn_unused_result))
#define os_memcpy __builtin_memcpy
#define os_memset __builtin_memset
#define os_strlen __builtin_strlen
static inline void forced_memzero(void *address, size_t n) {
    volatile uint8_t *p = address;
    while (n--) *p++ = 0;
}
#if defined(KERNEL)
#define os_malloc(n) IOMallocZero(n)
#define os_free(p) IOFree((p),AES_PRIV_SIZE)
#else
#define os_malloc(n) calloc(1,n)
#define os_free(p) free(p)
#endif
