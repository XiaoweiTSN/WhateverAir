// Host only. Pinned upstream functions accept firmware only after full digest verification.
// Mock the message sink and report commands, lengths and offsets without exposing firmware bytes or accessing hardware.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error host_only
#endif
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __be16, __le16;
typedef uint32_t u32, __be32, __le32;
#define BIT(n) (1u << (n))
#define GENMASK(h,l) ((~0u << (l)) & (~0u >> (31 - (h))))
#define FIELD_GET(m,v) (((v) & (m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define cpu_to_le32(v) (v)
#define le32_to_cpu(v) (v)
#define be32_to_cpu(v) __builtin_bswap32(v)
#define __packed __attribute__((packed))
#define dev_info(...) ((void)0)
#define dev_err(...) ((void)0)
#define EXPORT_SYMBOL_GPL(x)
#define min_t(type,x,y) ((type)(x)<(type)(y)?(type)(x):(type)(y))
#define MT_MCUQ_FWDL 0
struct firmware { const u8 *data; size_t size; };
struct mt76_dev;
struct ops { void (*tx_cleanup)(struct mt76_dev *, void *, bool); };
struct mt76_dev {
    void *dev, *q_mcu[1];
    const struct ops *queue_ops;
    const struct firmware *image;
    bool ram, skip;
    unsigned cleanups, blocks;
};
static bool is_connac2(struct mt76_dev *d) { return d->dev == d; }
#define is_connac_v1(d) false
#define is_connac3(d) false
#define is_mt7925(d) false
#define is_mt7927(d) false
#define is_mt7928(d) false
#define is_mt799x(d) false
#define mt76_is_sdio(d) false
#include "firmware-wire.h"

static int request_firmware(const struct firmware **file, const char *name, void *device) {
    assert(!strcmp(name, "patch"));
    *file = ((struct mt76_dev *)device)->image;
    return 0;
}

static void release_firmware(const struct firmware *file) { assert(file); }

static void cleanup(struct mt76_dev *dev, void *q, bool flush) {
    assert(!flush && q == dev);
    ++dev->cleanups;
}

static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *p, int len, bool wait) {
    u32 arg[3] = {0};
    if (cmd == MCU_CMD(FW_SCATTER)) {
        assert(!wait && len > 0 && len <= 4096);
        size_t off = (const u8 *)p - dev->image->data;
        assert(off <= dev->image->size && (size_t)len <= dev->image->size - off);
        arg[0] = dev->ram;
        arg[1] = (u32)off;
        arg[2] = (u32)len;
        ++dev->blocks;
    } else {
        assert(wait && (len == 4 || len == 8 || len == 12));
        memcpy(arg, p, (size_t)len);
    }
    printf("%u %u %u %u\n", cmd, arg[0], arg[1], arg[2]);
    if (cmd != MCU_CMD(PATCH_SEM_CONTROL)) return 0;
    if (arg[0] == PATCH_SEM_GET)
        return dev->skip ? PATCH_IS_DL : PATCH_NOT_DL_SEM_SUCCESS;
    assert(arg[0] == PATCH_SEM_RELEASE && !dev->skip);
    return PATCH_REL_SEM_SUCCESS;
}

// Upstream compares an int with a u32 region count. Apply Linux compiler conventions only inside the original patch loop.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#include "firmware.inc"
#pragma clang diagnostic pop

static struct firmware load(const char *path) {
    FILE *file = fopen(path, "rb");
    assert(file && !fseek(file, 0, SEEK_END));
    long count = ftell(file);
    assert(count > 0 && count < 2 * 1024 * 1024 && !fseek(file, 0, SEEK_SET));
    size_t size = (size_t)count;
    u8 *data = malloc(size);
    assert(data && fread(data, 1, size, file) == size && !fclose(file));
    return (struct firmware){data, size};
}

int main(int argc, char **argv) {
    assert(argc == 4);
    struct firmware patch = load(argv[1]), ram = load(argv[2]);
    struct ops ops = {cleanup};
    struct mt76_dev dev = {.image=&patch, .queue_ops=&ops, .skip=!strcmp(argv[3], "skip")};
    dev.dev = dev.q_mcu[0] = &dev;
    assert(mt76_connac2_load_patch(&dev, "patch") == 0);
    dev.ram = true;
    dev.image = &ram;
    const struct mt76_connac2_fw_trailer *hdr = (const void *)(ram.data + ram.size - sizeof(*hdr));
    assert(!mt76_connac_mcu_send_ram_firmware(&dev, hdr, ram.data, false));
    assert(dev.blocks && dev.blocks == dev.cleanups);
    free((void *)patch.data);
    free((void *)ram.data);
}
