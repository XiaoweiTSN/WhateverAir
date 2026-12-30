// Keep pinned hostap algorithms local to this unit. Offline AP comparisons retain original symbols. See
// upstream/hostap.json for revision, paths and license location. Never call under the frontend lock.
#include "includes.h"
#include "common.h"

#define CONFIG_CRYPTO_INTERNAL
#define sha1_vector wa_sha1_vector
#define SHA1Init wa_sha1_init
#define SHA1Update wa_sha1_update
#define SHA1Final wa_sha1_final
#define SHA1Transform wa_sha1_transform
#define hmac_sha1_vector wa_hmac_vector
#define hmac_sha1 wa_hmac
#define sha1_prf wa_prf
#define pbkdf2_sha1 wa_pbkdf
#define Te0 wa_Te0
#define Td0 wa_Td0
#define Td4s wa_Td4s
#define rcons wa_rcons
#define rijndaelKeySetupEnc wa_schedule
#define aes_decrypt_init wa_aes_init
#define aes_decrypt wa_aes_block
#define aes_decrypt_deinit wa_aes_end
#define aes_unwrap wa_aes_unwrap
#define aes_encrypt_init wa_aes_encrypt_init
#define aes_encrypt wa_aes_encrypt
#define aes_encrypt_deinit wa_aes_encrypt_deinit
#define aes_ccm_ad wa_aes_ccm_ad
#define aes_ccm_ae wa_aes_ccm_ae
// Upstream converts fixed SHA blocks and AES lengths. Entry points limit message length and key width.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wsign-conversion"
#include "sha1-internal.c"
#include "sha1.c"
#include "sha1-prf.c"
#include "sha1-pbkdf2.c"
#include "aes-internal.c"
#include "aes-internal-dec.c"
#include "aes-unwrap.c"
#include "aes-internal-enc.c"
#pragma clang diagnostic pop

void wa_random(uint8_t *out) {
#if defined(KERNEL)
    read_random(out,32);
#else
    arc4random_buf(out,32);
#endif
}

void wa_erase(void *p, size_t len) { forced_memzero(p,len); }

int wa_equal(const uint8_t *left, const uint8_t *right, size_t len) {
    const volatile uint8_t *a = left, *b = right;
    unsigned diff = 0;
    for (size_t i=0; i<len; ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

// Group RX only. Expand keys on the caller's stack without receive-path allocation.
static void *ccm_schedule(u32 *rk, const u8 *key, size_t n) {
    if (n!=16) return NULL;
    const int rounds = rijndaelKeySetupEnc(rk,key,128);
    if (rounds<0) return NULL;
    rk[AES_PRIV_NR_POS]=(u32)rounds;
    return rk;
}

// hostap xor_aes_block performs word accesses. QoS and RX padding may misalign data.
typedef uint32_t wa_unaligned_word __attribute__((aligned(1),may_alias));
typedef u32 wa_key_schedule[AES_PRIV_SIZE/sizeof(u32)];
#undef aes_encrypt_init
#undef aes_encrypt_deinit
#define aes_encrypt_init(k,n) ccm_schedule((wa_key_schedule){0},(k),(n))
#define aes_encrypt_deinit(c) forced_memzero((c),AES_PRIV_SIZE)
#define WPA_PUT_BE16(a,v) do { (a)[0]=(u8)((v)>>8); (a)[1]=(u8)(v); } while (0)
#define wpa_hexdump_key(...) ((void)0)
#define wpa_printf(...) ((void)0)
#define os_memcmp_const(a,b,n) (!wa_equal((a),(b),(n)))
#define u32 wa_unaligned_word
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wimplicit-int-conversion"
#pragma clang diagnostic ignored "-Wunused-parameter"
#include "aes-ccm.c"
#pragma clang diagnostic pop
#undef u32

// aes_ccm_ad writes all 16 final AES bytes. Never deliver trailing bytes or unauthenticated plaintext.
int wa_ccm_open(const u8 *key, const u8 *nonce, const u8 *aad, size_t aad_len,
                const u8 *cipher, size_t n, const u8 *tag, u8 *out, size_t cap) {
    if ((aad_len!=22 && aad_len!=24) || n<8 || n>1512) return -1;
    const size_t padded=(n+15)&~(size_t)15;
    if (padded>cap) return -1;
    int rc=aes_ccm_ad(key,16,nonce,8,cipher,n,aad,aad_len,tag,out);
    if (rc) forced_memzero(out,padded);
    else forced_memzero(out+n,padded-n);
    return rc;
}

int wa_pmk(const uint8_t *pass, size_t bytes, const uint8_t *name, size_t n, uint8_t *out) {
    if (bytes<8 || bytes>63 || !n || n>32) return -1;
    for (size_t i=0; i<bytes; ++i) if (!pass[i]) return -1;
    char phrase[64] = {0};
    __builtin_memcpy(phrase,pass,bytes);
    int rc = pbkdf2_sha1(phrase,name,n,4096,out,32);
    forced_memzero(phrase,sizeof phrase);
    return rc;
}

int wa_ptk(const uint8_t *pmk, const uint8_t *context, uint8_t *out) {
    return sha1_prf(pmk,32,"Pairwise key expansion",context,76,out,48);
}

// Substitute zero for MIC without modifying borrowed frames or copying whole messages.
int wa_mic(const uint8_t *key, const uint8_t *frame, size_t size, uint8_t *out) {
    if (size<99 || size>1500) return -1;
    const uint8_t zero[16] = {0};
    const uint8_t *segments[] = {frame,zero,frame+97};
    const size_t lengths[] = {81,16,size-97};
    uint8_t hash[20];
    int rc = hmac_sha1_vector(key,16,3,segments,lengths,hash);
    if (!rc) __builtin_memcpy(out,hash,16);
    forced_memzero(hash,sizeof hash);
    return rc;
}

int wa_unwrap(const uint8_t *kek, const uint8_t *p, size_t n, uint8_t *out) {
    if (n<24 || n>1400 || (n & 7)) return -1;
    return aes_unwrap(kek,16,(int)(n/8-1),p,out);
}
