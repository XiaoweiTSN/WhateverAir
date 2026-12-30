// The host AP uses the pinned hostap authenticator. All messages stay in process.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "ap/wpa_auth.h"
#include "common/ieee802_11_defs.h"
#include "../wlantest/wlantest.h"
#include "crypto/aes.h"
#include "crypto/aes_wrap.h"
#include <assert.h>

// Stock wlantest uses a 26-byte QoS data header. Compile test CCM for unaligned access too.
typedef uint32_t ap_unaligned_word __attribute__((aligned(1),may_alias));
#define u32 ap_unaligned_word
#include "crypto/aes-ccm.c"
#undef u32

struct harness {
    struct wpa_authenticator *ap;
    struct wpa_state_machine *sta;
    u8 local[6], pmk[32], pair[16], group[16], reply[1500];
    size_t length;
    int slot, encrypted;
};
static struct harness lab;

static int message(void *ctx, const u8 *to, const u8 *p, size_t n, int encrypted) {
    assert(!lab.length && n <= sizeof lab.reply && !memcmp(to,lab.local,6));
    memcpy(lab.reply,p,n);
    lab.length = n;
    lab.encrypted = encrypted;
    return 0;
}

static int key(void *ctx, int vlan, enum wpa_alg alg, const u8 *addr, int slot,
               u8 *p, size_t n, enum key_flag flags) {
    if (alg == WPA_ALG_NONE || flags & KEY_FLAG_NEXT) return 0;
    assert(alg==WPA_ALG_CCMP && p && n==16);
    if (slot) lab.slot = slot;
    memcpy(slot ? lab.group : lab.pair,p,n);
    return 0;
}

static const u8 *psk(void *ctx, const u8 *addr, const u8 *p2p, const u8 *previous,
                      size_t *len, int *vlan) {
    if (previous) return NULL;
    if (vlan) *vlan = 0;
    if (len) *len = 32;
    return lab.pmk;
}

static int visit(void *ctx, int (*fn)(struct wpa_state_machine *, void *), void *arg) {
    return lab.sta ? fn(lab.sta,arg) : 0;
}

static void stop(void *ctx, void *unused) { eloop_terminate(); }
static void step(void) {
    assert(!eloop_register_timeout(0,1000,stop,NULL,NULL));
    eloop_run();
}

void ap_create(const u8 *ap, const u8 *local, const u8 *pmk, const u8 *ie, size_t n) {
    static const struct wpa_auth_callbacks callbacks = {
        .send_eapol = message, .set_key = key, .get_psk = psk, .for_each_sta = visit,
    };
    struct wpa_auth_config config = {
        .wpa = WPA_PROTO_RSN, .wpa_key_mgmt = WPA_KEY_MGMT_PSK, .eapol_version = 2,
        .wpa_pairwise = WPA_CIPHER_CCMP, .rsn_pairwise = WPA_CIPHER_CCMP,
        .wpa_group = WPA_CIPHER_CCMP, .wpa_group_update_count = 4,
        .wpa_pairwise_update_count = 4,
    };
    assert(!lab.ap && !os_program_init() && !eloop_init());
    memcpy(lab.pmk,pmk,32);
    memcpy(lab.local,local,6);
    lab.ap = wpa_init(ap,&config,&callbacks,&lab);
    assert(lab.ap && !wpa_init_keys(lab.ap));
    size_t bytes = 0;
    const u8 *announced = wpa_auth_get_wpa_ie(lab.ap,&bytes);
    assert(announced && bytes>=n && !memcmp(ie,announced,n));
    lab.sta = wpa_auth_sta_init(lab.ap,local,NULL);
    assert(lab.sta && wpa_validate_wpa_ie(lab.ap,lab.sta,5805,ie,n,NULL,0,NULL,0,NULL,0,NULL,
                                         false,NULL)==WPA_IE_OK);
    wpa_auth_sm_event(lab.sta,WPA_ASSOC);
    wpa_auth_sta_associated(lab.ap,lab.sta);
    step();
    assert(lab.length);
}

void ap_accept(u8 *p, size_t n) {
    wpa_receive(lab.ap,lab.sta,p,n);
    step();
}

unsigned ap_next(u8 *p, int *encrypted) {
    unsigned n = (unsigned)lab.length;
    if (n) memcpy(p,lab.reply,n);
    lab.length = 0;
    *encrypted = lab.encrypted;
    return n;
}

void ap_rotate(void) {
    assert(!wpa_auth_rekey_gtk(lab.ap));
    step();
    assert(lab.length);
}

void ap_check(const u8 *pair, unsigned slot, const u8 *group) {
    assert(wpa_auth_pairwise_set(lab.sta));
    assert(lab.slot==(int)slot && !memcmp(lab.pair,pair,16) && !memcmp(lab.group,group,16));
}

// Use only the AP's set_key GTK, independently of driver key installation and frame parsing.
void ap_broadcast(u8 *plain, size_t n, size_t hdr, uint64_t number, u8 *out) {
    u8 pn[6];
    assert(lab.slot>0 && lab.slot<4 && (plain[4]&1) && n>=hdr && hdr>=24);
    for (unsigned i=0;i<6;++i) pn[5-i]=(u8)(number>>(8*i));
    size_t bytes=0;
    u8 *p=ccmp_encrypt(lab.group,plain,n,hdr,NULL,NULL,NULL,NULL,pn,lab.slot,&bytes);
    assert(p && bytes==n+16);
    memcpy(out,p,bytes);
    os_free(p);
}

void ap_destroy(void) {
    wpa_auth_sta_deinit(lab.sta);
    lab.sta = NULL;
    wpa_deinit(lab.ap);
    eloop_destroy();
    forced_memzero(&lab,sizeof lab);
    os_program_deinit();
}
