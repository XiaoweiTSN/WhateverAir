// Exchange transient messages between two upstream state machines in one process without hardware, network input or external keys.
#if defined(KERNEL) || !defined(WA_HOST_TEST)
#error "host test only"
#endif
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "ap/wpa_auth.h"
#include "rsn_supp/wpa.h"
#include <assert.h>

static const u8 ap_addr[ETH_ALEN] = {2, 0, 0, 0, 0, 1};
static const u8 sta_addr[ETH_ALEN] = {2, 0, 0, 0, 0, 2};

enum scenario { NORMAL, NO_RX_STAGING, FAIL_PAIRWISE, FAIL_GROUP, FAIL_ROTATION, MISMATCH };
struct key_state {
    u8 pairwise[16], group[16];
    int group_slot;
    unsigned ptk_count, gtk_count;
};
struct frame {
    size_t len;
    bool to_client, encrypted;
    u8 bytes[1024];
};
struct lab {
    struct wpa_sm *client;
    struct wpa_authenticator *ap;
    struct wpa_state_machine *peer;
    enum scenario test;
    enum wpa_states state;
    u8 pmk[PMK_LEN];
    struct key_state client_keys, ap_keys;
    struct frame queued;
    unsigned packets, staged, ap_initial_gtk, completed, rejected, deauthenticated;
    bool timed_out;
};

static void deliver(void *ctx, void *unused);

static int queue_frame(struct lab *lab, const u8 *p, size_t n, bool to_client, bool encrypted) {
    struct frame *q = &lab->queued;
    assert(!q->len && n >= sizeof(struct ieee802_1x_hdr) && n <= sizeof(q->bytes));
    assert(p[1] == IEEE802_1X_TYPE_EAPOL_KEY && WPA_GET_BE16(p + 2) + 4U == n);
    q->len = n;
    q->to_client = to_client;
    q->encrypted = encrypted;
    memcpy(q->bytes, p, n);
    return eloop_register_timeout(0, 0, deliver, lab, NULL);
}

static int from_ap(void *ctx, const u8 *to, const u8 *p, size_t n, int enc) {
    assert(!memcmp(to, sta_addr, ETH_ALEN));
    return queue_frame(ctx, p, n, true, enc != 0);
}

static int from_client(void *ctx, const u8 *to, u16 proto, const u8 *p, size_t n) {
    const struct lab *l = ctx;
    assert(proto == 0x888e && !memcmp(to, ap_addr, ETH_ALEN));
    if (l->packets == 3)
        assert(l->staged == 1 && !l->client_keys.ptk_count && !l->completed);
    return queue_frame(ctx, p, n, false, false);
}

static void remember(struct key_state *s, int slot, const u8 *key, size_t size) {
    assert(key && size == 16);
    if (!slot) {
        memcpy(s->pairwise, key, size);
        ++s->ptk_count;
    } else {
        assert(slot == 1 || slot == 2);
        if (s->gtk_count)
            assert(s->group_slot != slot && memcmp(s->group, key, size));
        s->group_slot = slot;
        memcpy(s->group, key, size);
        ++s->gtk_count;
    }
}

static int ap_key(void *ctx, int vlan, enum wpa_alg alg, const u8 *addr,
                  int slot, u8 *key, size_t n, enum key_flag flags) {
    if (alg == WPA_ALG_NONE)
        return 0;
    assert(alg == WPA_ALG_CCMP);
    if (!(flags & KEY_FLAG_NEXT))
        remember(&((struct lab *)ctx)->ap_keys, slot, key, n);
    return 0;
}

static int client_key(void *ctx, int link, enum wpa_alg alg, const u8 *addr, int slot,
                      int tx, const u8 *seq, size_t seq_len, const u8 *key, size_t n,
                      enum key_flag flags) {
    struct lab *l = ctx;
    assert(alg == WPA_ALG_CCMP && n == 16);
    if (flags & KEY_FLAG_NEXT) {
        assert(!l->queued.len && l->packets == 3);
        ++l->staged;
        return l->test == NO_RX_STAGING ? -1 : 0;
    }
    if (l->packets == 3)
        assert(l->queued.len && !l->queued.to_client);
    if (slot)
        assert(l->client_keys.ptk_count == 1);
    assert(slot ? (flags & KEY_FLAG_GROUP) : (flags & KEY_FLAG_PAIRWISE));
    // Record only request types in the host reference. Never export messages, keys or addresses.
    puts(slot ? "WA group" : "WA pairwise");
    if ((!slot && l->test == FAIL_PAIRWISE) ||
        (slot && (l->test == FAIL_GROUP ||
                  (l->test == FAIL_ROTATION && l->client_keys.gtk_count)))) {
        ++l->rejected;
        puts("WA rejected");
        return -1;
    }
    remember(&l->client_keys, slot, key, n);
    return 0;
}

static const u8 *get_pmk(void *ctx, const u8 *addr, const u8 *p2p,
                         const u8 *previous, size_t *len, int *vlan) {
    if (previous)
        return NULL;
    if (vlan)
        *vlan = 0;
    if (len)
        *len = PMK_LEN;
    return ((struct lab *)ctx)->pmk;
}

static int visit(void *ctx, int (*fn)(struct wpa_state_machine *, void *), void *arg) {
    struct lab *l = ctx;
    return l->peer ? fn(l->peer, arg) : 0;
}

static void state_changed(void *ctx, enum wpa_states state) {
    struct lab *l = ctx;
    l->state = state;
    if (state == WPA_COMPLETED) {
        assert(l->client_keys.ptk_count == 1 && l->client_keys.gtk_count);
        puts("WA protocol-done");
        ++l->completed;
    }
}

static enum wpa_states state_of(void *ctx) { return ((struct lab *)ctx)->state; }
static void leave(void *ctx, u16 reason) { ++((struct lab *)ctx)->deauthenticated; }
static int bssid(void *ctx, u8 *dest) { memcpy(dest, ap_addr, ETH_ALEN); return 0; }
static void *network(void *ctx) { return ctx; }
static void cancel_timer(void *ctx) { (void)ctx; }
static int protection(void *ctx, const u8 *addr, int type, int key) { return 0; }

static int beacon(void *ctx) {
    struct lab *l = ctx;
    size_t n = 0;
    const u8 *ie = wpa_auth_get_wpa_ie(l->ap, &n);
    assert(ie && n >= 2 && ie[0] == WLAN_EID_RSN && (size_t)ie[1] + 2 <= n);
    return wpa_sm_set_ap_rsn_ie(l->client, ie, ie[1] + 2);
}

static u8 *frame_alloc(void *ctx, u8 type, const void *data, u16 n, size_t *len, void **body) {
    struct ieee802_1x_hdr *h = os_zalloc(sizeof(*h) + n);
    if (!h)
        return NULL;
    h->version = 2;
    h->type = type;
    h->length = host_to_be16(n);
    *len = sizeof(*h) + n;
    if (body)
        *body = h + 1;
    if (data)
        memcpy(h + 1, data, n);
    return (u8 *)h;
}

static void verify_pair(struct lab *l, unsigned rotations) {
    const struct key_state *a = &l->ap_keys, *s = &l->client_keys;
    assert(l->state == WPA_COMPLETED && wpa_auth_pairwise_set(l->peer));
    assert(a->ptk_count == 1 && s->ptk_count == 1 && !memcmp(a->pairwise, s->pairwise, 16));
    // The AP may update the initial group key before the first association. Count updates after the first handshake completes.
    if (!rotations)
        l->ap_initial_gtk = a->gtk_count;
    assert(l->ap_initial_gtk && a->gtk_count == l->ap_initial_gtk + rotations);
    assert(s->gtk_count == rotations + 1);
    assert(a->group_slot == s->group_slot && !memcmp(a->group, s->group, 16));
}

static void deliver(void *ctx, void *unused) {
    struct lab *l = ctx;
    struct frame msg = l->queued;
    l->queued.len = 0;
    ++l->packets;
    assert(msg.len && msg.to_client == (l->packets % 2 == 1));
    if (msg.to_client) {
        wpa_sm_rx_eapol(l->client, ap_addr, msg.bytes, msg.len,
                        msg.encrypted ? FRAME_ENCRYPTED : FRAME_NOT_ENCRYPTED);
    } else {
        wpa_receive(l->ap, l->peer, msg.bytes, msg.len);
    }
    if (l->rejected || (l->test == MISMATCH && l->packets == 2)) {
        eloop_terminate();
        return;
    }
    if (l->packets == 4 || l->packets == 6 || l->packets == 8) {
        verify_pair(l, (l->packets - 4) / 2);
        puts("WA pair-checked");
        if (l->packets == 8 || l->test == NO_RX_STAGING)
            eloop_terminate();
    }
}

static void timeout(void *ctx, void *unused) {
    ((struct lab *)ctx)->timed_out = true;
    eloop_terminate();
}

static void scenario(enum scenario test) {
    struct lab l = {.test = test, .state = WPA_ASSOCIATED};
    struct wpa_auth_config config = {
        .wpa = WPA_PROTO_RSN, .wpa_key_mgmt = WPA_KEY_MGMT_PSK, .eapol_version = 2,
        .wpa_pairwise = WPA_CIPHER_CCMP, .rsn_pairwise = WPA_CIPHER_CCMP,
        .wpa_group = WPA_CIPHER_CCMP, .wpa_group_update_count = 4,
        .wpa_pairwise_update_count = 4, .wpa_group_rekey = 1,
    };
    const struct wpa_auth_callbacks ap = {
        .send_eapol = from_ap, .set_key = ap_key, .get_psk = get_pmk, .for_each_sta = visit,
    };
    assert(!eloop_init() && !os_get_random(l.pmk, sizeof(l.pmk)));
    l.ap = wpa_init(ap_addr, &config, &ap, &l);
    assert(l.ap && !wpa_init_keys(l.ap));
    struct wpa_sm_ctx *client = os_zalloc(sizeof(*client));
    assert(client);
    *client = (struct wpa_sm_ctx){
        .ctx = &l, .set_state = state_changed, .get_state = state_of, .deauthenticate = leave,
        .get_network_ctx = network, .get_bssid = bssid, .get_beacon_ie = beacon,
        .set_key = client_key, .ether_send = from_client, .alloc_eapol = frame_alloc,
        .cancel_auth_timeout = cancel_timer, .mlme_setprotection = protection,
    };
    l.client = wpa_sm_init(client);
    assert(l.client);
    wpa_sm_set_own_addr(l.client, sta_addr);
    assert(!wpa_sm_set_param(l.client, WPA_PARAM_RSN_ENABLED, 1));
    assert(!wpa_sm_set_param(l.client, WPA_PARAM_PROTO, WPA_PROTO_RSN));
    assert(!wpa_sm_set_param(l.client, WPA_PARAM_GROUP, WPA_CIPHER_CCMP));
    assert(!wpa_sm_set_param(l.client, WPA_PARAM_PAIRWISE, WPA_CIPHER_CCMP));
    assert(!wpa_sm_set_param(l.client, WPA_PARAM_KEY_MGMT, WPA_KEY_MGMT_PSK));
    wpa_sm_set_pmk(l.client, l.pmk, sizeof(l.pmk), NULL, NULL, PASN_GROUP_NOT_SPECIFIED);
    if (test == MISMATCH)
        l.pmk[0] ^= 1;
    u8 ie[128];
    size_t n = sizeof(ie);
    assert(!wpa_sm_set_assoc_wpa_ie_default(l.client, ie, &n));
    assert(!beacon(&l));
    wpa_sm_notify_assoc(l.client, ap_addr);
    l.peer = wpa_auth_sta_init(l.ap, sta_addr, NULL);
    assert(l.peer);
    assert(wpa_validate_wpa_ie(l.ap, l.peer, 2412, ie, n, NULL, 0, NULL, 0, NULL, 0,
                               NULL, false, NULL) == WPA_IE_OK);
    assert(!eloop_register_timeout(6, 0, timeout, &l, NULL));
    wpa_auth_sm_event(l.peer, WPA_ASSOC);
    wpa_auth_sta_associated(l.ap, l.peer);
    eloop_run();
    assert(!l.timed_out);
    if (test == NORMAL || test == NO_RX_STAGING) {
        assert(!l.deauthenticated && !l.rejected && l.staged == 1);
        assert(l.completed && l.packets == (test == NORMAL ? 8U : 4U));
    } else if (test == MISMATCH) {
        assert(l.packets == 2 && !l.staged && !l.queued.len);
        assert(!l.completed && !l.client_keys.ptk_count && !wpa_auth_pairwise_set(l.peer));
    } else {
        assert(l.rejected == 1 && l.deauthenticated && l.completed == (test == FAIL_ROTATION));
        assert(l.packets == (test == FAIL_ROTATION ? 5U : 3U));
    }
    eloop_cancel_timeout(timeout, &l, NULL);
    eloop_cancel_timeout(deliver, &l, NULL);
    wpa_sm_deinit(l.client);
    wpa_auth_sta_deinit(l.peer);
    l.peer = NULL;
    wpa_deinit(l.ap);
    eloop_destroy();
    forced_memzero(&l, sizeof(l));
}

int main(void) {
    static const char *cases[] = {
        "Four-way handshake and two group rekeys", "RX-only preinstallation unsupported", "Reject unicast key activation",
        "Reject initial group key", "Reject group key update", "Test keys differ between peers"
    };
    assert(!os_program_init());
    for (enum scenario i = NORMAL; i <= MISMATCH; ++i) {
        puts("WA associated");
        scenario(i);
        puts("WA end");
        printf("RSN passed: %s\n", cases[i]);
    }
    os_program_deinit();
}
