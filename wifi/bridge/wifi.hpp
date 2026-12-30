#pragma once
#include "channel.hpp"
#include "local_phy.hpp"
#include "qos.hpp"
#include <stdint.h>
#include <stddef.h>

namespace wa {
// Optional wire-encoded elements. Backends also report probe capacities.
struct FrameElements {
    uint16_t used=0;
    uint8_t data[1024]{};
};
struct Supplements {
    FrameElements probe{}, association{};
};
static_assert(sizeof(FrameElements)==1026 && sizeof(Supplements)==2052);

enum class Protection : uint8_t { Other, Open, Personal };

// Ht uses target width and stream limits. Ht20 explicitly selects single-stream narrowband comparison.
enum class StationMode : uint8_t { Legacy, Wmm, Ht20, Ht, Vht80, He80 };
enum class PhyMode : uint8_t { Legacy, Ht, Vht, He };
// Use the management capability generator for complete local IEs by 802.11 element ID, independent of peer
// negotiation.
extern "C" uint8_t wa_wifi_offer(const LocalPhy *,uint8_t id,uint8_t band,uint8_t width,uint8_t streams,
                                  uint8_t *dst,size_t length);
struct Ht {
    uint16_t flags;
    uint8_t ampdu,mask;
    bool active() const { return mask!=0; }
};
static_assert(sizeof(Ht)==4);

struct PeerOffer {
    uint32_t htChannel, vhtChannel, vhtCap;
    uint16_t htCap, vhtRx, vhtTx, vhtBasic;
    uint16_t heRx, heTx, heBasic, heRtsThres;
    uint8_t htMcs[2], htAmpdu, htValid;
    uint8_t vhtOp[3], vhtValid;
    uint8_t heMac[6], hePhy[11], hePeDuration, heBssColor, heWidth, heValid, hePad[3];
};
static_assert(sizeof(PeerOffer)==60);

struct DirectPeerCaps {
    uint32_t vhtCap=0;
    uint16_t htCap=0, vhtRx=0xffff, vhtTx=0xffff;
    uint8_t htMcs[2]{}, htAmpdu=0, htValid=0, vhtValid=0, pad=0;
    bool active() const { return htValid!=0; }
};
static_assert(sizeof(DirectPeerCaps)==16);

// Vendor-neutral negotiated PHY. *_RxMcs and *_TxMcs use local directions.
struct LinkPhy {
    uint32_t channel=0, vhtCap=0;
    uint16_t htCap=0, vhtRxMcs=0xffff, vhtTxMcs=0xffff;
    uint16_t heRxMcs=0xffff, heTxMcs=0xffff, heRtsThres=0;
    PhyMode mode=PhyMode::Legacy;
    uint8_t streams=1, htAmpdu=0, htMcs[2]{}, peerRxNss=1;
    uint8_t heMac[6]{}, hePhy[11]{}, hePeDuration=0, heBssColor=0, pad[3]{};
    ChannelSpec operating() const { return ChannelSpec::unpack(channel); }
    bool active() const { return mode!=PhyMode::Legacy; }
    bool he() const { return mode==PhyMode::He; }
    bool vht() const { return mode==PhyMode::Vht || (mode==PhyMode::He && operating().band==5); }
    bool bssColorEnabled() const { return he() && !(heBssColor & 0x80u) && (heBssColor & 0x3fu)!=0; }
    uint8_t bssColorValue() const { return bssColorEnabled() ? uint8_t(heBssColor & 0x3fu) : 0u; }
    static uint8_t mcsNss(uint16_t map, uint8_t limit) {
        if ((map & 3u) == 3u) return 0;
        uint8_t nss = 1;
        for (unsigned s = 1; s < 8; ++s) {
            const unsigned code = (unsigned(map) >> (s * 2)) & 3u;
            if (code == 3u) continue;
            if (s >= limit || nss != s) return 0;
            nss = uint8_t(s + 1);
        }
        return nss;
    }
    bool validFor(ChannelSpec base, bool permitted, bool qos, uint8_t localStreams) const {
        const auto ch = operating();
        if (!ch.valid() || ch.band != base.band || ch.primary != base.primary || !permitted ||
            localStreams < 1 || localStreams > 2 || streams < 1 || streams > localStreams ||
            peerRxNss < 1 || peerRxNss > localStreams)
            return false;
        if (active()) {
            if (!qos || !htMcs[0] || (localStreams < 2 && htMcs[1]) || htAmpdu > 31) return false;
            if (mode == PhyMode::Ht) {
                if (ch.widthMHz > 40) return false;
                const uint8_t htNss = htMcs[1] ? 2 : 1;
                return streams == htNss && peerRxNss == htNss &&
                       !vhtCap && vhtRxMcs == 0xffff && vhtTxMcs == 0xffff &&
                       heRxMcs == 0xffff && heTxMcs == 0xffff &&
                       !heBssColor && !hePeDuration && !heRtsThres;
            }
            if (mode == PhyMode::Vht) {
                if (base.band != 5 || (vhtCap & 0x0000000fu)) return false;
                const uint8_t rxNss = mcsNss(vhtRxMcs, localStreams);
                const uint8_t txNss = mcsNss(vhtTxMcs, localStreams);
                return rxNss && txNss && peerRxNss == txNss &&
                       streams == (rxNss > txNss ? rxNss : txNss) &&
                       heRxMcs == 0xffff && heTxMcs == 0xffff &&
                       !heBssColor && !hePeDuration && !heRtsThres;
            }
            if (mode == PhyMode::He) {
                if (ch.widthMHz > 80) return false;
                const uint8_t rxNss = mcsNss(heRxMcs, localStreams);
                const uint8_t txNss = mcsNss(heTxMcs, localStreams);
                if (!rxNss || !txNss || peerRxNss != txNss ||
                    streams != (rxNss > txNss ? rxNss : txNss))
                    return false;
                if (base.band == 5) {
                    return !(vhtCap & 0x0000000fu) &&
                           mcsNss(vhtRxMcs, localStreams) && mcsNss(vhtTxMcs, localStreams);
                }
                return !vhtCap && vhtRxMcs == 0xffff && vhtTxMcs == 0xffff;
            }
            return false;
        }
        return mode == PhyMode::Legacy && streams == 1 && peerRxNss == 1 &&
               !htCap && !htAmpdu && !htMcs[0] && !htMcs[1] && !vhtCap &&
               vhtRxMcs == 0xffff && vhtTxMcs == 0xffff &&
               heRxMcs == 0xffff && heTxMcs == 0xffff &&
               !heBssColor && !hePeDuration && !heRtsThres && ch == base;
    }
    Ht asHt() const { return active() ? Ht{htCap,htAmpdu,htMcs[0]} : Ht{}; }
    static LinkPhy legacy(ChannelSpec ch) {
        LinkPhy out{};
        out.channel=ch.packed();
        return out;
    }
    static LinkPhy fromHt(ChannelSpec ch,const Ht &ht) {
        LinkPhy out=legacy(ch);
        if (!ht.active()) return out;
        out.mode=PhyMode::Ht;
        out.htCap=ht.flags;
        out.htAmpdu=ht.ampdu;
        out.htMcs[0]=ht.mask;
        return out;
    }
};
static_assert(sizeof(LinkPhy)==48 && offsetof(LinkPhy,mode)==20 && offsetof(LinkPhy,peerRxNss)==25 &&
              offsetof(LinkPhy,heMac)==26 && offsetof(LinkPhy,heBssColor)==44);

struct Profile {
    uint8_t bssid[6], name[32], channel;
    int8_t signal;
    uint8_t length, dtim;
    Protection protection;
    uint8_t transition;
    // Bit order in Mbps is 1, 2, 5.5, 11, 6, 9, 12, 18, 24, 36, 48, 54.
    uint16_t interval, capability, rates, basicRates, rsnBytes;
    uint8_t rsn[257], wmm;
    Ht ht;
    PeerOffer offer;
};
static_assert(sizeof(Profile) == 376 && offsetof(Profile,ht)==312 && offsetof(Profile,offer)==316 &&
              offsetof(Profile, basicRates) == 50 && offsetof(Profile, rsn) == 54);

enum class Action : uint8_t { Auth = 1, Associate, Leave, Doze, Awake };
enum class Received : uint8_t { Skip, Auth, Associate, Leave, Key, Data };

struct Reply {
    uint16_t status, aid, bytes, sequence;
    Received kind;
    uint8_t group, tid, encrypted;
};
static_assert(sizeof(Reply) == 12 && offsetof(Reply, kind) == 8);

// Hardware or group authentication verified integrity and removed IV and MIC. Borrow only during this call.
struct Security {
    uint64_t pn;
    uint8_t decrypted, key, validPn, split;
    uint8_t pad[4];
};
struct Replay {
    uint64_t pn[5][17];
    uint16_t sequence[17];
    uint8_t enabled, pad[5];
};
static_assert(sizeof(Replay) == 720 && sizeof(Security) == 16);

enum class Payload : uint8_t { Other, Arp, Configure, Lease, Neighbor, Ip4, Ip6 };
inline bool priority(Payload kind) {
    return kind==Payload::Arp || kind==Payload::Configure || kind==Payload::Neighbor;
}

struct LeaseTracker {
    uint8_t xid[4], client[6], pending;
};
static_assert(sizeof(LeaseTracker) == 11);
extern "C" {
uint8_t wa_wifi_lease(LeaseTracker *, const uint8_t *, size_t, bool);
Ht wa_wifi_ht(const uint8_t *,size_t,uint8_t primary);
#ifdef WA_BA_PROBE
uint32_t wa_wifi_ht_evidence(const uint8_t *,size_t,uint8_t);
#endif
Payload wa_wifi_traffic(const uint8_t *, size_t);
uint8_t wa_wifi_profile(const uint8_t *, size_t, uint8_t, int8_t, Profile *);
size_t wa_wifi_manage_wide(const Profile *, const uint8_t *, Action, uint16_t, const LocalPhy *,
                           uint8_t maxWidth, uint8_t maxStreams, bool allowVht, bool allowHe,
                           uint8_t *, size_t, const uint8_t *previous=nullptr);
void wa_wifi_negotiate(const PeerOffer *, const uint8_t *, size_t, uint32_t homeSpec, const LocalPhy *,
                       uint8_t maxWidth, uint8_t maxStreams, bool allowVht, bool allowHe,
                       bool (*permits)(const void *, uint32_t), const void *, LinkPhy *out);
bool wa_wifi_parse_direct_caps(const uint8_t *, size_t, const uint8_t *, size_t, DirectPeerCaps *out);
void wa_wifi_negotiate_direct(uint32_t targetSpec, const DirectPeerCaps *, const LocalPhy *,
                              uint8_t maxStreams, bool allowVht, LinkPhy *out);
size_t wa_wifi_send(const Profile *, const uint8_t *, const uint8_t *, size_t, bool, bool,
                    uint16_t, uint8_t *, size_t, uint8_t tid=16);
Reply wa_wifi_read(const Profile *, const uint8_t *, const uint8_t *, size_t,
                   const Security *, Replay *, uint8_t *, size_t, bool preview=false);
uint8_t wa_wifi_installed(Replay *, bool group, uint8_t id, uint64_t floor);
}
}

namespace wa {
enum class Phase : uint8_t { Idle, Auth, Associate, Wait, Online };
enum class Work : uint8_t {
    None, Auth, Associate, Bind, Publish, Reject, Left, NoReply, NoKey, NoBeacon, Invalid
};
struct Mlme {
    uint64_t due, lastBeacon;
    Phase phase;
    uint8_t attempts, secure, pad[5];
};
static_assert(sizeof(Mlme) == 24);
extern "C" Work wa_wifi_next(Mlme *, uint64_t, const Reply *, bool);
extern "C" void wa_wifi_sent(Mlme *, uint64_t);
}
