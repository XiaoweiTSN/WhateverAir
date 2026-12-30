#include "station.hpp"
#include "command_header.hpp"

namespace wa::mt792x {
namespace {
constexpr unsigned txwi = 64;
constexpr unsigned actionMax = 24 + 2304;
static_assert(actionMax <= Transfer::pageBytes - txwi);

// TXD uses the on-air receiver. STA Ethernet multicast still targets the AP's unicast address.
bool usesMapping(Kind k) {
    return k!=Kind::Announcement && k!=Kind::UnicastMI && k!=Kind::DirectGroup;
}

bool valid(Ticket task,const uint8_t *p,unsigned n) {
    const bool direct=task.path.interface==Interface::Direct;
    if ((p[4]&1) && !direct) return false;
    if ((p[1]&3)==3 || (p[1]&0x80)) return false; // Four-address and HT Control fields are absent.
    if (task.withoutTid)
        return !direct && task.kind==Kind::Network && p[0]==8 && (p[1]&3)==1 && n>=32;
    if (p[0]==0x88)
        return task.kind==Kind::Network && n>=26 && (p[24]&15)==task.path.tid;
    if (p[0]==0xd0) {
        if (task.kind!=Kind::Action || n<26) return false;
        if (p[24]!=3) return direct && !task.path.tid;
        if (p[4]&1) return false;
        if (p[25]==0) return n>=33 && ((p[27]>>2)&15)==task.path.tid;
        if (p[25]==1) return n>=33 && ((p[29]>>2)&15)==task.path.tid;
        return p[25]==2 && n>=30 && p[27]>>4==task.path.tid;
    }
    if (task.path.tid) return false;
    if (p[0]==8) return task.kind==Kind::Network || task.kind==Kind::Address ||
                        task.kind==Kind::Eapol || task.kind==Kind::Confirm || task.kind==Kind::GroupAck;
    if (direct) return false;
    return (p[0]==0xb0 && task.kind==Kind::Auth) ||
           ((p[0]==0 || p[0]==0x20) && task.kind==Kind::Associate) ||
           (p[0]==0xc0 && task.kind==Kind::Leave) || (p[0]==0x48 && task.kind==Kind::Power);
}

void descriptor(uint8_t *p,uint32_t base,unsigned token,Ticket task,unsigned wcid,uint16_t basic,
                const uint8_t *frame,unsigned n,bool aggregate,uint8_t directTries,bool directRa,
                bool dualStream) {
    const auto kind=task.kind;
    const bool group=frame[4]&1, qos=frame[0]==0x88;
    const bool addBa=frame[0]==0xd0 && frame[24]==3 && !frame[25];
    // Eight TXD words precede four MSDU IDs and two scatter pointer pairs. The frame and TXWI share one
    // page.
    const auto type = uint32_t((frame[0] >> 2) & 3);
    const auto sub = uint32_t(frame[0] >> 4);
    constexpr uint8_t hardwareQueue[]={1,0,2,3};
    const auto queue=kind==Kind::Network ? hardwareQueue[unsigned(task.path.category())] : 3u;
    const bool directFrame=directTries || !usesMapping(kind);
    const bool fixed = (directFrame && !directRa) || (kind != Kind::Network && kind != Kind::Address);
    __builtin_memset(p, 0, txwi);
    wire::put32(p, (queue << 25) | (n + 32));
    const uint32_t tid=task.withoutTid ? 0 : task.path.tid;
    wire::put32(p+4, 0x80020000u | ((qos ? 13u : 12u)<<11) | (tid<<20) | wcid);
    wire::put32(p+8, (type << 4) | sub | (group ? 1u<<10 : 0) | (fixed ? 0x80002000u : 0));
    const bool allow=aggregate && qos && !group && kind==Kind::Network;
    const auto attempts=task.attempts && task.attempts<=31 ? unsigned(task.attempts) : Transmitter::defaultAttempts;
    wire::put32(p+12, (allow ? 0u : 1u << 28) | (attempts << 11) | (frame[1] & 0x40 ? 2u : 0u) |
                        (kind == Kind::Power ? 1u << 29 : 0));
    if (group) p[12]|=1;
#ifdef WA_AWDL
    if (directFrame) {
        p[7]|=1; // TXD1 OWN_MAC = 1
        // Connac2x TXD2[23:16] has a minimum nonzero lifetime of 64 TU. PP may add 32 TU. Limit expired
        // direct traffic only. Still await actual TX_FREE before switching. Leave STA and PM unchanged.
        p[10]=1;
        // Send multicast once. Unicast keeps ACKs and direct retry limits. Direct QoS unicast with TX BA
        // uses firmware RA, hardware sequences and A-MPDU (BA_DISABLE=0, SN_VALID=0).
        const auto tries=group ? 1u : (directTries && directTries<=7 ? unsigned(directTries) : 7u);
        if (allow) {
            wire::put32(p+12,tries<<11);
        } else {
            const auto sn=(uint32_t(frame[22])|(uint32_t(frame[23])<<8))>>4;
            wire::put32(p+12,0x90000000u|(tries<<11)|uint32_t(group)|(sn<<16));
        }
    }
#endif
    wire::put32(p+20,1 | (addBa ? 1u<<14 : 0));
    if (fixed) {
        // Use the AP's lowest permitted basic rate. Even 2.4 GHz can be OFDM-only.
        constexpr uint8_t hw[]={0,1,2,3,0x4b,0x4f,0x4a,0x4e,0x49,0x4d,0x48,0x4c};
        constexpr unsigned order[]={0,1,2,4,5,3,6,7,8,9,10,11};
        for (auto i:order) if (basic & (1u<<i)) {
            wire::put32(p+24,4 | (uint32_t(hw[i])<<16));
            break;
        }
    }
    // Per Linux mt76, dual-chain fixed rates use TXD7 SPE_IDX=24 (band 0) and TXD6 SPE_ID_IDX=0 so Connac2
    // sends management, authentication, PM and announcements beyond WF0 alone.
    const uint32_t speIdx = fixed && dualStream ? (24u << 11) : 0u;
    wire::put32(p+28, (type << 20) | (sub << 16) | speIdx);
    wire::put32(p+32, token | 0x8000);
    wire::put32(p+40, base + txwi);
    wire::put32(p+44, n | 0x8000);
    __builtin_memcpy(p+txwi,frame,n);
}
}

Offer Transmitter::send(Ticket task, uint64_t now, uint8_t channel,
                        uint16_t basic, const uint8_t *p, unsigned n,unsigned depth) {
    if (fault || !device.live() || !task.flow().valid() || !region.permits(channel) || !p ||
        !basic || (basic & (channel>14 ? 0xf00f : 0xf000)) ||
        n < 24 || n > Transfer::pageBytes - txwi) return Offer::Fault;
    const auto wcid=mappings.find(task.flow()).unicast;
    if (!wcid || !usesMapping(task.kind) || !valid(task,p,n)) return Offer::Drop;
    return queueFrame(task,now,wcid,basic,p,n,depth);
}

#ifdef WA_AWDL
Offer Transmitter::direct(Ticket t,uint64_t now,uint8_t ch,const uint8_t (&local)[6],
                          const DirectTable &peers,const uint8_t *p,unsigned n,uint8_t tries,
                          uint32_t airUs,unsigned depth) {
    if (fault || !device.live()) return Offer::Fault;
    const unsigned minLen=t.kind==Kind::Action ? 30u : (p && *p==0x88 ? 42u : 40u);
    if (!tries || tries>7 || !t.owner || !t.serial || !region.permits(ch) || !p || n<minLen || n>(t.kind==Kind::UnicastMI ? actionMax : 1552u) ||
        p[1] || (p[22]&15) || __builtin_memcmp(p+10,local,6)) return Offer::Drop;
    if (t.kind==Kind::Network) {
        const auto id=mappings.find(t.flow()).unicast;
        const bool qos=*p==0x88;
        if ((!qos && *p!=8) || (p[4]&1) || !id || !peers.matches(t.flow(),ch,p)) return Offer::Drop;
        const bool htPeer=peers.peerPhy(t.flow()).active();
        if (qos && (!htPeer || (p[24]&15)!=t.path.tid)) return Offer::Drop;
        // After 2.4 GHz WCID rebuild, start QoS unicast at OFDM 6 Mbps with sequence and ACKs intact.
        // Resume firmware rate selection and aggregation once that TID establishes TX BA.
        const bool ra=qos && (ch>14 || mappings.aggregate(t.flow()));
        return queueFrame(t,now,id,1u<<4,p,n,depth,tries,airUs,ra);
    }
    if (t.kind==Kind::Action) {
        const auto id=mappings.find(t.flow()).unicast;
        if (!id || !valid(t,p,n) || p[24]!=3 || !peers.matches(t.flow(),ch,p)) return Offer::Drop;
        return queueFrame(t,now,id,1u<<4,p,n,dataBudget,tries,airUs,false);
    }
    if (!(t.path==Path{})) return Offer::Drop;
    if (t.kind==Kind::UnicastMI) {
        constexpr uint8_t signature[]={127,0,23,242,8,16,3};
        if ((p[4]&1) || *p!=0xd0 || __builtin_memcmp(p+24,signature,7)) return Offer::Drop;
    } else if (t.kind!=Kind::DirectGroup || *p!=8 || !(p[4]&1)) return Offer::Drop;
    return queueFrame(t,now,19,1u<<4,p,n,dataBudget,tries,airUs,false);
}

Offer Transmitter::announce(Ticket task,uint64_t now,uint8_t channel,const uint8_t (&address)[6],
                            const uint8_t *p,unsigned n,uint32_t airUs) {
    if (fault || !device.live()) return Offer::Fault;
    constexpr uint8_t all[]={255,255,255,255,255,255};
    constexpr uint8_t signature[]={127,0,23,242,8,16};
    if (task.kind!=Kind::Announcement || !task.owner || !task.serial || !(task.path==Path{}) ||
        !region.permits(channel) || !p || n<40 || n>actionMax || p[0]!=0xd0 || p[1] ||
        (p[22]&15) || __builtin_memcmp(p+4,all,6) || __builtin_memcmp(p+10,address,6) ||
        __builtin_memcmp(p+24,signature,6) || (p[30]!=0 && p[30]!=3)) return Offer::Drop;
    // Reserve MT7922 group ID 19. Broadcasts share direct airtime without consuming direct queue depth.
    return queueFrame(task,now,19,1u<<4,p,n,dataBudget,0,airUs);
}
#endif

Offer Transmitter::queueFrame(Ticket task,uint64_t now,uint8_t wcid,uint16_t basic,
                           const uint8_t *p,unsigned n,unsigned depth,uint8_t directTries,
                           uint32_t directAirUs,bool directRa) {
    if (task.kind==Kind::Network && !canAccept(task.flow(),depth)) return Offer::Busy;
    if (task.kind==Kind::DirectGroup && !roomForData()) return Offer::Busy;
    auto &rings = device.queues();
    // Low bits select the page. High bits distinguish recent duplicate completions. Only TX_FREE transfers
    // ownership.
    for (unsigned i = 0; i < limit; ++i) {
        const auto token = (cursor+i) & 8191u;
        const auto index = token & (limit-1);
        auto &slot = slots[index];
        if (slot.task.owner) continue;
        const auto page = rings.dataPage(index);
        if (!page.cpu) return Offer::Fault;
        descriptor(static_cast<uint8_t *>(page.cpu),page.io,token,task,wcid,basic,p,n,
                   usesMapping(task.kind) && mappings.aggregate(task.flow()),directTries,directRa,
                   device.boot.streams > 1);
        // Follow mt7921e_tx_prepare_skb at quarter-second intervals. Preserve firmware PIDs 0, 1 and 2.
        const bool sample=task.kind==Kind::Network && task.path.interface==Interface::Station &&
            (task.owner!=sampledOwner || (now>=sampledAt && now-sampledAt>=250000));
        const auto pid=uint8_t(lastPid<127 ? lastPid+1 : 3);
        if (sample) wire::put32(static_cast<uint8_t *>(page.cpu)+20,0x400u|pid);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        // Read actual attempt count from final TXD3 before publication. Never reread the DMA page
        // afterward.
        const auto *txd=static_cast<const uint8_t *>(page.cpu);
        const auto tries=uint8_t(txd[13]>>3);
        const auto mode=uint8_t((!(txd[11]&128u)) | (unsigned(!(txd[15]&16u))<<1));
        const CostTrace::Plan plan{uint16_t(n),uint16_t(directAirUs),uint8_t(depth),
                                   uint8_t(pendingDirect),txd[10],mode};
#endif
        bool full = false;
        if (!rings.pushData(index,txwi,full)) {
            fault = true;
            return Offer::Fault;
        }
        if (full) {
            // DMA head may stall after firmware returns every token, leaving no TX_FREE timeout. Time
            // persistent full rings within the same session only. Clear on first success.
            if (blockedOwner!=task.owner) {
                blockedOwner=task.owner;
                blockedSince=now;
            } else if (now>=blockedSince && now-blockedSince>=5000000) {
                device.boot.result="tx-ring-stalled";
                fault=true;
                return Offer::Fault;
            }
            break;
        }
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (visit && visit->operation && (directTries || !usesMapping(task.kind) || task.kind==Kind::Power))
            visit->submitted(uint16_t(token),wcid,uint8_t(task.kind),tries,task.kind==Kind::Power && (p[1]&0x10));
        if (visit && (task.kind==Kind::Power || task.kind==Kind::Announcement))
            visit->homeSubmitted(uint16_t(token),wcid,task.serial,tries,task.kind==Kind::Announcement,p[1]&0x10);
        if (visit && !directTries && (task.kind==Kind::Network || task.kind==Kind::Address)) {
            visit->network.stationSubmit=visit->now();
            if (task.kind==Kind::Network) visit->stationTx[index]={wcid,tries};
        }
        if (visit && task.probeId) visit->launched(task.probeId,uint16_t(token),wcid,tries,plan,task.probeEpoch,task.probeSlot);
#endif
        blockedOwner=0;
        if (sample) {
            lastPid=pid;
            sampledWcid=uint8_t(wcid);
            sampledOwner=task.owner;
            sampledAt=now;
        }
        slot = {task,now,uint16_t(token),wcid,uint8_t(depth),directTries!=0,directAirUs};
        if (slot.direct) ++pendingDirect;
        if (slot.airUs) pendingDirectAirUs+=slot.airUs;
        if (usesMapping(task.kind) && !mappings.retain(task.flow(),wcid)) { fault=true; return Offer::Fault; }
        cursor = token + 1;
        ++trace.pending;
        ++trace.accepted;
        if (task.kind == Kind::Network) {
            const auto outstanding=lanes.charge(task.flow(),depth);
            if (!outstanding) { fault=true; return Offer::Fault; }
        }
        return Offer::Queued;
    }
    ++trace.busy;
    return Offer::Busy;
}

bool Transmitter::status(uint32_t word,unsigned wcid,unsigned pid,uint64_t owner,TxMeasurement &out) {
    if (!owner || !wcid || wcid!=sampledWcid || sampledOwner!=owner || pid!=lastPid ||
        ((word>>23)&3)>1) return false;
    sampledWcid=0;
    if ((word&0x80070000u) || !device.live()) return false;
    const auto mode=(word>>6)&15u, index=word&63u, bw=(word>>29)&3u;
    TxRate rate{};
    if (mode<2) {
        constexpr uint8_t ofdm[]={96,48,24,12,108,72,36,18};
        constexpr uint8_t cck[]={2,4,11,22};
        if (mode==1 && index>=8 && index<16) rate.legacy=ofdm[index-8];
        else if (!mode && index<8) rate.legacy=cck[index&3];
        else return false;
    } else {
        // Accept only explicit full-width HE SU for 802.11ax. TXS lacks GI. Follow mt7921_mac_sta_poll and
        // read the matching width from current WTBL DW7. Never access another window for stale entries.
        if ((mode!=2 && mode!=3 && mode!=4 && mode!=8) || wcid>=128 || bw>2) return false;
        if ((mode==8 && index>11) || (mode==4 && index>9) || (mode<=3 && index>31)) return false;
        uint32_t info=0;
        if (!device.bus().read(0x38000u+(wcid<<8)+28,info) || info==0xffffffffu) return false;
        rate.mode=mode==8 ? PhyMode::He : mode==4 ? PhyMode::Vht : PhyMode::Ht;
        auto nss=((word>>10)&7)+1;
        if ((word&8192) && nss>1) nss/=2;
        rate.streams=uint8_t(mode<=3 ? index/8+1 : nss);
        rate.widthMHz=uint8_t(20u<<bw);
        rate.mcs=uint8_t(index);
        if (mode==8) {
            const auto gi=(info>>(24+2*bw))&3u;
            if (gi==3) return false;
            rate.giNs=uint16_t(800u<<gi);
        } else rate.giNs=(info&(1u<<(12+bw))) ? 400 : 800;
    }
    out={sampledAt,rate};
    return rate.mbps()!=0;
}

bool Transmitter::release(unsigned token,bool ok,unsigned wcid,Ticket &out) {
    auto &slot = slots[token & (limit-1)];
    if (fault || !slot.task.owner || token != slot.token) {
        ++trace.stale;
        return false;
    }
    // Linux mt76 also returns MSDU tokens with optional PAIR. Zero is unassigned locally. Check the full
    // token even without PAIR.
    if (wcid && wcid!=slot.wcid) { ++trace.mismatch; return false; }
    if (!wcid) ++trace.unpaired;
    if (usesMapping(slot.task.kind) && !mappings.release(slot.task.flow(),slot.wcid)) { fault=true; return false; }
    out = slot.task;
    if (out.kind == Kind::Network) {
        // Matching TX_FREE releases the page even on transmission failure. Accept another ordinary packet
        // immediately.
        const auto outstanding=lanes.refund(out.flow());
        if (!outstanding) { fault=true; return false; }
    }
    if (slot.direct) --pendingDirect;
    if (slot.airUs) pendingDirectAirUs=pendingDirectAirUs>=slot.airUs ? pendingDirectAirUs-slot.airUs : 0;
    slot = {};
    --trace.pending;
    ++(ok ? trace.success : trace.failed);
    return true;
}

bool Transmitter::current(uint64_t now) const {
    if (fault) return false;
    if (trace.pending) for (const auto &slot : slots) {
        if (slot.task.owner && now >= slot.since && now-slot.since >= 5000000) {
            device.boot.result="tx-free-timeout";
            return false;
        }
    }
    return true;
}
}
