#include "station.hpp"
#include "qos.hpp"
#include "ba.hpp"
#include "phy.hpp"
#include "command_header.hpp"

namespace wa::mt792x {
namespace {
void put16(uint8_t *out, unsigned v) {
    out[0] = uint8_t(v);
    out[1] = uint8_t(v >> 8);
}

void tlv(uint8_t *ptr, unsigned tag, unsigned length) {
    put16(ptr,tag);
    put16(ptr+2,length);
}

void header(uint8_t *p,WcidPair ids,bool group,unsigned count) {
    p[1] = group ? ids.group : ids.unicast;
    put16(p+2,count);
    p[4] = 1;
    p[5] = group ? 14 : 0;
}

// Build STA_REC_WTBL RX entries separately per firmware-selected WCID. The interface entry uses AP BSSID
// and MUAR 14 with raw 802.11 headers. Clear with empty RESET_AND_SET only.
unsigned wtbl(uint8_t *p, const Network &ap, bool group, bool add) {
    if (!add) {
        tlv(p,13,12);
        p[4] = group ? ap.ids.group : ap.ids.unicast;
        p[5] = 1;
        put16(p+6,0);
        return 12;
    }
    auto *start = p;
    p[4] = group ? ap.ids.group : ap.ids.unicast;
    p[5] = 1;
    p += 12;
    tlv(p,0,20);
    __builtin_memcpy(p+4,ap.bssid,6);
    p[10] = group ? 14 : 0;
    p[13] = !group && ap.wmm.active;
    if (!group) put16(p+16, ap.aid);
    p += 20;
    tlv(p,1,12);
    p[5] = p[6] = p[7] = 1;
    p += 12;
    tlv(p,6,8);
    p[4] = p[6] = 1;
    p += 8;
    unsigned nested = 3;
    if (!group) {
        unsigned phyNested = 0;
        p += encodeWtblPhyTlvs(ap.phy, p, phyNested);
        nested += phyNested;
    }
    const auto bytes = unsigned(p - start);
    tlv(start,13,bytes);
    put16(start+6,nested);
    return bytes;
}
}

#include "direct_table.inc"

bool Pipe::timing(uint8_t ch, bool shortSlot) {
    // Association and scan return share timing. Wait one microsecond after ARB disables traffic per
    // mt792x_mac_set_timeing.
    auto &bus = radio.bus();
    constexpr unsigned arb = 0x20c80, aggregate = 0x20884;
    constexpr uint32_t pause = 3u << 8;
    uint32_t old, rate;
    if (!ready() || !bus.read(arb,old) || !bus.read(aggregate,rate)) return fail("timing-hold");
#ifdef WA_RADIO_PROBE
    if (probe) probe->beginHold();
#endif
    if (!bus.write(arb,old | pause)) return fail("timing-hold");
    radio.delayUs(1);
    const uint32_t slot = ch > 14 || shortSlot ? 9 : 20;
    const uint32_t sifs = ch > 14 ? 16 : 10;
    const uint32_t ifs = 360 | (2u << 10) | (sifs << 16) | (slot << 24);
    const bool wrote = bus.write(0x21090,231 | (41u << 16)) &&
                       bus.write(0x21094,60 | (28u << 16)) && bus.write(0x210a4,ifs) &&
                       bus.write(aggregate,(rate & ~0x1fffu) | (slot == 9 ? 0x49 : 3));
    if (!bus.write(arb,old & ~pause) || !wrote) return fail("timing-write");
#ifdef WA_RADIO_PROBE
    if (probe) probe->endHold();
#endif
    return true;
}

bool Table::peer(bool add, bool fresh) {
    // Initialize WTBL only during initial preparation or QoS enablement, always before key installation.
    const bool refresh = fresh || network.wmm.active;
    uint8_t body[288]{};
    auto *p = body + 8;
    unsigned count = 1;
    tlv(p,0,20);
    wire::put32(p+4,0x10002);
    p[8] = add ? 2 : 0;
    p[9] = add && network.wmm.active;
    put16(p+10,network.aid);
    __builtin_memcpy(p+12,network.bssid,6);
    p[18] = fresh ? 3 : 1;
    p += 20;
    if (add) {
        unsigned phyCount = 0;
        p += encodeStaPhyTlvs(network.phy, network.rates, network.basicRates, fresh, p, phyCount);
        count += phyCount;
    }
    if (refresh || !add) {
        p += wtbl(p,network,false,add);
        ++count;
    }
    header(body,network.ids,false,count);
    return pipe.uni(3,body,unsigned(p-body));
}

bool Table::groupPeer(bool add) {
    uint8_t body[60]{};
    header(body,network.ids,true,1);
    const unsigned size = wtbl(body+8,network,true,add);
    return pipe.uni(3,body,8+size);
}

bool Table::contention() {
    // Legacy associations use DCF. CE 0x1d receives actual contention windows with zero TXOP on all queues.
    // Use 11b parameters for CCK-only 2.4 GHz BSS. Apply after BSS setup.
    const bool cckOnly = network.channel <= 14 && !(network.rates & 0xff0);
    uint8_t edca[44]{};
    if (network.wmm.active) return encodeEdca(network.wmm,edca) && pipe.ce(0x1d,edca,sizeof edca);
    for (unsigned i = 0; i < 40; i += 10) {
        put16(edca+i,cckOnly ? 31 : 15);
        put16(edca+i+2,1023);
        put16(edca+i+6,2);
    }
    return pipe.ce(0x1d,edca,sizeof edca);
}

bool Table::prepare(const Network &ap) {
    if (present || !region.permits(ap.channel) || !ap.rates || !ap.interval || ap.aid || ap.wmm.active || ap.phy.active() ||
        (ap.rates & (ap.channel>14 ? 0xf00f : 0xf000)) || (ap.basicRates & ~ap.rates) ||
        (ap.bssid[0] & 1)) return false;
    if (!(ap.flow.path==Path{}) || !ap.ids.group || !mappings.assign(ap.flow,ap.ids)) return false;
    network = ap;
    const auto base = ChannelSpec(ap.channel);
    network.phy = LinkPhy::legacy(base);
    if (!pipe.home(base,ap.shortSlot) || !peer(true,true)) return false;
    present = true; return true;
}

bool Table::bss(bool add) {
    const auto operating = network.phy.operating();
    const bool low = network.channel <= 14;
    uint8_t body[44]{};
    tlv(body+4,0,32);
    body[8] = 1;
    wire::put32(body+12,0x10001);
    body[16] = !add;
    __builtin_memcpy(body+18,network.bssid,6);
    body[24] = body[30] = network.ids.group;
    put16(body+26,network.interval);
    body[28] = network.dtim;
    // phymode and nonht_basic_phy use different bit orders.
    const LinkPhy activePhy = add ? network.phy : LinkPhy::legacy(ChannelSpec(network.channel));
    body[29] = bssPhyMode(low, activePhy);
    body[32] = phyTypeBits(low, activePhy);
    const bool qos=add && network.wmm.active;
    if (qos) {
        tlv(body+36,15,8);
        body[40]=1;
    }
    if (!pipe.uni(2,body,qos ? 44 : 36)) return false;
    if (network.phy.he()) {
        uint8_t heReq[28]{};
        // Per Linux mt76_connac_mcu_uni_bss_he_tlv, BSS_INFO_HE_BASIC uses local HE TX MCS. Peer RX MCS
        // stays in STA_REC_HE / STA_REC_HE_V2.
        if (!encodeBssHe(network.phy, network.localHeTxMcs, add, heReq) ||
            !pipe.uni(2, heReq, sizeof heReq)) return false;
    }
    if (!add) return true;
    uint8_t rlm[20]{};
    if (!encodeRlm(operating, network.shortSlot, rlm) || !pipe.uni(2,rlm,sizeof rlm)) return false;
    // Follow Linux mt7921_mcu_uni_bss_ps. Explicitly set ps_state=0 (awake) on BSS 0 creation so
    // dynamicPower=false matches firmware regardless of defaults.
    constexpr uint8_t psOff[12]={0,0,0,0,21,0,8,0,0};
    if (!pipe.uni(2,psOff,sizeof psOff)) return false;
    dynamicPower=false;
    return true;
}

bool Table::bind(uint16_t aid,const Wmm &params,const LinkPhy &input,uint8_t localStreams) {
    const auto base = ChannelSpec(network.channel);
    LinkPhy resolved = input;
    if (!resolved.channel && !resolved.active()) resolved = LinkPhy::legacy(base);
    const auto operating = resolved.operating();
    if (!present || connected || !aid || aid > 2007 ||
        !resolved.validFor(base, region.permits(operating), params.active, localStreams)) return false;
    network.phy = resolved;
    network.localHeTxMcs = localStreams >= 2 ? 0xfffa : 0xfffe;
    network.aid = aid;
    network.wmm = params;
    if (operating != base && !pipe.home(operating,network.shortSlot)) return false;
    if (!bss(true) || !peer(true,false) || !contention() || !groupPeer(true)) return false;
    connected = true; return true;
}

bool Table::update(const Wmm &params) {
    if (!connected || !network.wmm.active || !params.active || !mappings.idle(network.flow)) return false;
    uint8_t edca[44]{};
    if (!encodeEdca(params,edca) || !pipe.ce(0x1d,edca,sizeof edca)) return false;
    network.wmm=params;
    return true;
}

Setting Table::aggregation(Agreement a,bool enable) {
    if (!connected || !network.phy.active() || !a.valid() || a.flow.owner!=network.flow.owner ||
        a.flow.path.interface!=Interface::Station || !mappings.matches(a.flow,network.ids.unicast)) return Setting::Fault;
    auto &current=agreements[a.transmit][a.flow.path.tid];
    if (enable ? current.epoch!=0 : !(current==a)) return Setting::Fault;
    // Update WTBL before STA_REC. Allow single-frame fallback only after explicit refusal before the first
    // enable write.
    struct Wtbl { uint8_t hdr[20], data[28]; } wt{};
    struct Sta { uint8_t hdr[8], data[12]; } sta{};
    static_assert(sizeof wt==48 && sizeof sta==20);
    if (!encodeBa(a,enable,network.bssid,wt.data,sta.data)) return Setting::Fault;
    header(wt.hdr,network.ids,false,1);
    tlv(wt.hdr+8,13,40);
    wt.hdr[12]=network.ids.unicast;
    wt.hdr[13]=2; // WTBL_SET preserves keys and rates.
    put16(wt.hdr+14,1);
    header(sta.hdr,network.ids,false,1);
    if (a.transmit && !enable && !mappings.permitAggregate(a.flow,false)) return Setting::Fault;
    const auto result=pipe.tryUni(3,reinterpret_cast<const uint8_t *>(&wt),sizeof wt).state;
    if (result!=Setting::Applied) return enable ? result : Setting::Fault;
    if (!pipe.uni(3,reinterpret_cast<const uint8_t *>(&sta),sizeof sta)) return Setting::Fault;
    current=enable ? a : Agreement{};
    if (a.transmit && enable && !mappings.permitAggregate(a.flow,true)) return Setting::Fault;
    return Setting::Applied;
}

bool Table::key(bool group, uint8_t id, const uint8_t *material) {
    uint8_t body[52]{};
    header(body,network.ids,group,1);
    tlv(body+8,17,material ? 44 : 8);
    body[12] = !material;
    if (material) {
        body[13] = 1;
        // Installation uses firmware mcu_cipher_type independently of RXD numbering.
        constexpr uint8_t mcuCcmp128 = 5;
        body[16] = mcuCcmp128;
        body[17] = 36;
        body[18] = id;
        body[19] = 16;
        __builtin_memcpy(body+20,material,16);
    }
    const auto ok = pipe.uni(3,body,material ? 52 : 16);
    for (volatile uint8_t &b : body) b = 0;
    return ok;
}

bool Table::install(bool group, uint8_t id, const uint8_t *temporal) {
    if (!connected || !temporal || (group ? id > 3 : id != 0)) return false;
    if (!key(group,id,temporal)) return false;
    keys |= group ? 2 : 1;
    return true;
}

SettingResult Table::setRts(uint16_t rts) {
    if (!connected || rts>2347) return {Setting::Fault};
    if (rtsThreshold==rts) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (pipe.visit.cost) ++pipe.visit.cost->rtsHits;
#endif
        return {Setting::Applied};
    }
    // Linux mt76_connac_mcu_set_rts_thresh uses control index 1 and band 0 for one radio.
    uint8_t body[12]={1};
    wire::put32(body+4,rts);
    wire::put32(body+8,2);
    const auto result=pipe.linkSetting(false,body);
    if (result.state==Setting::Applied) rtsThreshold=rts;
    return result;
}

SettingResult Table::setPowerSave(bool save) {
    if (!connected) return {Setting::Fault};
    if (dynamicPower==save) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        pipe.visit.cached(save);
#endif
        return {Setting::Applied};
    }
    // Linux mt7921_mcu_uni_bss_ps uses BSS 0 for STA.
    const uint8_t body[12]={0,0,0,0,21,0,8,0,uint8_t(save ? 2 : 0)};
    const auto result=pipe.linkSetting(true,body);
    if (result.state==Setting::Applied) dynamicPower=save;
    return result;
}

bool Table::clear() {
    if (connected && (setRts(2347).state!=Setting::Applied ||
                      setPowerSave(false).state!=Setting::Applied)) return false;
    if (!present) return true;
    if (!mappings.idle(network.flow)) return false;
    for (auto &direction:agreements) for (auto &agreement:direction)
        if (agreement.epoch && aggregation(agreement,false)!=Setting::Applied) return false;
    // Await every TX completion for this session. Reset on failed deletion before another session can use
    // the entry.
    if (((keys & 1) && !key(false,0,nullptr)) || ((keys & 2) && !key(true,0,nullptr)) ||
        (connected && (!groupPeer(false) || !bss(false))) || !peer(false,false)) return false;
    if (!mappings.remove(network.flow)) return false;
    network = {};
    present = connected = false;
    keys = 0;
    return true;
}
}
