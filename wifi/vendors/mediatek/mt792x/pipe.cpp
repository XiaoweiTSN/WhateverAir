#include "pipe.hpp"
#include "command_header.hpp"
#include "phy.hpp"
#include "registers.hpp"
#include "plan.hpp"

namespace wa::mt792x {
namespace {
unsigned read16(const uint8_t *p) { return p[0] | unsigned(p[1]) << 8; }
uint32_t read32(const uint8_t *p) { return read16(p) | uint32_t(read16(p + 2)) << 16; }
}

bool Pipe::fail(const char *why) {
    if (!failed) {
        radio.boot.result = why;
        trace.faultCid = trace.lastCid;
        trace.faultExt = trace.lastExt;
        trace.faultEvent = trace.lastEvent;
        ++trace.errors;
    }
    failed = true;
    return false;
}

bool Pipe::release(const uint8_t *data, unsigned length) {
    if (length < 8) return fail("short-tx-free");
    const auto n = read16(data);
    const auto count = read16(data + 2) & 1023;
    if (n < 8 || n > length || (n & 3) || count > (n - 8) / 4) return fail("tx-free-size");
    // PAIR updates WCID without counting as a completion. Validate the entire batch before reporting any
    // results.
    unsigned end = 8;
    for (unsigned left = count; left; end += 4) {
        if (end + 4 > n) return fail("tx-free-count");
        if (!(data[end + 3] & 0x80)) --left;
    }
    unsigned wcid=0;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.pair=false;
#endif
    for (unsigned off = 8; off < end; off += 4) {
        const auto word = read32(data + off);
        if (word & 0x80000000u) {
            wcid=(word>>14)&0x3ff;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            visit.pair=true; // PAIR can set WCID zero. A nonzero test cannot establish presence.
#endif
            continue;
        }
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        visit.freeWord=word;
#endif
        sink.txDone({word,wcid});
        ++trace.returned;
    }
    return true;
}

bool Pipe::reply(const WaMtkRx &m, [[maybe_unused]] const uint8_t *data, unsigned size) {
    trace.lastEvent = m.event;
    if (m.kind == WaRxKind::FirmwareFault) return fail("firmware-fault");
    if (m.kind == WaRxKind::Done) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (visit.slice && size>=36u+m.size) visit.slice->detail(data+36,m.size);
#endif
#ifdef WA_RADIO_PROBE
        if (probe && size>=36u+m.size) probe->detail(data+36,m.size);
#endif
        sink.scanDone(m);
        return true;
    }
    if (!waiting || waiting != m.seq) { ++trace.duplicate; return true; }
    if (m.kind == WaRxKind::BadEvent || size < 36) return fail("ack-format");
    // EXT matches event, sequence and optional echoed command ID for one outstanding command. Require
    // complete RTS and BSS power replies.
    if (unified) {
        if (m.event != 1) { ++trace.duplicate; return true; }
        if (m.size < 8 || m.command != expected) return fail("uni-cid");
    } else {
        if (m.kind != WaRxKind::Ack && m.kind != WaRxKind::Rejected) {
            ++trace.duplicate;
            return true;
        }
        if (m.command && m.command != expected) return fail("ext-cid");
    }
    if (optional && m.size != 8) return fail("ack-format");
    trace.lastStatus = m.status;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.reply(m.status);
#endif
    waiting = 0;
    if (trace.lastStatus && !optional) return fail("command-rejected");
    accepted = true;
    ++trace.acks;
    return true;
}

#if defined(WA_BA_PROBE) || (defined(WA_AWDL) && defined(WA_EVENT_PROBE))
namespace {
unsigned probeOffset(const uint8_t *d,unsigned length,unsigned start) {
    if (length<24) return 0;
    const unsigned total=read16(d);
    if (total>length || (d[9]&0x20)) return 0;
    const unsigned groups=d[5]&0xf8u;
    // Use decoder bounds for valid pages. On errors inspect only declared RXD bytes. Stop at unknown groups
    // and never decode encrypted content as Action categories.
    unsigned offset=start;
    if (!offset) {
        if ((groups&0xa0)==0x80) return 0;
        offset=24+((groups&0x40) ? 16 : 0)+((groups&8) ? 16 : 0)+((groups&16) ? 8 : 0)
              +((groups&32) ? ((groups&128) ? 80 : 8) : 0)+2*(d[9]>>6);
    }
    return offset>=24 && offset<=total && total-offset>=24 ? offset : 0;
}
uint32_t descriptorErrors(const uint8_t *d) {
    return uint32_t(d[7]&0x1e) | (uint32_t(d[10]&0x80)<<8) | (uint32_t(d[11]&11)<<16);
}
}
#endif

#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
void DirectRxProbe::page(const uint8_t *d,unsigned length,unsigned start) {
    // Translated pages lack original address 3 and cannot establish direct interface ownership.
    if (length>=24 && read16(d)>=24 && read16(d)<=length && (d[9]&0x20)) { ++translated; return; }
    const auto offset=probeOffset(d,length,start);
    if (!offset) return;
    const auto *p=d+offset;
    if ((*p!=8 && *p!=0x88) || (p[1]&3)) return;
    ++noDs;
    const auto size=read16(d)-offset;
    if (!matches(p,size)) return;
    ++candidates;
    if (p[4]&1) ++group;
    else ++unicast;
    qos+=*p==0x88;
    protectedCount+=!!(p[1]&0x40);
    split+=!!(d[16]&3);
    // Count translated pages separately at entry. Record only raw candidate RXD outcomes here.
    if (d[11]&2) {
        if (start) ++rawHintOk;
        else ++rawHintRejected;
    }
    if (!start) { ++malformed; lastError=descriptorErrors(d); }
    lastSize=size;
    lastChannel=d[13];
    lastFlags=p[1];
    lastGroups=d[5]&0xf8;
    lastSecurity=d[6] | (uint32_t(d[7]&1)<<8) | (uint32_t(d[16]&3)<<9);
}
#endif

#ifdef WA_BA_PROBE
void BaRxProbe::page(const uint8_t *d,unsigned length,unsigned start) {
    const auto offset=probeOffset(d,length,start);
    if (!offset || d[offset]!=0xd0) return;
    const unsigned total=read16(d);
    const unsigned groups=d[5]&0xf8u;
    ++actions;
    const auto *p=d+offset;
    if (!start) {
        ++malformed;
        lastError=descriptorErrors(d);
    }
    if (p[1]&0x40) { ++protectedCount; return; }
    const unsigned header=(p[1]&0x80) ? 28 : 24;
    if (total-offset<header+2 || p[header]!=3 || p[header+1]>2) return;
    if (!p[header+1]) ++requests;
    else if (p[header+1]==1) ++responses;
    else ++deletes;
    lastSize=total-offset;
    lastChannel=d[13];
    lastFlags=p[1];
    lastGroups=groups;
    lastSecurity=(d[6]&31) | (unsigned(!!(d[6]&0x60))<<5) | ((d[16]&3u)<<6);
}
#endif

bool Pipe::consume(const uint8_t *data, unsigned length) {
    if (length < 4) { ++trace.malformed; return true; }
    const unsigned kind = data[3] >> 3;
    if (kind==0) {
        // Follow mt7921_mac_rx_check for TXS header and eight little-endian words per entry. Observe only.
        // TX_FREE returns pages.
        if (length<40 || (length-8)%32) { ++trace.malformed; return true; }
        for (unsigned off=8;off+32<=length;off+=32) {
            const auto *s=data+off;
            sink.txStatus(read32(s),(read32(s+8)>>16)&1023,s[15]);
        }
        return true;
    }
    if (kind == 6) return release(data, length);
    if (kind == 7 && (data[2] & 15) != 1)
        return reply(wa_mt7922_observe(data,length),data,length);
    if (kind == 2 || kind == 7 || kind == 8) {
        auto rx = wa_rx_frame(data, length);
        const bool bad=!rx.size || unsigned(rx.start)+rx.size>length;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        directProbe.page(data,length,bad ? 0 : rx.start);
#endif
#ifdef WA_BA_PROBE
        baProbe.page(data,length,bad ? 0 : rx.start);
#endif
#ifdef WA_RADIO_PROBE
        if (probe) probe->page(data,length,bad);
#endif
        if (bad) ++trace.malformed;
        else {
            ++trace.received;
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
            facts.read(data,rx.start);
#endif
            sink.frame(rx, data + rx.start);
        }
    }
    return true;
}

bool Pipe::poll(bool &empty, unsigned rounds) {
    if (failed || consuming || !radio.live()) return false;
    empty = false;
    // Keep empty=false when pausing the next batch. Continue receiving synchronous replies to avoid
    // deadlock.
    if (!holdNetwork && !sink.receiveReady() && !waiting) return true;
    auto &rings = radio.queues();
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.pollPrefix=0;
#endif
    constexpr uint8_t lanes[] = {0,4,2};
    for (unsigned i = 0; i < rounds; ++i) {
        bool work = false;
        for (auto lane : lanes) {
            // RX2 holds network data only. Under backpressure poll only RX0/RX4 for synchronous command
            // replies.
            if (lane==2 && holdNetwork) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
                // Sample only at normal RX2 polling points, including earlier RX4 events in this pass.
                visit.wakeSample(rings.networkPrefix());
#endif
                continue;
            }
            if (lane==2 && waiting && !sink.receiveReady()) continue;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            // Sample before reading DDONE to bound the earliest observed empty time.
            const auto check=lane==2 && visit.cost ? visit.now() : 0;
#endif
            const uint8_t *p;
            unsigned n;
            if (!rings.raw(lane,p,n)) return fail("runtime-rx");
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            if (lane==2 && !p) visit.network.emptyCheck=check;
            const auto malformed=trace.malformed;
#endif
            if (!p) continue;
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
            takenLane=lane;
            takenUs=rxNow ? rxNow() : 0;
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            visit.descriptor(lane,takenUs);
#endif
#ifdef WA_RADIO_PROBE
            if (probe) probe->descriptor(lane);
#endif
            consuming = true;
            const bool ok = consume(p, n);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            if (lane==2) {
                ++visit.network.pages;
                visit.network.malformed+=trace.malformed-malformed;
            }
#endif
            consuming = false;
            if (!rings.recycle(lane)) return fail("runtime-recycle");
            if (!ok) return false;
#ifdef WA_AWDL
            if (lane==2 && beforeRetry) --beforeRetry;
#endif
            if (!holdNetwork && !sink.receiveReady() && !waiting) return true;
            work = true;
        }
        if (!work) { empty = true; break; }
    }
    return true;
}

#ifdef WA_RADIO_PROBE
void Pipe::observeCancel() {
    if (!probe || !probe->cancel()) return;
    const auto pending=radio.queues().readyPrefix();
    probe->queued(pending.rx0,pending.rx2,pending.rx4);
}
#endif

bool Pipe::drained(bool &empty) {
    rom::RxProgress progress{};
    if (!radio.queues().drained(progress, empty)) return fail("runtime-drain");
#ifdef WA_RADIO_PROBE
    if (!empty && probe) probe->waiting(progress.lane,progress.available,progress.device!=progress.tail);
#endif
    return true;
}

bool Pipe::ready() {
    auto &bus = radio.bus();
    uint32_t own, state, dma;
    return (!failed && radio.live() && bus.read(reg::power,own) && !(own & reg::sync) &&
            bus.read(reg::firmwareStatus,state) && (state & reg::n9Ready) == reg::n9Ready &&
            bus.read(reg::dma,dma) && (dma & (reg::extended|reg::dmaEnable)) == reg::dmaEnable)
           || fail("runtime-not-ready");
}

uint8_t Pipe::next() {
    sequence = sequence % 15 + 1;
    return sequence;
}

bool Pipe::issue(unsigned length, bool ack) {
    if (failed || waiting || consuming || sink.stopping() || !ready()) return false;
    accepted = false;
    waiting = ack ? sequence : 0;
    trace.lastStatus = UINT32_MAX;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.submitting(sequence);
#endif
    if (!radio.queues().command(buffer,length,trace)) return fail("runtime-tx");
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.sent();
#endif
    if (!ack) return true;
    for (unsigned tick = 0; tick <= 1000; ++tick) {
        bool idle = false;
        if (!poll(idle)) return false;
        if (accepted) return true;
        if (sink.stopping()) return fail("stopping");
        if (tick < 1000) {
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            const auto start=visit.current ? visit.now() : 0;
#endif
            radio.bus().sleepMs(1);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
            visit.slept(start);
#endif
        }
    }
    return fail("reply-timeout");
}

SettingResult Pipe::linkSetting(bool power,const uint8_t (&payload)[12]) {
    if (optional || waiting || consuming) return {Setting::Fault};
    optional=true;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.measuring(power ? (payload[8] ? CostTrace::powerOn : CostTrace::powerOff) : CostTrace::rts,
                    visit.operation);
#endif
    const bool result=power ? uni(2,payload,sizeof payload) : extended(0x3e,payload,sizeof payload);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.measured(result);
#endif
    optional=false;
    // Trust only a matched negative reply. Malformation, timeout and firmware loss still require reset.
    if (!result) return {Setting::Fault};
    return {trace.lastStatus ? Setting::Refused : Setting::Applied,true,trace.lastStatus};
}

bool Pipe::uni(uint8_t cid, const uint8_t *payload, unsigned size) {
    if (!payload || !size || size > sizeof(buffer)-48 || waiting || consuming) return false;
    auto *out = buffer;
    __builtin_memset(out, 0, 48);
    wire::put32(out, 0x41000000u | (size + 48));
    wire::put32(out + 4, 0x80010000);
    wire::put32(out + 32, (uint32_t(cid) << 16) | (size + 16));
    out[37] = 0xa0;
    out[39] = next();
    out[43] = 7;
    __builtin_memmove(out + 48, payload, size);
    unified = true;
    trace.lastCid = expected = cid;
    trace.lastExt = 0;
    const bool ok = issue(48 + size, true);
    // Clear keys from command scratch after replies, especially STA_REC_SECURITY.
    auto *bytes = static_cast<volatile uint8_t *>(out + 48);
    for (unsigned i = 0; i < size; ++i) bytes[i] = 0;
    return ok;
}

bool Pipe::extended(uint8_t ext, const uint8_t *payload, unsigned size) {
    if (!payload || !size || size > sizeof(buffer)-64 || !ext || waiting || consuming) return false;
    if (!wire::header(buffer,sizeof buffer,64+size,next(),0xed,ext,true)) return false;
    __builtin_memmove(buffer+64,payload,size);
    unified = false;
    trace.lastExt = expected = ext;
    trace.lastCid = 0xed;
    return issue(64+size,true);
}

bool Pipe::ce(uint8_t cid, const uint8_t *payload, unsigned size) {
    if (!payload || !size || size > sizeof(buffer)-64 || waiting || consuming) return false;
    if (!wire::header(buffer,sizeof buffer,64+size,next(),cid,0,true)) return false;
    if (payload != buffer+64) __builtin_memmove(buffer+64,payload,size);
    trace.lastCid = cid;
    trace.lastExt = 0;
    return issue(64+size,false);
}

bool Pipe::configure(unsigned address, uint32_t mask, uint32_t bits) {
    auto &bus = radio.bus();
    for (unsigned i=0; i<4; ++i) {
        uint32_t old, check;
        if (bus.read(address,old) && bus.write(address,(old & ~mask) | bits) &&
            bus.read(address,check) && (check & mask)==bits) return true;
        bus.sleepMs(1);
    }
    return fail("runtime-rx-setup");
}

bool Pipe::clearWtblAdm(unsigned count) {
    // Follow Linux mt7921_mac_wtbl_update. Clear WTBL admission counters individually and poll BUSY until
    // zero (about 5 ms maximum).
    auto &bus = radio.bus();
    for (unsigned idx = 0; idx < count; ++idx) {
        uint32_t old = 0;
        if (!bus.read(reg::wtblUpdate, old) ||
            !bus.write(reg::wtblUpdate,
                       (old & ~(reg::wtblUpdateIdx | reg::wtblUpdateBusy)) |
                       idx | reg::wtblAdmClear))
            return fail("wtbl-clear");
        bool cleared = false;
        for (unsigned wait = 0; wait <= 15; ++wait) {
            uint32_t state = 0;
            if (!bus.read(reg::wtblUpdate, state)) return fail("wtbl-clear");
            if (!(state & reg::wtblUpdateBusy)) {
                cleared = true;
                break;
            }
            if (wait < 10) radio.delayUs(10);
            else if (wait < 15) bus.sleepMs(1);
        }
        if (!cleared) return fail("wtbl-clear");
    }
    return true;
}

bool Pipe::tune(ChannelSpec ch, bool switching) {
    uint8_t info[76]{};
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    using V=VisitTrace;
    if (visit.operation)
        visit.command(visit.back ? (switching ? V::SwitchBack : V::PathBack) :
                                  (switching ? V::SwitchOut : V::PathOut));
#endif
    const bool ok=encodeChanInfo(ch, switching, info) &&
                  extended(switching ? 8 : 0x4e, info, sizeof info);
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    visit.finish(ok);
#endif
    return ok;
}

bool Pipe::mac(bool enabled) {
    uint8_t value[4] = {uint8_t(enabled)};
    return extended(0x46,value,sizeof value);
}

bool Pipe::filter() {
    // IPv6 and group key traffic need multicast after association. Restore RFCR on return since firmware
    // scans can reset it.
    return configure(reg::filter,reg::admit|reg::reject|reg::multicast,reg::reject);
}

bool Pipe::home(ChannelSpec channel, bool shortSlot, ChannelSpec from) {
    // Reuse same-band RX paths only with known position. Fully configure scans, initial association and
    // unknown recovery. Always update center, width, filtering and timing.
    if (!from.primary || from.band!=channel.band) {
        if (!tune(channel,false)) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
        if (visit.slice) visit.slice->path=visit.now();
#endif
#ifdef WA_RADIO_PROBE
        if (probe) probe->pathSet();
#endif
    }
    if (!tune(channel,true)) return false;
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    if (visit.slice) visit.slice->channel=visit.now();
#endif
#ifdef WA_RADIO_PROBE
    if (probe) probe->channelSet();
#endif
    return filter() && timing(channel.primary,shortSlot);
}

bool Pipe::applyDomain(const Region &r) {
    auto *out = buffer + 64;
    const auto capacity = sizeof buffer - 64;
    if (!ce(0x0f,out,domain(r,out,capacity))) return false;
    PowerEntry entries[96]{};
    const unsigned powerTotal = powerEntries(r, entries);
    if (!powerTotal) return false;
    for (unsigned i = 0; i < powerTotal;) {
        if (!ce(0x5d,out,powerTable(r,entries,powerTotal,i,out,capacity))) return false;
        radio.bus().sleepMs(1);
    }
    return true;
}

bool Pipe::start(const Region &r) {
    if (!radio.live() || !(radio.boot.bands & 2)) return false;
    if (radio.boot.sequence > 15) return false;
    sequence = uint8_t(radio.boot.sequence);
    static constexpr uint8_t efuse[4] = {0,1};
    static constexpr uint8_t awake[328] = {0,0,0,0,0,0,0,0,'K','e','e','p','F','u','l','l','P','w','r',' ','1'};
    if (!extended(0x21,efuse,sizeof efuse) || !ce(0xca,awake,sizeof awake) || !mac(true) || !applyDomain(r)) return false;
    constexpr auto limit = 480u << 3;
    // Follow Linux mt7921_mac_init / mt792x_mac_init_band for WTBL admission reset, TMAC VHT single-MPDU
    // lifetime limiting and instantaneous RCPI filtering. MT7922 firmware returns unsupported 0xfe for EXT
    // 0x3e (PROTECT_CTRL). Skip at startup. Table::setRts handles runtime requests with per-option
    // fallback.
    if (!tune(r.rules[0].primary,false) ||
        !configure(reg::mdp,reg::translation,0) || !configure(reg::mdpSize,reg::rxLength,limit) ||
        !clearWtblAdm(reg::wtblSize) ||
        !configure(reg::tmacCtcr0,reg::ctcr0Mask,reg::ctcr0Bits) ||
        !configure(reg::wfDma,reg::rxLength|reg::group5,limit) ||
        !configure(reg::wtblRscr,reg::rscrMask,reg::rscrBits) ||
        !filter()) return false;
    return interface(radio.address.bytes,true);
}

// Only complete matching negative replies establish non-application.
SettingResult Pipe::tryUni(uint8_t id,const uint8_t *bytes,unsigned n) {
    if (optional || waiting || consuming) return {Setting::Fault};
    optional=true;
    const bool ok=uni(id,bytes,n);
    optional=false;
    if (!ok) return {Setting::Fault};
    return {trace.lastStatus ? Setting::Refused : Setting::Applied,true,trace.lastStatus};
}

#ifdef WA_AWDL
SettingResult Pipe::directCommand(uint8_t id,const uint8_t *bytes,unsigned n) {
    if (optional || waiting || consuming || !bytes || n<8 || bytes[0]!=1 ||
        (id!=2 && id!=3)) {
#ifdef WA_EVENT_PROBE
        visit.finish(false);
#endif
        return {Setting::Fault};
    }
    const auto result=tryUni(id,bytes,n);
#ifdef WA_EVENT_PROBE
    visit.finish(result.state!=Setting::Fault);
#endif
    return result;
}

SettingResult Pipe::secondary(const uint8_t (&address)[6],bool enable) {
    // Follow archived mt7921_mcu_awdl_dev_update. Change only OMAC 1, preserving STA BSS and group keys.
    if (optional || waiting || consuming) return {Setting::Fault};
    uint8_t device[16]{1};
    device[6]=12;
    device[8]=enable;
    __builtin_memcpy(device+10,address,6);
    return tryUni(1,device,sizeof device);
}
#endif

bool Pipe::interface(const uint8_t (&address)[6],bool enable) {
    // Switch only without association, pending scan or in-flight data. Disable BSS before OMAC.
    uint8_t device[16] = {};
    device[6] = 12;
    device[8] = enable;
    __builtin_memcpy(device+10,address,6);
    uint8_t base[36] = {};
    base[6] = 32;
    base[8] = enable;
    base[12] = base[14] = base[16] = 1;
    base[24] = base[30] = 19;
    if (!enable) return uni(2,base,sizeof base) && uni(1,device,sizeof device);
    return uni(1, device, sizeof device) && uni(2, base, sizeof base);
}
} // namespace wa::mt792x
