#pragma once

#include "resident.hpp"
#include "radio_probe.hpp"
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
#include "visit_probe.hpp"
#endif
#include "bridge/region.hpp"
#include "bridge/description.hpp"
#include "bridge/wifi.hpp"

namespace wa::mt792x {
struct Rx {
    uint64_t pn;
    uint16_t wcid, start, size;
    uint8_t channel;
    int8_t signal;
    uint8_t cipher, key, hasPn, split, rawGroup, band, aggregation, phy;
    // RXD1.SEC_MODE uses mt76_cipher_type. Here 5 means WEP104.
    bool ccmp128() const { return cipher == 4 && !rawGroup; }
    bool isHt20() const { return phy == 0x11; }
    PhyMode phyMode() const { return PhyMode(phy & 3u); }
    uint8_t widthMHz() const { return (phy & 3u) ? uint8_t(20u << ((phy >> 2) & 3u)) : 0; }
    uint8_t rxStreams() const { return uint8_t((phy >> 4) & 3u); }
};
static_assert(sizeof(Rx) == 24 && offsetof(Rx, cipher) == 16 && offsetof(Rx, rawGroup)==20 &&
              offsetof(Rx, band)==21 && offsetof(Rx, aggregation)==22 && offsetof(Rx, phy)==23);
extern "C" Rx wa_rx_frame(const uint8_t *bytes, size_t size);

#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
// Match only the standard AWDL BSSID verified on Tahoe. Raw page statistics never affect admission.
struct DirectRxProbe {
    uint32_t version=2, translated=0, noDs=0, candidates=0, unicast=0, group=0;
    uint32_t qos=0, protectedCount=0, split=0, malformed=0, cipherDrops=0;
    uint32_t lastSize=0, lastChannel=0, lastFlags=0, lastGroups=0, lastSecurity=0, lastError=0, generation=0;
    uint32_t rawHintOk=0, rawHintRejected=0;
    static bool matches(const uint8_t *p,unsigned n) {
        const uint8_t bssid[]={0,0x25,0,0xff,0x94,0x73};
        return n>=24 && (*p==8 || *p==0x88) && !(p[1]&3) && !__builtin_memcmp(p+16,bssid,6);
    }
    void page(const uint8_t *data,unsigned length,unsigned start);
};
static_assert(sizeof(DirectRxProbe)==20*sizeof(uint32_t));
#endif

#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
// Follow Linux mt76/mt7921/mac.c and mt76_connac2_mac.h. Read Group 2 only from valid RXDs. U2M classifies
// addresses without proving ACK transmission.
struct RxFacts {
    uint32_t tick=0;
    uint8_t bss=0,addressType=0;
    bool hasTick=false;
    void read(const uint8_t *data,unsigned start) {
        *this={};
        if (start<24) return;
        bss=data[8]&63;
        addressType=data[14]&3;
        const unsigned offset=24+((data[5]&0x40) ? 16 : 0)+((data[5]&8) ? 16 : 0);
        if ((data[5]&16) && offset+8<=start) {
            __builtin_memcpy(&tick,data+offset,sizeof tick);
            hasTick=true;
        }
    }
};
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
struct AirProbe {
    uint32_t version=1,generation=0,local=0,retry=0,duplicate=0,delivered=0;
    uint32_t u2m=0,retryU2m=0,duplicateU2m=0,withTime=0,bssOne=0,away=0;
    enum Phase : uint32_t { Home, Scan, Before, Tuning, Tuned, Returning, Restored };
    struct Frame {
        uint32_t at,tick,hasTick,channel,bss,wcid,addressType,phase,flags,size,atHi;
    } frame[32]{};
    void record(const RxFacts &raw,const Rx &rx,uint64_t at,Phase phase,bool repeated,bool seen,bool accepted) {
        auto &v=frame[local++%32];
        const bool matched=raw.addressType==1;
        u2m+=matched; retryU2m+=matched && repeated; duplicateU2m+=matched && seen;
        retry+=repeated; duplicate+=seen; delivered+=accepted;
        withTime+=raw.hasTick; bssOne+=raw.bss==1; away+=phase==Tuned;
        const unsigned flags=unsigned(repeated)|(unsigned(seen)<<1)|(unsigned(accepted)<<2);
        v={uint32_t(at),raw.tick,raw.hasTick,rx.channel,raw.bss,rx.wcid,raw.addressType,phase,flags,rx.size,uint32_t(at>>32)};
    }
};
static_assert(sizeof(AirProbe)==4*(12+32*11));
#endif

#ifdef WA_BA_PROBE
// Action frames since device startup. Count RXD-rejected pages as hints without protocol delivery.
struct BaRxProbe {
    uint32_t version=1, actions=0, malformed=0, protectedCount=0, cipherDrops=0;
    uint32_t requests=0, responses=0, deletes=0;
    uint32_t lastSize=0, lastChannel=0, lastFlags=0, lastGroups=0, lastSecurity=0;
    uint32_t lastError=0, generation=0;
    void page(const uint8_t *data,unsigned length,unsigned start);
};
#endif

// TX_FREE non-PAIR word. Validate token and optional WCID before interpreting results.
struct TxFree {
    uint32_t word;
    unsigned wcid;
    unsigned token() const { return (word>>16)&0x7fff; }
    unsigned status() const { return (word>>13)&3u; }
    unsigned count() const { return word&0x1fff; }
};

// All callbacks run on one device task. Return RX pages before reentering RX, issuing commands or calling
// Apple.
struct Listener {
    virtual void frame(const Rx &rx, const uint8_t *bytes) = 0;
    // Query only after returning the current descriptor with no RX pages held.
    virtual bool receiveReady() { return true; }
    virtual void scanDone(const WaMtkRx &result) = 0;
    virtual void txDone(TxFree) = 0;
    virtual void txStatus(uint32_t,unsigned,unsigned) {}
    virtual bool stopping() const = 0;
protected:
    ~Listener() = default;
};

struct PipeTrace : TxTrace {
    uint32_t acks = 0, errors = 0, duplicate = 0, malformed = 0, received = 0, returned = 0;
    uint32_t lastCid = 0, lastExt = 0, lastEvent = 0, lastStatus = 0;
    uint32_t faultCid = 0, faultExt = 0, faultEvent = 0;
};

// MCU requests share one sequence space. Serialize acknowledged commands. Stop reusing sequences after
// timeout in this device generation.
class Pipe {
    Resident &radio;
    Listener &sink;
    uint8_t sequence = 0, waiting = 0, expected = 0;
    bool unified = false, accepted = false, failed = false, consuming = false;
    bool optional=false;
    bool consume(const uint8_t *data, unsigned length);
    bool reply(const WaMtkRx &msg, const uint8_t *data, unsigned length);
    bool release(const uint8_t *data, unsigned length);
    bool fail(const char *reason);
    bool issue(unsigned length, bool ack);
    uint8_t next();
    bool filter();
    bool configure(unsigned address, uint32_t mask, uint32_t bits);
    bool clearWtblAdm(unsigned count);
public:
    PipeTrace trace{};
    // Defer only the network RX ring during return. Keep commands and TX_FREE moving.
#ifdef WA_AWDL
    bool holdNetwork=false;
    unsigned beforeRetry=0;
#else
    static constexpr bool holdNetwork=false;
#endif
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
    RxFacts facts{};
    uint64_t (*rxNow)()=nullptr;
    uint64_t takenUs=0;
    uint8_t takenLane=255;
#endif
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    DirectRxProbe directProbe{};
    AirProbe airProbe{};
    VisitProbe visit{};
#endif
#ifdef WA_BA_PROBE
    BaRxProbe baProbe{};
#endif
#ifdef WA_RADIO_PROBE
    RadioProbe *probe=nullptr;
    void observeCancel();
#endif
    alignas(8) uint8_t buffer[2048]{};
    Pipe(Resident &dev, Listener &events) : radio(dev), sink(events) {}
    Pipe(const Pipe &) = delete;
    bool poll(bool &empty, unsigned rounds = 32);
    bool drained(bool &empty);
    bool applyDomain(const Region &region);
    bool start(const Region &region);
    bool interface(const uint8_t (&address)[6],bool enable);
#ifdef WA_AWDL
    SettingResult directCommand(uint8_t,const uint8_t *,unsigned);
    SettingResult secondary(const uint8_t (&address)[6],bool enable);
#endif
    bool ready();
    bool healthy() const { return !failed; }
    SettingResult linkSetting(bool power,const uint8_t (&payload)[12]);
    bool extended(uint8_t ext, const uint8_t *body, unsigned size);
    SettingResult tryUni(uint8_t cid,const uint8_t *body,unsigned size);
    bool uni(uint8_t cid, const uint8_t *body, unsigned size);
    bool ce(uint8_t cid, const uint8_t *body, unsigned size);
    bool tune(ChannelSpec channel, bool switching);
    bool timing(uint8_t channel, bool shortSlot);
    bool home(ChannelSpec channel, bool shortSlot, ChannelSpec from={});
    bool mac(bool enabled);
};
} // namespace wa::mt792x
