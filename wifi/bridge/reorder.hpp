#pragma once
#include "port.hpp"

namespace wa {
// For delivered-frame inspection only. Missing RF metadata cannot bypass validation, reordering or replay
// checks.
struct RxFormat {
    enum Aggregation : uint8_t { Unknown, Single, Aggregate } aggregation=Unknown;
    bool ht20=false;
    PhyMode mode=PhyMode::Legacy;
    uint8_t widthMHz=0;
    uint8_t streams=0;
};

// Rust tracks 12-bit sequences and slots. C++ owns frames. Reuse slots only after full batch delivery.
struct RxWindow {
    uint64_t arrived[64], used;
    uint8_t tags[64];
    uint16_t head;
    uint8_t width,pad[5];
};
struct RxBatch {
    uint8_t ids[64], count;
};
static_assert(sizeof(RxWindow)==592 && offsetof(RxWindow,head)==584 && sizeof(RxBatch)==65);
extern "C" {
bool wa_wifi_start_rx(RxWindow *,uint16_t head,uint8_t width);
uint8_t wa_wifi_arrive(RxWindow *,uint16_t seq,uint64_t now,RxBatch *);
bool wa_wifi_advance_rx(RxWindow *,uint16_t seq,RxBatch *);
void wa_wifi_expire_rx(RxWindow *,uint64_t now,uint32_t us,RxBatch *);
}

// Only host reordering borrows pages. Allocate before completion and retain until close or stop.
// Firmware-ordered RX bypasses this pool.
class RxStream {
    friend class Client;
    friend struct DirectBa;
    struct Packet {
        Security sec;
        unsigned size;
        RxFormat format;
        uint8_t bytes[1542]; // 30-byte header, 8-byte SNAP and up to 1504 data bytes.
    };
    Packet frames[64]{};
    RxWindow window{};
    RxBatch batch{};
#ifdef WA_EVENT_PROBE
    // Identify the entire deliverable batch. Retain the release reason across backpressure.
    bool expiredBatch=false;
#endif
    unsigned delivered=0;
    void beginBatch([[maybe_unused]] bool timeout=false) {
        delivered=0;
#ifdef WA_EVENT_PROBE
        expiredBatch=timeout;
#endif
    }
    uint64_t generation=0;
    bool ready() const { return delivered<batch.count; }
    bool pending() const { return ready() || window.used!=0; }
    template<class CanAccept,class Emit> bool deliver(CanAccept &&canAccept,Emit &&emit) {
        while (ready()) {
            if (!canAccept()) return false;
            const auto slot=batch.ids[delivered++];
            if (!slot || slot>64) continue;
            auto &packet=frames[slot-1];
            emit(packet);
            erase(&packet,sizeof packet);
        }
        return true;
    }
    template<class CanAccept,class Emit> bool drainInto(CanAccept &&canAccept,Emit &&emit) {
        if (!deliver(canAccept,emit)) return false;
        drain();
        return deliver(canAccept,emit) && !pending();
    }
    bool start(uint64_t serial,uint16_t head,unsigned width) {
        if (generation || !serial || width>64 || !wa_wifi_start_rx(&window,head,uint8_t(width))) return false;
        generation=serial;
        return true;
    }
    void reset() {
        for (auto &packet:frames)
            if (packet.size) erase(&packet,sizeof packet);
        window={};
        batch={};
        beginBatch();
        generation=0;
    }
    bool accept(uint16_t seq,uint64_t now,const uint8_t *p,unsigned n,const Security &sec,RxFormat format) {
        if (ready() || n>sizeof(Packet::bytes)) return false;
        beginBatch();
        const auto slot=wa_wifi_arrive(&window,seq,now,&batch);
        if (!slot || slot>64) return false;
        auto &packet=frames[slot-1];
        packet.size=n;
        packet.sec=sec;
        packet.format=format;
        __builtin_memcpy(packet.bytes,p,n);
        return true;
    }
    bool bar(uint16_t seq) {
        if (ready()) return false;
        beginBatch();
        return wa_wifi_advance_rx(&window,seq,&batch);
    }
    void expire(uint64_t now,uint32_t us) {
        if (ready() || !window.used) return;
        beginBatch(true);
        wa_wifi_expire_rx(&window,now,us,&batch);
    }
    void timeout(uint64_t now,unsigned tid) {
        expire(now,tid<4 ? 100000u : 40000u);
    }
    void drain() {
        if (ready() || !window.used) return;
        beginBatch();
        wa_wifi_advance_rx(&window,uint16_t((window.head+window.width)&4095),&batch);
    }
public:
    RxStream()=default;
    RxStream(const RxStream &)=delete;
    RxStream &operator=(const RxStream &)=delete;
    bool bound() const { return generation!=0; }
};

// Each host-managed station owns buffers across associations. Firmware management needs none.
struct HostReorder { RxStream tid[8]; };
// Shared direct-peer slots allocated on demand only for host-managed direct RX BA.
struct DirectReorder {
    static constexpr unsigned capacity=4;
    RxStream slots[capacity];
};
}
