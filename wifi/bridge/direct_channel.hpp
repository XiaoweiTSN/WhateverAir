#pragma once
#include "runtime.hpp"
#ifdef WA_EVENT_PROBE
#include "step_probe.hpp"
#endif

namespace wa {
// key identifies a request. lifetime separates bindings of one address. since is its last removal or
// replacement in monotonic microseconds, invalidating earlier schedules and presence evidence. Use OS
// constraints alone to identify peers.
struct DirectPeer {
    MacAddress destination{};
    uint64_t key=0,lifetime=0,since=0;
    DirectPeerCaps caps{};
    uint8_t count=0,slots[32]{};
    bool removing=false,admitted=false;
    bool shares(unsigned index,uint8_t channel) const {
        return index<count && index<sizeof slots && slots[index]==channel;
    }
    // Listen even without a schedule. Unicast needs separate window, cache and current presence checks.
    bool listen(unsigned index,uint8_t channel) const { return !count || shares(index,channel); }
};
enum class DirectKind : uint8_t { Data, Group, Indication };
enum class DirectState : uint8_t { Free, Staged, Queued, Sent, Finished };
struct DirectPacket {
private:
    uint8_t phase=uint8_t(DirectState::Free);
public:
    DirectKind kind=DirectKind::Data;
    MacAddress destination{};
    uint64_t session=0,lifetime=0,token=0,order=0,expires=0;
    Ticket ticket{};
#ifdef WA_EVENT_PROBE
    StepTrace::Packet probe{};
#endif
    bool ok=false,reportable=false;
    unsigned size=0;
    // Reserve 42 bytes for QoS (26) and AWDL LLC (16). Start 40-byte non-QoS headers at offset 2 for
    // zero-copy switching.
    static constexpr unsigned header=42;
    uint8_t ethernet[14]{},bytes[2304]{};
    // Serialize frontend writes under its lock and publish after writing. The device task takes published
    // slots at pass start and returns ownership before possible reentry.
    DirectState state() const { return DirectState(__atomic_load_n(&phase,__ATOMIC_ACQUIRE)); }
    void moveTo(DirectState next) { __atomic_store_n(&phase,uint8_t(next),__ATOMIC_RELEASE); }
    bool sent() const { return state()==DirectState::Sent; }
    void finish(bool success) { ok=success; moveTo(DirectState::Finished); }
    void release() { moveTo(DirectState::Free); }
};

template<unsigned N>
struct DirectQueue {
    // N shared slots plus a first-packet slot and a unicast indication per new destination.
    static constexpr unsigned dataSlots=N+Counters::peers;
    DirectPacket items[dataSlots+Counters::peers]{};
    bool queued(uint64_t session) const {
        for (const auto &v:items)
            if (v.state()==DirectState::Queued && v.session==session) return true;
        return false;
    }
    DirectPacket *available(bool indication,MacAddress address={},uint64_t session=0) {
        for (unsigned i=indication ? dataSlots : 0;i<(indication ? dataSlots+Counters::peers : N);++i)
            if (items[i].state()==DirectState::Free) return items+i;
        if (indication || !session || !address.valid()) return nullptr;
        // Check under the producer gate. After publication only the return path may change session and
        // destination.
        DirectPacket *spare=nullptr;
        for (unsigned i=0;i<dataSlots;++i) {
            auto &v=items[i];
            if (v.state()==DirectState::Free) {
                if (i>=N && !spare) spare=&v;
            } else if (v.session==session && v.destination==address) return nullptr;
        }
        return spare;
    }
    bool push(DirectKind kind,MacAddress address,uint64_t token,uint64_t session,uint64_t lifetime,
              uint64_t order,uint64_t expires,const uint8_t *bytes,unsigned n
#ifdef WA_EVENT_PROBE
              ,const StepTrace::Packet *initial=nullptr
#endif
              ) {
        const bool umi=kind==DirectKind::Indication;
        if (!bytes || !session || !token || (umi ? !n || n>sizeof(DirectPacket::bytes) : n<54 || n>1498)) return false;
        auto *p=available(umi,address,session);
        if (!p) return false;
        p->kind=kind;
        p->destination=address;
        p->session=session;
        p->lifetime=lifetime;
        p->token=token;
        p->order=order;
        p->expires=expires;
        p->ticket={};
#ifdef WA_EVENT_PROBE
        p->probe=initial ? *initial : StepTrace::Packet{};
        p->probe.id=order;
        p->probe.session=uint32_t(session);
        p->probe.lifetime=lifetime;
#endif
        p->ok=p->reportable=false;
        if (umi) {
            p->size=n;
            __builtin_memcpy(p->bytes,bytes,n);
        } else {
            // Store Ethernet headers separately. Place IPv6 directly at its final offset. Retries may
            // rewrite sequence and checksum.
            constexpr unsigned prefix=sizeof p->ethernet;
            p->size=DirectPacket::header+n-prefix;
            __builtin_memcpy(p->ethernet,bytes,prefix);
            __builtin_memcpy(p->bytes+DirectPacket::header,bytes+prefix,n-prefix);
        }
        p->moveTo(DirectState::Staged);
        return true;
    }
};

// The frontend handles demand, completions and queues. Only the device task updates backend tables.
struct DirectChannel {
#ifdef WA_EVENT_PROBE
    StepRecorder step{};
#endif
    enum Metric : unsigned {
        PeerReady, PeerRefused, ContextReplies, DataSent, DataAck, DataMiss, GroupSent, GroupDone,
        UmiSent, UmiAck, UmiMiss, DataExpired, DataBad, DataRx, DataRxRejected, DataRetry, DataOffSlot,
        RxCandidate, RxLocal, RxGroup, RxOther, RxMetadata, RxInactive, RxRadio, RxFull, RxDecap, RxHomePassive,
        TxHome, TxLow, TxHigh, RxLastChannel, TxLastChannel,
        RxRetained, RxWrongChannel, RxTransition, RxUnproven, AwayRequests, AwayStarted,
        RxAway, AwayHome, AwayMissed, AwayPmFailed, AwayMaxUs, AwayLastChannel,
        AwayTx, AwayPeer, AwayAnnounce, SoloReady, SoloReused, ContinuedWindows,
        InterleavedScans, ScanWindows, MetricCount
    };
#ifdef WA_EVENT_PROBE
    uint32_t counters[MetricCount]{},contextStatus=0;
    void note(Metric i) { ++counters[i]; }
    void sentOn(uint8_t ch,bool home) {
        counters[TxLastChannel]=ch;
        note(home ? TxHome : ch<=14 ? TxLow : TxHigh);
    }
#else
    void note(Metric) {}
    void sentOn(uint8_t,bool) {}
#endif
    DirectPeer wanted[Counters::peers]{};
    uint64_t ready[Counters::peers]{};
    uint64_t nextPost=0,nextService=0;
    static constexpr unsigned batchSize=32;
    static constexpr unsigned inputCapacity=64;
    DirectQueue<batchSize> outgoing;
    static constexpr unsigned dataSlots=decltype(outgoing)::dataSlots;
    struct Frame {
        uint64_t session;
        unsigned n;
        uint8_t bytes[1514];
    } input[inputCapacity]{};
    unsigned received=0;
    bool changed=false,enabled=false,delivery=false,transition=false;
    bool needsWindowService(uint64_t session) const {
        if (!enabled) return false;
        if (outgoing.queued(session)) return true;
        for (const auto &q:wanted) if (q.key && !q.removing) return true;
        return false;
    }
    bool packetsDue(uint64_t now) const {
        return received || delivery || transition || (nextService && now>=nextService);
    }
};
}
