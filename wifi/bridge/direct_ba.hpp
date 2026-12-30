#pragma once
#include "direct_channel.hpp"
#include "reorder.hpp"

namespace wa {
struct DirectWork;
struct DiscoveryWork;

// Host-side direct BA state and queues share block_ack.hpp and reorder.hpp with STA. Only
// directBlockAck.tx/rx == Host applies, independent of hardware table layout.
struct DirectBa {
    static constexpr uint32_t reorderTimeoutUs=200000;
    // Allow replies across windows. Only explicit rejection backs off. After termination or timeout,
    // renegotiate on new data confirmation.
    static constexpr uint64_t responseUs=256*1024;
    static constexpr uint64_t barRecoveryIntervalUs=500000;
    static constexpr unsigned noticeCapacity=8;
    static constexpr unsigned outCapacity=8;

    struct Scope {
        uint64_t owner=0,session=0,lifetime=0;
        bool operator==(const Scope &other) const {
            return owner==other.owner && session==other.session && lifetime==other.lifetime;
        }
    };
    struct TxSession {
        Agreement a{};
        uint64_t since=0,startedAt=0,retryAt=0,requestEnd=0;
        uint16_t timeout=0;
        uint8_t dialog=0,retiringReason=0;
        enum State : uint8_t { Idle, Request, Waiting, Activating, Active, Retiring } state=Idle;
        bool hwInstalled=false;
        bool expires(uint64_t now) const {
            if (state==Request) return now>=requestEnd;
            return baExpired(now,since,state==Waiting ? responseUs : uint64_t(timeout)*1024);
        }
    };
    struct RxSession {
        Agreement a{};
        uint64_t since=0,establishedAt=0;
        uint16_t timeout=0;
        uint8_t dialog=0;
        enum State : uint8_t { Idle, Active, Retiring } state=Idle;
        bool hwInstalled=false,establishedCalibrated=false;
        RxStream *lane=nullptr;
        bool covers(uint64_t at,bool calibrated,uint64_t fence) const {
            return (!calibrated || at>=fence) &&
                   ((calibrated && !establishedCalibrated) || at>=establishedAt);
        }
        bool expires(uint64_t now) const {
            return state==Active && baExpired(now,since,uint64_t(timeout)*1024);
        }
    };
    struct Peer {
        TxSession tx{};
        RxSession rx[8]{};
        uint64_t rxFence[8]{};
        uint64_t recoveryDelbaAt[8]{};
        uint8_t txConfirmed=0;
        bool hasRetiringRx() const {
            for (const auto &r:rx)
                if (r.state==RxSession::Retiring && r.lane) return true;
            return false;
        }
    } peers[Counters::peers]{};

    struct Notice {
        MacAddress remote{};
        BaMessage message{};
        uint64_t session=0,at=0;
        bool calibrated=false;
        unsigned history=0;
    } notices[noticeCapacity]{};
    unsigned noticeHead=0,noticeCount=0;

    // Pending deletes follow cache lifetime across resets and scan detachments, independently of the eight
    // request/response slots. TX uses TID 0. Zero reason means empty. Zero epoch serves BAR replies without
    // an agreement.
    struct Delete {
        uint64_t epoch=0;
        uint8_t reason=0;
    };
    struct Deletes {
        uint64_t session=0,lifetime=0;
        MacAddress remote{};
        Delete tx{},rx[8]{};
        void remember(Scope scope,MacAddress address,const BaMessage &m,uint64_t epoch=0) {
            if (session!=scope.session || lifetime!=scope.lifetime || !(remote==address)) *this={};
            auto &item=m.byInitiator() ? tx : rx[m.tid];
            if (item.epoch>epoch) return;
            session=scope.session;
            lifetime=scope.lifetime;
            remote=address;
            item={epoch,uint8_t(m.code)};
        }
    } deletes[Counters::peers]{};
    void forgetDeletes(DiscoveryWork &,unsigned peer,uint64_t now);

    struct Outgoing {
        uint8_t peer=0;
        Scope scope{};
        uint64_t agreementEpoch=0;
        BaMessage message{};
    } out[outCapacity]{};
    unsigned outCount=0;
    Ticket flight{};
    Outgoing sentAction{};
    uint64_t sentEnd=0;
    uint8_t decapScratch[1514]{};

    static bool sameSlot(const Outgoing &e,unsigned peer,Scope scope,const BaMessage &m) {
        return e.peer==peer && e.scope==scope && e.message.op==m.op && e.message.tid==m.tid &&
               e.message.dialog==m.dialog;
    }
    bool hasPendingSuccess(unsigned peer,Scope scope,uint8_t tid,uint8_t dialog) const {
        for (unsigned k=0;k<outCount;++k) {
            const auto &e=out[k];
            if (e.peer==peer && e.scope==scope && e.message.op==BaMessage::Response && !e.message.code &&
                e.message.tid==tid && e.message.dialog==dialog)
                return true;
        }
        return false;
    }
    bool hasOutSpace(unsigned peer,Scope scope,const BaMessage &m) const {
        if (outCount<outCapacity) return true;
        for (unsigned k=0;k<outCount;++k)
            if (sameSlot(out[k],peer,scope,m)) return true;
        return false;
    }
    bool queueOut(unsigned peer,Scope scope,const BaMessage &m,uint64_t epoch=0) {
        for (unsigned k=0;k<outCount;++k) {
            auto &e=out[k];
            if (sameSlot(e,peer,scope,m)) {
                e.message=m;
                e.agreementEpoch=epoch;
                return true;
            }
        }
        if (outCount>=outCapacity) return false;
        out[outCount]={uint8_t(peer),scope,epoch,m};
        ++outCount;
        return true;
    }
    void removeOutAt(unsigned offset) {
        if (offset>=outCount) return;
        for (unsigned k=offset;k+1<outCount;++k)
            out[k]=out[k+1];
        --outCount;
    }
    void dropOutFor(unsigned peer) {
        for (unsigned k=0;k<outCount;) {
            if (out[k].peer==peer) removeOutAt(k);
            else ++k;
        }
    }
    void dropSuccessResponsesFor(unsigned peer,uint8_t tid) {
        for (unsigned k=0;k<outCount;) {
            const auto &e=out[k];
            if (e.peer==peer && e.message.op==BaMessage::Response && !e.message.code &&
                e.message.tid==tid) removeOutAt(k);
            else ++k;
        }
    }

    bool flightBusy(Flow flow) const {
        return flight.owner && flight.owner==flow.owner && flight.path.peer==flow.path.peer;
    }
    bool hasWork(const BlockAckPolicy &owners) const {
        return noticeCount || outCount ||
               owners.tx==BlockAckPolicy::Host || owners.rx==BlockAckPolicy::Host;
    }
    bool hasRetiringRx(unsigned peer) const { return peer<Counters::peers && peers[peer].hasRetiringRx(); }
    bool txPaused(unsigned peer) const {
        if (peer>=Counters::peers) return false;
        const auto st=peers[peer].tx.state;
        return st==TxSession::Request || st==TxSession::Activating || st==TxSession::Retiring;
    }
    bool txSuppressQos(unsigned peer) const {
        return peer<Counters::peers && peers[peer].tx.state==TxSession::Waiting;
    }
    void noteTxConfirmed(unsigned peer) {
        if (peer<Counters::peers && peers[peer].tx.state==TxSession::Idle && peers[peer].txConfirmed<255)
            ++peers[peer].txConfirmed;
    }
    void noteTxActivity(unsigned peer,uint64_t stamp) {
        if (peer<Counters::peers) peers[peer].tx.since=stamp;
    }

    static void releaseLane(RxStream *&lane);
    static RxStream *openLane(DirectReorder &pool,uint64_t epoch,uint16_t head,uint8_t width);
    uint64_t adoptDelivered(const DirectWork &d,unsigned peerIdx,const Notice &notice);
    static void emitRx(DirectWork &d,uint64_t session,const RxStream::Packet &packet);

    enum class RxData : uint8_t { Bypass, Delivered, Rejected };
    void reset();
    void clearPeer(unsigned peer);
    bool rxPending(const DirectWork &d) const;
    bool deliverLane(DirectWork &d,RxStream &lane,uint64_t session);
    bool drainLane(DirectWork &d,RxStream &lane,uint64_t session);
    bool flushRx(DirectWork &d,uint64_t now);
    void completedAction(Ticket t,TxResult result);
    bool receiveAction(const DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,
                       const uint8_t *bssid,uint64_t session,uint64_t rxAt,bool rxCalibrated,
                       bool hostTx,bool hostRx);
    bool receiveBar(DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,uint64_t session,
                    uint64_t now,uint64_t rxAt,bool rxCalibrated,bool hostRx);
    RxData receiveData(DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,const uint8_t *bssid,
                       MacAddress from,uint16_t sn,uint8_t tid,uint64_t session,uint64_t now,
                       uint64_t at,bool rxCalibrated);
};
}
