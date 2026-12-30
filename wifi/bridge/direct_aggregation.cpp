#include "coordinator.hpp"

#ifdef WA_AWDL
namespace wa {
void DirectBa::emitRx(DirectWork &d,uint64_t session,const RxStream::Packet &packet) {
    if (packet.size && packet.size<=sizeof(DirectChannel::Frame::bytes)) {
        auto &outFrame=d.io.input[d.io.received++];
        outFrame.session=session;
        outFrame.n=packet.size;
        __builtin_memcpy(outFrame.bytes,packet.bytes,packet.size);
        d.io.note(DirectChannel::DataRx);
    }
}

void DirectBa::releaseLane(RxStream *&lane) {
    if (!lane) return;
    lane->reset();
    lane=nullptr;
}

RxStream *DirectBa::openLane(DirectReorder &pool,uint64_t epoch,uint16_t head,uint8_t width) {
    for (auto &candidate:pool.slots) {
        if (candidate.bound()) continue;
        return candidate.start(epoch,head,width) ? &candidate : nullptr;
    }
    return nullptr;
}

void DirectBa::reset() {
    for (unsigned i=0;i<Counters::peers;++i) {
        for (auto &r:peers[i].rx) releaseLane(r.lane);
        peers[i]={};
        deletes[i]={};
    }
    noticeHead=noticeCount=outCount=0;
    flight={};
}

void DirectBa::clearPeer(unsigned peer) {
    if (peer>=Counters::peers) return;
    dropOutFor(peer);
    for (auto &r:peers[peer].rx) releaseLane(r.lane);
    peers[peer]={};
}

bool DirectBa::rxPending(const DirectWork &d) const {
    for (unsigned i=0;i<Counters::peers;++i)
        if (d.bound[i].flow.owner) for (const auto &r:peers[i].rx)
            if (r.lane && r.lane->pending()) return true;
    return false;
}

bool DirectBa::deliverLane(DirectWork &d,RxStream &lane,uint64_t session) {
    return lane.deliver([&] { return d.io.received<DirectChannel::inputCapacity; },
                        [&](const RxStream::Packet &packet) { emitRx(d,session,packet); });
}

bool DirectBa::drainLane(DirectWork &d,RxStream &lane,uint64_t session) {
    return lane.drainInto([&] { return d.io.received<DirectChannel::inputCapacity; },
                          [&](const RxStream::Packet &packet) { emitRx(d,session,packet); });
}

bool DirectBa::flushRx(DirectWork &d,uint64_t now) {
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &b=d.bound[i];
        if (!b.flow.owner) continue;
        for (auto &r:peers[i].rx) {
            if (!r.lane) continue;
            if (r.state==RxSession::Retiring) {
                if (!drainLane(d,*r.lane,b.session)) return false;
#ifdef WA_EVENT_PROBE
                d.io.step.evidence.ba(now,0,d.io.step.log.boot,i,false,unsigned(&r-peers[i].rx),r.dialog,
                                      r.a.epoch,DirectEvidence::RxReleased,0);
#endif
                releaseLane(r.lane);
                r={};
                continue;
            }
            if (now) r.lane->expire(now,reorderTimeoutUs);
            if (!deliverLane(d,*r.lane,b.session)) return false;
        }
    }
    return true;
}

void DirectBa::completedAction(Ticket t,TxResult result) {
    if (!flight.owner || t.owner!=flight.owner || t.serial!=flight.serial ||
        t.kind!=Kind::Action || !(t.path==flight.path)) return;
    flight={};
    // A response may precede TX completion. End only the matching pending handshake.
    if (result!=TxResult::Failed || sentAction.message.op!=BaMessage::Request) return;
    auto &s=peers[sentAction.peer].tx;
    if (s.state!=TxSession::Waiting || s.a.epoch!=sentAction.agreementEpoch ||
        s.dialog!=sentAction.message.dialog || s.a.flow.owner!=t.owner) return;
    s={};
    s.retryAt=sentEnd;
}

bool DirectBa::receiveAction(const DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,
                             const uint8_t *bssid,uint64_t session,uint64_t rxAt,bool rxCalibrated,
                             bool hostTx,bool hostRx) {
    if (!d.io.enabled || n<30 || noticeCount>=noticeCapacity) return false;
    MacAddress from;
    __builtin_memcpy(from.bytes,p+10,6);
    if (!from.valid()) return false;
    BaMessage m{};
    if (!wa_wifi_read_ba_peer(local.bytes,from.bytes,bssid,p,n,&m)) return false;
    if (m.byInitiator() ? !hostRx : !hostTx) return false;
    notices[(noticeHead+noticeCount)%noticeCapacity]={from,m,session,rxAt,rxCalibrated,d.history};
    ++noticeCount;
    return true;
}

bool DirectBa::receiveBar(DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,uint64_t session,
                          uint64_t now,uint64_t rxAt,bool rxCalibrated,bool hostRx) {
    CompressedBar bar{};
    if (!hostRx || !d.io.enabled || !readCompressedBar(local.bytes,p,n,bar)) return false;
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &b=d.bound[i];
        const auto &q=d.io.wanted[i];
        if (!b.flow.owner || !b.installed || b.retiring || b.session!=session ||
            !q.key || q.removing || q.lifetime!=b.lifetime || rxAt<q.since ||
            __builtin_memcmp(p+10,b.remote.bytes,6)) continue;
        auto &peer=peers[i];
        auto &r=peer.rx[bar.tid];
        if (r.lane && r.state==RxSession::Retiring) return false;
        if (r.lane && r.state==RxSession::Active) {
            if (!r.covers(rxAt,rxCalibrated,peer.rxFence[bar.tid])) return false;
            if (!deliverLane(d,*r.lane,b.session)) return false;
            if (!r.lane->bar(bar.ssn)) return false;
            r.since=now;
            deliverLane(d,*r.lane,b.session);
            return true;
        }
        // For host-managed direct RX BA, rate-limit recipient DELBAs replying to compressed BARs without
        // active sessions.
        if (b.activePhy.active() && now>=peer.recoveryDelbaAt[bar.tid]) {
            deletes[i].remember(b.baScope(),b.remote,BaMessage::delba(bar.tid,37,false));
            peer.recoveryDelbaAt[bar.tid]=now+barRecoveryIntervalUs;
            return true;
        }
        return false;
    }
    return false;
}

DirectBa::RxData DirectBa::receiveData(DirectWork &d,const uint8_t *p,unsigned n,MacAddress local,
                                       const uint8_t *bssid,MacAddress from,uint16_t sn,uint8_t tid,
                                       uint64_t session,uint64_t now,
                                       uint64_t at,bool rxCalibrated) {
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &b=d.bound[i];
        const auto &q=d.io.wanted[i];
        if (!b.flow.owner || b.session!=session || !(b.remote==from)) continue;
        auto &peer=peers[i];
        auto &r=peer.rx[tid];
        if (!r.lane) break;
        if (r.state==RxSession::Retiring) {
#ifdef WA_EVENT_PROBE
            ++d.io.step.evidence.retiringFull;
            d.io.step.evidence.congested(now);
#endif
            d.rejectRx(p,n,bssid,DirectChannel::RxFull);
            return RxData::Rejected;
        }
        // Exclude late QoS frames predating this lifetime, calibrated floor or calibrated RX BA start from
        // reordering and activity updates. An Arrival-only ADDBA must still admit subsequent calibrated
        // frames.
        if (!b.installed || b.retiring || !q.key || q.removing || q.lifetime!=b.lifetime ||
            at<q.since || !r.covers(at,rxCalibrated,peer.rxFence[tid])) break;
        if (!deliverLane(d,*r.lane,session)) {
#ifdef WA_EVENT_PROBE
            ++d.io.step.evidence.laneFull;
            d.io.step.evidence.congested(now);
#endif
            d.rejectRx(p,n,bssid,DirectChannel::RxFull);
            return RxData::Rejected;
        }
        const auto bytes=wa_awdl_decap(local.bytes,bssid,p,n,decapScratch,sizeof decapScratch);
        if (!bytes) {
            d.rejectRx(p,n,bssid,DirectChannel::RxDecap);
            return RxData::Rejected;
        }
        if (!r.lane->accept(sn,now,decapScratch,unsigned(bytes),{},{})) {
            d.io.note(DirectChannel::DataRetry);
            return RxData::Rejected;
        }
        r.since=now;
        deliverLane(d,*r.lane,session);
        return RxData::Delivered;
    }
    return RxData::Bypass;
}

bool Coordinator::directWindowOpen(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t at) const {
    const auto &w=direct;
    if (!w.fresh() || front.stopping() || w.session!=w.io.plan.session || at>=phase.end) return false;
    return w.operation ? canUse(w.operation,w.io.plan.session,at,actual,Step::Direct) :
                         discoveryHome(actual.primary);
}

bool Coordinator::directPeerReady(unsigned peerIdx,ChannelSpec actual,uint64_t at) const {
    if (peerIdx>=Counters::peers) return false;
    const auto &w=direct;
    const auto &b=w.data.bound[peerIdx];
    const auto &q=w.data.io.wanted[peerIdx];
    const auto ch=b.activePhy.operating();
    return b.flow.owner && b.installed && !b.retiring && !b.preparing.channel &&
           b.session==w.session && q.key && !q.removing && q.lifetime==b.lifetime &&
           !b.denied(q.key,at) && ch.primary==actual.primary && ch.band==actual.band &&
           ch.widthMHz<=actual.widthMHz && peers.bound(b.flow,client.id(),client.home()) &&
           awdl.peerReady(b.identity(),actual,b.activePhy);
}

bool Coordinator::retireDirectRx(unsigned peerIdx,uint8_t tid,bool graceful,bool hardwarePresent) {
    if (peerIdx>=Counters::peers || tid>=8) return true;
    auto &d=direct.data;
    const auto &b=d.bound[peerIdx];
    auto &r=d.ba.peers[peerIdx].rx[tid];
    if (r.hwInstalled) {
        if (hardwarePresent && awdl.directAgreement(r.a,false)!=Setting::Applied) return false;
        r.hwInstalled=false;
    }
    d.ba.dropSuccessResponsesFor(peerIdx,tid);
    if (r.lane) {
        if (graceful && !d.ba.drainLane(d,*r.lane,b.session)) {
#ifdef WA_EVENT_PROBE
            auto &step=d.io.step;
            const auto stamp=front.clock.observed(time);
            step.evidence.congested(stamp);
            if (r.state!=DirectBa::RxSession::Retiring)
                step.evidence.ba(stamp,direct.operation,step.log.boot,peerIdx,false,tid,r.dialog,r.a.epoch,
                                 DirectEvidence::RxHold,DirectBa::RxSession::Retiring);
#endif
            r.state=DirectBa::RxSession::Retiring;
            return true;
        }
#ifdef WA_EVENT_PROBE
        const auto epoch=r.a.epoch;
        const auto dialog=r.dialog;
#endif
        d.ba.releaseLane(r.lane);
        r={};
#ifdef WA_EVENT_PROBE
        auto &step=d.io.step;
        step.evidence.ba(front.clock.observed(time),direct.operation,step.log.boot,peerIdx,false,tid,dialog,
                         epoch,DirectEvidence::RxClose,0,unsigned(!hardwarePresent)+2u*unsigned(!graceful),
                         r.a.epoch);
#endif
    } else r={};
    return true;
}

// Record the queued agreement epoch separately from its successor. Unsubmitted actions have no TX
// completion.
enum class BaDiscard : uint8_t { Reset, Detach, Binding, Superseded, Stale };
static void discardBa(DiscoveryWork &w,unsigned k,[[maybe_unused]] uint64_t at,
                      [[maybe_unused]] BaDiscard why) {
    auto &ba=w.data.ba;
#ifdef WA_EVENT_PROBE
    const auto &e=ba.out[k];
    const auto &m=e.message;
    auto &step=w.data.io.step;
    step.evidence.ba(at,w.operation,step.log.boot,e.peer,m.byInitiator(),m.tid,m.dialog,
                     e.agreementEpoch,DirectEvidence::Discarded,0,unsigned(why)|(unsigned(m.op)<<16),0);
#endif
    ba.removeOutAt(k);
}

// A new agreement may end before the previous completion arrives. Invalidate stale DELBAs immediately.
static void discardDelete([[maybe_unused]] DiscoveryWork &w,[[maybe_unused]] unsigned peer,
                          [[maybe_unused]] bool tx,[[maybe_unused]] uint8_t tid,DirectBa::Delete &item,
                          [[maybe_unused]] uint64_t at,[[maybe_unused]] uint64_t next=0) {
    if (!item.reason) return;
#ifdef WA_EVENT_PROBE
    auto &step=w.data.io.step;
    const auto reason=next ? BaDiscard::Superseded : BaDiscard::Binding;
    step.evidence.ba(at,w.operation,step.log.boot,peer,tx,tid,0,item.epoch,DirectEvidence::Discarded,0,
                     unsigned(reason)|(unsigned(BaMessage::Delete)<<16),next);
#endif
    item={};
}

void DirectBa::forgetDeletes(DiscoveryWork &w,unsigned peer,uint64_t now) {
    auto &owed=deletes[peer];
    if (!owed.session) return;
    discardDelete(w,peer,true,0,owed.tx,now);
    for (uint8_t tid=0;tid<8;++tid) discardDelete(w,peer,false,tid,owed.rx[tid],now);
    owed={};
}

bool Coordinator::teardownDirectBa(unsigned peerIdx,bool graceful,bool hardwarePresent) {
    if (peerIdx>=Counters::peers) return true;
    auto &d=direct.data;
    const auto &b=d.bound[peerIdx];
    auto &ba=d.ba;
    auto &peer=ba.peers[peerIdx];
    // Requests and responses belong to this binding. Only unsubmitted deletes survive scan detachment and
    // acquire the new binding at send time.
    for (unsigned k=0;k<ba.outCount;) {
        if (ba.out[k].peer==peerIdx)
            discardBa(direct,k,time,hardwarePresent ? BaDiscard::Detach : BaDiscard::Reset);
        else ++k;
    }
    const bool scanning=hardwarePresent && graceful && d.releasing.request &&
        d.releasing.reason==ReleaseReason::Scan && d.releasing.peer.path.peer==peerIdx+1;
    auto &owed=ba.deletes[peerIdx];
    if (hardwarePresent && !scanning) ba.forgetDeletes(direct,peerIdx,time);
    const uint64_t txEpoch=peer.tx.a.epoch;
#ifdef WA_EVENT_PROBE
    const auto oldDialog=peer.tx.dialog;
    const auto oldState=peer.tx.state;
#endif
    if (peer.tx.hwInstalled) {
        if (hardwarePresent && awdl.directAgreement(peer.tx.a,false)!=Setting::Applied) return false;
        peer.tx.hwInstalled=false;
    }
    if ((!hardwarePresent || scanning) && device.directBlockAck.tx==BlockAckPolicy::Host &&
        (peer.tx.state==DirectBa::TxSession::Active || peer.tx.state==DirectBa::TxSession::Activating ||
         (!hardwarePresent && peer.tx.state==DirectBa::TxSession::Waiting) || peer.tx.retiringReason)) {
        owed.remember(b.baScope(),b.remote,BaMessage::delba(0,peer.tx.retiringReason ? peer.tx.retiringReason : 37,true),txEpoch);
    }
    // Preserve peer refusals. Hardware replacement cancels only pending or installed agreements.
    if (peer.tx.state!=DirectBa::TxSession::Idle) peer.tx={};
#ifdef WA_EVENT_PROBE
    d.io.step.evidence.ba(front.clock.observed(time),direct.operation,d.io.step.log.boot,peerIdx,true,0,
                          oldDialog,txEpoch,hardwarePresent ? DirectEvidence::Closed : DirectEvidence::Reset,
                          oldState,unsigned(graceful),peer.tx.a.epoch);
#endif
    peer.txConfirmed=0;
    for (uint8_t tid=0;tid<8;++tid) {
        const auto &r=peer.rx[tid];
        const bool wasActive=r.state==DirectBa::RxSession::Active;
        const uint64_t rxEpoch=r.a.epoch;
        if (!retireDirectRx(peerIdx,tid,graceful,hardwarePresent)) return false;
        if ((!hardwarePresent || scanning) && device.directBlockAck.rx==BlockAckPolicy::Host && wasActive)
            owed.remember(b.baScope(),b.remote,BaMessage::delba(tid,37,false),rxEpoch);
    }
    return true;
}

// QoS frames may reach the system between request and installation. Record delivered sequences only in the
// new empty window. Consume the contiguous prefix. emitRx skips later empty slots without redelivery.
uint64_t DirectBa::adoptDelivered(const DirectWork &d,unsigned peerIdx,const Notice &notice) {
    const auto tid=notice.message.tid;
    const auto &peer=peers[peerIdx];
    const auto &r=peer.rx[tid];
    const auto since=d.io.wanted[peerIdx].since;
    const unsigned count=d.history-notice.history;
    uint64_t adopted=0;
    for (auto k=count<d.recentCount ? count : d.recentCount;k;--k) {
        const auto &e=d.recent[(d.history-k)%d.recentCount];
        const auto offset=(unsigned(e.sequence)-r.a.head)&4095u;
        if (!e.unicast || e.tid!=tid || !(e.from==notice.remote) || e.rxAt<since ||
            !r.covers(e.rxAt,e.calibrated,peer.rxFence[tid]) || offset>=r.a.width) continue;
        RxBatch alreadyDelivered{};
        if (wa_wifi_arrive(&r.lane->window,e.sequence,e.at,&alreadyDelivered))
            adopted|=uint64_t(1)<<offset;
    }
    return adopted;
}

bool Coordinator::beginDirectRx(unsigned peerIdx,const DirectBa::Notice &notice,
                                ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now) {
    if (device.directBlockAck.rx!=BlockAckPolicy::Host) return true;
    auto &d=direct.data;
    const auto &b=d.bound[peerIdx];
    auto &peer=d.ba.peers[peerIdx];
    const auto &m=notice.message;
    auto &r=peer.rx[m.tid];
    if ((notice.calibrated && notice.at<peer.rxFence[m.tid]) ||
        (r.state==DirectBa::RxSession::Active &&
         (r.establishedCalibrated || !notice.calibrated) && notice.at<r.establishedAt))
        return true;
    const auto at=front.clock.observed(now);
    if (!directWindowOpen(actual,phase,at) || !directPeerReady(peerIdx,actual,at)) return true;
    const auto scope=b.baScope();
    const auto respond=[&](uint16_t status) {
        // One response per dialog. Conflicting requests cannot overwrite an unsent success.
        if (!status || !d.ba.hasPendingSuccess(peerIdx,scope,m.tid,m.dialog))
            d.ba.queueOut(peerIdx,scope,BaMessage::response(m.tid,m.dialog,status,m.timeout,r.a.width),
                          status ? 0 : r.a.epoch);
        return true;
    };
    uint8_t granted=0;
    if (const auto status=baCheckRequest(m,256u,64u,granted)) return respond(status);
    if (!b.activePhy.active() || !directReorder) return respond(37);
    // Repeat only the reply. Preserve the agreement and original data time floor.
    if (r.state==DirectBa::RxSession::Active && r.dialog==m.dialog)
        return respond(baMatchesActive(r.a,r.timeout,m,granted) ? 0 : 37);
    if (ids.agreement==UINT64_MAX) return respond(37);
    const auto acceptance=BaMessage::response(m.tid,m.dialog,0,m.timeout,granted);
    if (!d.ba.hasOutSpace(peerIdx,scope,acceptance)) return true;
    if (r.state!=DirectBa::RxSession::Idle) {
        if (!retireDirectRx(peerIdx,m.tid,true,true)) return false;
        if (r.state==DirectBa::RxSession::Retiring) return respond(37);
    }
    const auto enableAt=front.clock.observed(now);
    if (!directWindowOpen(actual,phase,enableAt) || !directPeerReady(peerIdx,actual,enableAt)) return true;
    const Agreement a{{b.flow.owner,{Interface::Direct,b.flow.path.peer,m.tid}},
                      ids.agreement+1,m.head,granted,false};
    auto *slot=DirectBa::openLane(*directReorder,a.epoch,m.head,granted);
    if (!slot) return respond(37);
    // BARs may arrive during synchronous installation. Reserve response space first and revalidate the
    // epoch before sending.
    if (!d.ba.queueOut(peerIdx,scope,acceptance,a.epoch)) {
        DirectBa::releaseLane(slot);
        return true;
    }
    ++ids.agreement;
    if (const auto result=awdl.directAgreement(a,true); result!=Setting::Applied) {
        d.ba.dropSuccessResponsesFor(peerIdx,m.tid);
        DirectBa::releaseLane(slot);
        return result==Setting::Refused && respond(37);
    }
    discardDelete(direct,peerIdx,false,m.tid,d.ba.deletes[peerIdx].rx[m.tid],enableAt,a.epoch);
    r={a,enableAt,notice.at,m.timeout,m.dialog,DirectBa::RxSession::Active,true,notice.calibrated,slot};
    if (notice.calibrated && notice.at>peer.rxFence[m.tid]) peer.rxFence[m.tid]=notice.at;
    [[maybe_unused]] const auto adopted=d.ba.adoptDelivered(d,peerIdx,notice);
#ifdef WA_EVENT_PROBE
    auto &trace=d.io.step.log;
    d.io.step.evidence.ba(enableAt,direct.operation,trace.boot,peerIdx,false,m.tid,r.dialog,
                          a.epoch,DirectEvidence::RxOpen,r.state);
    trace.rxOpen[trace.rxOpens++%StepTrace::rxOpenCount]={
        notice.at,front.clock.observed(now),direct.operation,adopted,trace.boot,uint32_t(b.session),
        a.head,m.tid,a.width,uint8_t(peerIdx+1),actual.primary,m.dialog,uint8_t(notice.calibrated)};
#endif
    return true;
}

bool Coordinator::handleDirectBaAction(unsigned peerIdx,const DirectBa::Notice &notice,
                                       ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now) {
    const auto &m=notice.message;
    if (m.op==BaMessage::Request) return beginDirectRx(peerIdx,notice,actual,phase,now);
    auto &d=direct.data;
    const auto &b=d.bound[peerIdx];
    auto &peer=d.ba.peers[peerIdx];
    const auto at=front.clock.observed(now);
    if (m.op==BaMessage::Delete) {
        if (m.fromInitiator()) {
            if (device.directBlockAck.rx!=BlockAckPolicy::Host) return true;
            auto &r=peer.rx[m.tid];
            if (notice.calibrated && notice.at<peer.rxFence[m.tid]) return true;
            if (r.state==DirectBa::RxSession::Active) {
                if ((r.establishedCalibrated || !notice.calibrated) && notice.at<r.establishedAt)
                    return true;
                if (!retireDirectRx(peerIdx,m.tid,true,true)) return false;
            }
            if (notice.calibrated && notice.at>peer.rxFence[m.tid])
                peer.rxFence[m.tid]=notice.at;
        } else if (!m.tid && device.directBlockAck.tx==BlockAckPolicy::Host) {
            auto &s=peer.tx;
            if (s.state==DirectBa::TxSession::Idle || notice.at<s.startedAt) return true;
            if (s.state==DirectBa::TxSession::Active || s.state==DirectBa::TxSession::Activating) {
                s.state=DirectBa::TxSession::Retiring;
                s.retiringReason=0;
            } else if (s.state!=DirectBa::TxSession::Retiring) {
                s={};
                peer.txConfirmed=0;
            }
        }
        return true;
    }
    if (m.op==BaMessage::Response && !m.tid && device.directBlockAck.tx==BlockAckPolicy::Host) {
        auto &s=peer.tx;
        if (s.state!=DirectBa::TxSession::Waiting || s.dialog!=m.dialog || s.expires(notice.at) ||
            notice.at<s.startedAt) return true;
        if (!b.activePhy.active() || !baAcceptResponse(m,256u,s.a.width)) {
            s={};
            if (m.code) s.retryAt=at+baRefusalUs;
            return true;
        }
        discardDelete(direct,peerIdx,true,0,d.ba.deletes[peerIdx].tx,at,s.a.epoch);
        s.timeout=m.timeout;
        s.state=DirectBa::TxSession::Activating;
        s.since=at;
    }
    return true;
}

bool Coordinator::sendDirectBa(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now,
                               uint32_t allowedPeers) {
    auto &w=direct;
    auto &d=w.data;
    auto &ba=d.ba;
    auto &p=w.io.plan;
    if (ba.flight.owner || !directWindowOpen(actual,phase,front.clock.observed(now))) return true;
    const auto bound=[&](unsigned i) {
        const auto &b=d.bound[i];
        const auto &q=d.io.wanted[i];
        return b.flow.owner && b.installed && !b.retiring && b.session==w.session &&
               q.key && !q.removing && q.lifetime==b.lifetime && q.destination==b.remote;
    };
    // Create tickets at submission. Busy, window transitions and local refusals leave unsent deletes
    // pending.
    const auto submit=[&](const DirectBa::Outgoing &entry) {
        auto &peer=ba.peers[entry.peer];
        const auto &b=d.bound[entry.peer];
        const auto &q=d.io.wanted[entry.peer];
        const bool txDir=entry.message.byInitiator();
        if ((txDir ? device.directBlockAck.tx : device.directBlockAck.rx)!=BlockAckPolicy::Host)
            return Offer::Drop;
        const auto stamp=front.clock.observed(now);
        if (!directWindowOpen(actual,phase,stamp)) return Offer::Busy;
        const auto pw=w.peerWindow(q,phase,actual.primary,stamp);
        const bool freshLive=pw.known ? (pw.live && pw.until>stamp) :
            (pw.allowBootstrap && (q.shares(phase.index,actual.primary) || d.lastSeen(q.destination,q.since)));
        if (pw.known && pw.live && pw.until<phase.end) w.schedule(pw.until);
        const auto phy=directPeerPhy(q,actual,pw.known ? pw.peerClass : 0);
        if (!q.admitted || !freshLive || !awdl.peerReady(b.identity(),actual,phy)) return Offer::Busy;
        const bool peerAllowed=(allowedPeers&(1u<<entry.peer))!=0;
        if (entry.message.op!=BaMessage::Delete && !peerAllowed) return Offer::Busy;
        auto deadline=phase.end;
        if (pw.known && pw.until<deadline) deadline=pw.until;
        if (stamp>=deadline) return Offer::Busy;
        uint8_t buf[40]{};
        const auto n=wa_wifi_write_ba_peer(p.air.local,b.remote.bytes,p.air.bssid,&entry.message,
                                           w.sequence,buf,sizeof buf);
        if (!n) return Offer::Drop;
        if (!++d.serial) ++d.serial;
        const Ticket t{b.flow.owner,d.serial,Kind::Action,Payload::Other,
                       {Interface::Direct,b.flow.path.peer,entry.message.tid}};
        const auto answer=awdl.transmitDirect(t,deadline,actual,buf,unsigned(n));
        if (answer==Offer::Fault || answer==Offer::Busy) return answer;
        if (answer==Offer::Drop && entry.message.op==BaMessage::Request) {
            peer.tx={};
            peer.tx.retryAt=phase.end;
        }
        if (answer==Offer::Queued) {
            ba.flight=t;
            ba.sentAction=entry;
            ba.sentEnd=phase.end;
            w.sequence=uint16_t((w.sequence+1)&4095);
            if (entry.message.op==BaMessage::Request &&
                peer.tx.state==DirectBa::TxSession::Request &&
                peer.tx.dialog==entry.message.dialog) {
                peer.tx.state=DirectBa::TxSession::Waiting;
                peer.tx.since=stamp;
                peer.tx.startedAt=stamp;
            }
        }
#ifdef WA_EVENT_PROBE
        d.io.step.evidence.ba(stamp,w.operation,d.io.step.log.boot,entry.peer,txDir,entry.message.tid,
            entry.message.dialog,entry.agreementEpoch,
            answer==Offer::Queued ? DirectEvidence::Queued : DirectEvidence::LocalDrop,
            txDir ? unsigned(peer.tx.state) : unsigned(peer.rx[entry.message.tid].state),
            uint32_t(entry.message.code)|(unsigned(entry.message.op)<<16),txDir ? peer.tx.retryAt : 0);
#endif
        return answer;
    };
    // Deletes use separate capacity so a busy peer cannot displace another peer's notifications.
    for (unsigned i=0;i<Counters::peers;++i) {
        auto &owed=ba.deletes[i];
        const auto &b=d.bound[i];
        if (!owed.session || !bound(i) || owed.session!=b.session ||
            owed.lifetime!=b.lifetime || !(owed.remote==b.remote)) continue;
        for (unsigned j=0;j<=8;++j) {
            const bool tx=j==0;
            const auto tid=uint8_t(tx ? 0 : j-1);
            auto &item=tx ? owed.tx : owed.rx[tid];
            if (!item.reason) continue;
            const auto answer=submit({uint8_t(i),b.baScope(),item.epoch,BaMessage::delba(tid,item.reason,tx)});
            if (answer==Offer::Fault) return false;
            if (answer==Offer::Queued) { item={}; return true; }
        }
    }
    for (unsigned k=0;k<ba.outCount;) {
        const auto entry=ba.out[k];
        const auto &b=d.bound[entry.peer];
        const auto &peer=ba.peers[entry.peer];
        if (!bound(entry.peer) || !(b.baScope()==entry.scope)) {
            discardBa(w,k,time,BaDiscard::Binding);
            continue;
        }
        const auto stamp=front.clock.observed(now);
        if (entry.message.op==BaMessage::Request) {
            if (peer.tx.state!=DirectBa::TxSession::Request || peer.tx.a.epoch!=entry.agreementEpoch ||
                peer.tx.dialog!=entry.message.dialog || peer.tx.expires(stamp)) {
                discardBa(w,k,stamp,BaDiscard::Stale);
                continue;
            }
            if (d.busy(b.flow)) { ++k; continue; }
        } else if (!entry.message.code) {
            const auto &r=peer.rx[entry.message.tid];
            if (r.state!=DirectBa::RxSession::Active || r.a.epoch!=entry.agreementEpoch ||
                r.dialog!=entry.message.dialog || r.expires(stamp)) {
                discardBa(w,k,stamp,BaDiscard::Stale);
                continue;
            }
        }
        const auto answer=submit(entry);
        if (answer==Offer::Fault) return false;
        if (answer==Offer::Busy) { ++k; continue; }
        ba.removeOutAt(k);
        if (answer==Offer::Queued) return true;
    }
    return true;
}

bool Coordinator::serviceDirectBa(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now,
                                  uint32_t allowedPeers) {
    auto &w=direct;
    auto &d=w.data;
    auto &ba=d.ba;
    for (unsigned count=ba.noticeCount;count;--count) {
        const auto notice=ba.notices[ba.noticeHead];
        ba.noticeHead=(ba.noticeHead+1)%DirectBa::noticeCapacity;
        --ba.noticeCount;
        if (notice.session!=w.session) continue;
        unsigned peerIdx=Counters::peers;
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto &b=d.bound[i];
            const auto &q=d.io.wanted[i];
            if (b.flow.owner && b.installed && !b.retiring && b.session==w.session &&
                q.key && !q.removing && q.lifetime==b.lifetime && b.remote==notice.remote) {
                peerIdx=i;
                break;
            }
        }
        if (peerIdx>=Counters::peers) continue;
        if (notice.at<d.io.wanted[peerIdx].since) continue;
#ifdef WA_EVENT_PROBE
        const auto &m=notice.message;
        const bool tx=m.op==BaMessage::Response || (m.op==BaMessage::Delete && !m.fromInitiator());
        const auto &peer=ba.peers[peerIdx];
        const auto &r=peer.rx[m.tid];
        const auto epoch=tx ? peer.tx.a.epoch : r.a.epoch;
#endif
        if (!handleDirectBaAction(peerIdx,notice,actual,phase,now)) return false;
#ifdef WA_EVENT_PROBE
        d.io.step.evidence.ba(notice.at,w.operation,d.io.step.log.boot,peerIdx,tx,m.tid,m.dialog,epoch,
            DirectEvidence::Received,tx ? unsigned(peer.tx.state) : unsigned(r.state),
            uint32_t(m.code)|(unsigned(m.op)<<16),tx ? peer.tx.retryAt : 0);
#endif
    }
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &b=d.bound[i];
        if (!b.flow.owner || !b.installed || b.retiring) continue;
        auto &peer=ba.peers[i];
        const auto at=front.clock.observed(now);
        auto &owed=ba.deletes[i];
        for (uint8_t tid=0;tid<8;++tid) {
            const auto &r=peer.rx[tid];
            if (r.state==DirectBa::RxSession::Active && (!b.activePhy.active() || r.expires(at))) {
                const uint8_t reason=!b.activePhy.active() ? 37 : 39;
                const uint64_t rxEpoch=r.a.epoch;
                if (!retireDirectRx(i,tid,true,true)) return false;
                if (device.directBlockAck.rx==BlockAckPolicy::Host)
                    owed.remember(b.baScope(),b.remote,BaMessage::delba(tid,reason,false),rxEpoch);
            }
        }
        auto &s=peer.tx;
        const auto txAt=front.clock.observed(now);
#ifdef WA_EVENT_PROBE
        const auto previous=s.state;
        const auto epoch=s.a.epoch;
        const auto dialog=s.dialog;
        const bool expired=s.expires(txAt);
#endif
        if (s.state==DirectBa::TxSession::Activating) {
            if (!b.activePhy.active() || s.expires(txAt)) {
                s.state=DirectBa::TxSession::Retiring;
                s.retiringReason=b.activePhy.active() ? 39 : 37;
            } else if (!d.busy(b.flow) && directWindowOpen(actual,phase,txAt) &&
                     directPeerReady(i,actual,txAt)) {
                const auto result=awdl.directAgreement(s.a,true);
                if (result==Setting::Fault) return false;
                s.hwInstalled=result==Setting::Applied;
                s.state=s.hwInstalled ? DirectBa::TxSession::Active : DirectBa::TxSession::Retiring;
                s.since=txAt;
                if (!s.hwInstalled) {
                    s.retiringReason=37;
                    s.retryAt=txAt+baRefusalUs;
                }
            }
        } else if (s.state==DirectBa::TxSession::Active) {
            if (!b.activePhy.active() || s.expires(txAt)) {
                s.state=DirectBa::TxSession::Retiring;
                s.retiringReason=!b.activePhy.active() ? 37 : 39;
            }
        } else if (s.state==DirectBa::TxSession::Waiting || s.state==DirectBa::TxSession::Request) {
            if (!b.activePhy.active() || s.expires(txAt)) s={};
        } else if (s.state==DirectBa::TxSession::Idle && device.directBlockAck.tx==BlockAckPolicy::Host && b.activePhy.active() &&
                   ids.agreement!=UINT64_MAX) {
            if (txAt<s.retryAt) { peer.txConfirmed=0; continue; }
            if (!owed.tx.reason && peer.txConfirmed>=2 && (allowedPeers&(1u<<i)) &&
                directWindowOpen(actual,phase,txAt) && directPeerReady(i,actual,txAt)) {
                // Queue the request before freezing SSN. Allow normal QoS when other peers fill the queue.
                if (ba.outCount>=DirectBa::outCapacity) continue;
                if (!++ids.dialog) ++ids.dialog;
                const auto head=uint16_t(b.qosSequence&4095);
                if (!ba.queueOut(i,b.baScope(),BaMessage::request(0,ids.dialog,head,64),ids.agreement+1))
                    continue;
                peer.txConfirmed=0;
                s.a={{b.flow.owner,{Interface::Direct,b.flow.path.peer,0}},++ids.agreement,
                     head,64,true};
                s.requestEnd=phase.end;
                s.dialog=ids.dialog;
                s.since=s.startedAt=txAt;
                s.state=DirectBa::TxSession::Request;
            }
        }
#ifdef WA_EVENT_PROBE
        if (s.state!=previous) {
            const auto event=previous==DirectBa::TxSession::Waiting && expired ? DirectEvidence::Expired :
                s.state==DirectBa::TxSession::Request ? DirectEvidence::Request : DirectEvidence::Changed;
            d.io.step.evidence.ba(txAt,w.operation,d.io.step.log.boot,i,true,0,s.dialog ? s.dialog : dialog,
                s.a.epoch ? s.a.epoch : epoch,event,s.state,s.retiringReason,s.retryAt);
        }
#endif
        if (s.state!=DirectBa::TxSession::Retiring || d.busy(b.flow)) continue;
        if (s.hwInstalled && awdl.directAgreement(s.a,false)!=Setting::Applied) return false;
        s.hwInstalled=false;
        if (s.retiringReason) owed.remember(b.baScope(),b.remote,BaMessage::delba(0,s.retiringReason,true),s.a.epoch);
        const auto retry=s.retryAt;
        s={};
        s.retryAt=retry;
#ifdef WA_EVENT_PROBE
        d.io.step.evidence.ba(txAt,w.operation,d.io.step.log.boot,i,true,0,dialog,epoch,
                              DirectEvidence::Closed,s.state,0,retry);
#endif
    }
    return sendDirectBa(actual,phase,now,allowedPeers);
}
}
#endif
