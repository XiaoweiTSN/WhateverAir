#include "client.hpp"

namespace wa {
LinkTrace Client::negotiation() const {
    if (!online()) return {};
    auto out=ba.counters;
    out.wmm=wmm.active;
    out.htMcs=ap.ht.mask;
    out.phyMode=uint32_t(phy.mode);
    out.widthMHz=operating.widthMHz;
    out.centerChannel=operating.center;
    out.streams=phy.streams;
    out.htMcs2=phy.htMcs[1];
    out.vhtRxMcs=phy.vhtRxMcs;
    out.vhtTxMcs=phy.vhtTxMcs;
    out.heRxMcs=phy.heRxMcs;
    out.heTxMcs=phy.heTxMcs;
    out.bssColor=phy.bssColorValue();
    for (unsigned tid=0;tid<8;++tid) {
        if (ba.send[tid].state==BaSession::Active) out.txBa|=1u<<tid;
        if (ba.receive[tid].state==BaSession::Active) out.rxBa|=1u<<tid;
    }
    return out;
}

bool Client::openRx(Flow f,uint64_t epoch,ChannelSpec ch,uint16_t first,unsigned width,RxStream &storage) {
    return device.blockAck.rx==BlockAckPolicy::Device && claimRx(f,epoch,ch,first,width,storage);
}

bool Client::claimRx(Flow f,uint64_t epoch,ChannelSpec ch,uint16_t first,unsigned width,RxStream &storage) {
    const auto tid=f.path.tid;
    if (!online() || !wmm.active || !ap.ht.active() || !f.valid() || f.path.interface!=Interface::Station ||
        f.owner!=owner || !(ch==operating) || lastRx[tid]>=epoch || incoming[tid] ||
        !storage.start(epoch,first,width)) return false;
    lastRx[tid]=epoch;
    incoming[tid]=&storage;
    ++streams;
    return true;
}

bool Client::closeRx(Flow f,uint64_t epoch) {
    return device.blockAck.rx==BlockAckPolicy::Device && releaseRx(f,epoch);
}

bool Client::releaseRx(Flow f,uint64_t epoch) {
    const auto tid=f.path.tid;
    if (!f.valid() || f.path.interface!=Interface::Station || f.owner!=owner ||
        !incoming[tid] || epoch!=lastRx[tid]) return false;
    incoming[tid]->reset();
    incoming[tid]=nullptr;
    --streams;
    return true;
}

void Client::clearRx() {
    for (auto &lane:incoming) {
        if (lane) lane->reset();
        lane=nullptr;
    }
    streams=0;
    ba={};
}

bool Client::rxPending() const {
    if (streams) for (auto *lane:incoming)
        if (lane && lane->pending()) return true;
    return false;
}

bool Client::deliverLane(RxStream &lane) {
    return lane.deliver([&] { return front.receiveReady(); }, [&](const RxStream::Packet &packet) {
        frame(packet.bytes,packet.size,ap.channel,packet.sec,packet.format);
    });
}

bool Client::flushRx(uint64_t now) {
    // Defer reorder timeouts off channel so Step::Receive cannot discard buffered frames. Resume delivery
    // on return. Scans keep can_receive set.
    if (!streams || !control.apply(Step::Receive,owner,0,operating)) return true;
    for (unsigned tid=0;tid<8;++tid) {
        auto *lane=incoming[tid];
        if (!lane) continue;
        auto &r=ba.receive[tid];
        if (r.state==BaSession::Retiring) {
            if (!lane->drainInto([&] { return front.receiveReady(); }, [&](const RxStream::Packet &packet) {
                    frame(packet.bytes,packet.size,ap.channel,packet.sec,packet.format);
                })) return false;
            if (!releaseRx(r.a.flow,r.a.epoch)) return false;
            r={};
            continue;
        }
        if (now) lane->timeout(now,tid);
        if (!deliverLane(*lane)) return false;
    }
    return true;
}

// Check and copy while borrowing the RX page. Release batches after returning it to avoid callback reentry.
void Client::receive(const uint8_t *p,unsigned n,uint8_t ch,const Security &sec,uint64_t now,RxFormat format) {
    if (!owner || closing || ch!=ap.channel || !p || n<20) return;
    if (*p==0xd0 && online() && ap.ht.active()) {
        BaMessage m{};
        const bool plain=!(sec.decrypted || sec.validPn || sec.key || sec.pn);
        const bool allowed=plain && control.apply(Step::Receive,owner,0,operating);
        const bool valid=allowed && wa_wifi_read_ba(&ap,local,p,n,&m);
#ifdef WA_BA_PROBE
        auto &trace=diagnostics.ba;
        ++trace.actions;
        if (!plain) {
            ++trace.security;
            trace.lastSecurity=unsigned(!!sec.decrypted) | (unsigned(!!sec.validPn)<<1) |
                               (unsigned(!!sec.key)<<2) | (unsigned(!!sec.pn)<<3);
        } else if (!allowed) ++trace.denied;
        else if (!valid) {
            ++trace.rejected;
            trace.lastRejectSize=n;
            trace.lastFlags=p[1];
            trace.lastMismatch=n<24 ? 8u :
                unsigned(!!__builtin_memcmp(p+4,local,6)) |
                (unsigned(!!__builtin_memcmp(p+10,ap.bssid,6))<<1) |
                (unsigned(!!__builtin_memcmp(p+16,ap.bssid,6))<<2);
        } else if (ba.count>=8) ++trace.full;
        else if (m.op==BaMessage::Request) ++trace.requests;
        else if (m.op==BaMessage::Response) ++trace.responses;
        else ++trace.deletes;
#endif
        // Peer ADDBA requests and initiator DELBAs affect local RX.
        const bool inbound=m.byInitiator();
        if (!valid || ba.count>=8 || (inbound ? device.blockAck.rx : device.blockAck.tx)!=BlockAckPolicy::Host) {
            ++stats.ignored;
            return;
        }
        ba.notices[(ba.head+ba.count)%8]=m;
        ++ba.count;
        return;
    }
    if (*p==0x84) {
        CompressedBar bar{};
        if (!readCompressedBar(local,p,n,bar) || !incoming[bar.tid] ||
            ba.receive[bar.tid].state==BaSession::Retiring ||
            sec.decrypted || sec.validPn || sec.key || sec.pn ||
            __builtin_memcmp(p+10,ap.bssid,6) || !control.apply(Step::Receive,owner,0,operating) ||
            !incoming[bar.tid]->bar(bar.ssn)) ++stats.ignored;
        return;
    }
    if (streams && n>=26 && *p==0x88 && !(p[4]&1) && (p[24]&15)<8) {
        const unsigned tid=p[24]&15;
        auto *lane=incoming[tid];
        if (lane) {
#ifdef WA_EVENT_PROBE
            auto &obs=diagnostics.timing.reception;
            obs.head=lane->window.head;
#endif
            if (ba.receive[tid].state==BaSession::Retiring) {
#ifdef WA_EVENT_PROBE
                obs.reject=EchoReception::Retiring;
#endif
                // Until the tail drains, keep same-TID QoS unicast out of frame(). Advancing the replay PN
                // during a command or RX batch would invalidate buffered frames.
                ++stats.ignored;
                ++ba.counters.rxDiscarded;
                return;
            }
            // Unaggregated group frames have separate sequence numbers. Verify headers, addresses, keys and
            // the PN floor before moving the window.
            const auto r=wa_wifi_read(&ap,local,p,n,&sec,&replay,rx,sizeof rx,true);
            const bool valid=(r.kind==Received::Data || r.kind==Received::Key) && (!mlme.secure || r.encrypted);
            const bool allowed=valid && control.apply(Step::Receive,owner,0,operating);
            if (!allowed || !lane->accept(r.sequence,now,p,n,sec,format)) {
#ifdef WA_EVENT_PROBE
                obs.reject=!valid ? EchoReception::Invalid : !allowed ? EchoReception::Permission :
                    lane->ready() ? EchoReception::Backlog : EchoReception::Window;
                if (valid && r.kind==Received::Data)
                    obs.rejectedTag=diagnostics.timing.echo.offered(owner,EchoTrace::key(rx,r.bytes,true));
#endif
                ++stats.ignored;
                ++ba.counters.rxDiscarded;
            } else {
                ++ba.counters.rxWindow;
                ba.receive[r.tid].since=now;
#ifdef WA_EVENT_PROBE
                if (r.kind==Received::Data) {
                    const auto tag=EchoTrace::key(rx,r.bytes,true);
                    if (tag) {
                        auto &d=diagnostics.timing;
                        const bool held=lane->window.tags[r.sequence&63]!=0;
                        const auto flags=uint8_t((tid<<4)|(held ? EchoTrace::Held : 0)|(p[1]&8));
                        d.echo.note(EchoTrace::Reorder,owner,tag,0,d.stamp(),flags,
                                    r.sequence,obs.head,lane->window.head,&obs);
                    }
                }
#endif
            }
            return;
        }
    }
    frame(p,n,ch,sec,format);
}

bool Client::startTx(Flow f,unsigned width,uint64_t now) {
    if (device.blockAck.tx!=BlockAckPolicy::Host || !online() || !ap.ht.active() || ba.policy.disableTx ||
        !canPull() || changingQueues() || !width || width>64 || ids.agreement==UINT64_MAX) return false;
    auto effective=f;
    if (!route(effective) || !(effective.path==f.path)) return false;
    const auto tid=f.path.tid;
    auto &s=ba.send[tid];
    if (s.state!=BaSession::Idle) return false;
    s.a={f,++ids.agreement,uint16_t(qosSequence[tid]&4095),ba.clamp(width),true};
    s.clipped=s.a.width<width;
    if (!++ids.dialog) ++ids.dialog;
    s.dialog=ids.dialog;
    s.since=now;
    s.state=BaSession::Request;
    return true;
}

bool Client::reserveRx(Flow f,unsigned width,RxStream &storage) {
    if (device.blockAck.rx!=BlockAckPolicy::Host || !online() || !ap.ht.active() || !f.valid() || f.owner!=owner ||
        f.path.interface!=Interface::Station || !width || width>64 || storage.bound() ||
        incoming[f.path.tid] || ba.reserved[f.path.tid].storage) return false;
    for (auto &r:ba.reserved) if (r.storage==&storage) return false;
    if (ids.agreement<lastRx[f.path.tid]) ids.agreement=lastRx[f.path.tid];
    ba.reserved[f.path.tid]={&storage,uint8_t(width)};
    return true;
}

// Device task only. Keep the response on Busy without repeating table changes.
bool Client::sendAction(uint64_t now) {
    const auto &m=ba.out;
    const auto n=wa_wifi_write_ba(&ap,local,&m,sequence,tx,sizeof tx);
    if (!n) return false;
    Ticket ticket{owner,0,Kind::Action,Payload::Other,{Interface::Station,0,m.tid}};
#ifdef WA_BA_PROBE
    ticket.baRequest=m.op==BaMessage::Request;
#endif
    const auto result=submit(ticket,now,unsigned(n));
    if (result==Offer::Busy) return true;
    if (result==Offer::Drop && m.op==BaMessage::Request) {
        ba.send[m.tid]={};
        ba.sending=false;
        return true;
    }
    if (result!=Offer::Queued) return false;
    ++sequence;
    if (m.op==BaMessage::Request) {
        ++ba.counters.txRequest;
#ifdef WA_BA_PROBE
        diagnostics.ba.txMask|=1u<<m.tid;
#endif
        auto &s=ba.send[m.tid];
        s.requestSerial=serial;
        s.state=BaSession::Waiting;
        s.since=now;
    }
    ba.sending=false;
    return true;
}

// Zero means peer teardown or replacement. Local reasons are 37 for disuse and 39 for idle timeout.
bool Client::endAgreement(BaSession &s,uint8_t reason) {
    const auto &a=s.a;
    const auto tid=a.flow.path.tid;
    // Request waits for earlier data completions. No hardware entry exists yet for Retiring.
    if (a.transmit && (s.state==BaSession::Active || s.state==BaSession::Retiring) && ba.flights[tid]) {
        s.state=BaSession::Retiring;
        s.retiringReason=reason;
        return true;
    }
    if (!a.transmit && s.state==BaSession::Retiring) {
        // Hardware removed, DELBA queued. Explicit DELBA or renegotiation frees the remaining buffers.
        if (!releaseRx(a.flow,a.epoch)) return false;
        s={};
        return true;
    }
    // No entry exists before the request or while awaiting a response. Cancel sent requests on the peer
    // too.
    if (s.state==BaSession::Request) reason=0;
    else if (s.state!=BaSession::Waiting && radio.hostAgreement(a,false)!=Setting::Applied) return false;
    // Renegotiate after the next successful regular transmission following teardown. Avoid per-packet
    // retries on rejection or silence.
    if (reason) {
        ba.out=BaMessage::delba(tid,reason,a.transmit);
        ba.sending=true;
    }
    if (!a.transmit) {
        // For local teardown with the same valid key, flush verified frames in order. On backpressure or
        // absence, remove hardware and send DELBA once, then retain the batch until flushRx drains it. Peer
        // DELBA, renegotiation, PTK changes and disconnects skip this flush to isolate keys and sessions.
        if (reason && incoming[tid]) {
            auto &lane=*incoming[tid];
            if (control.apply(Step::Receive,owner,0,operating))
                lane.drainInto([&] { return front.receiveReady(); }, [&](const RxStream::Packet &packet) {
                    frame(packet.bytes,packet.size,ap.channel,packet.sec,packet.format);
                });
            if (lane.pending()) {
                s.state=BaSession::Retiring;
                s.retiringReason=reason;
                return true;
            }
        }
        if (!releaseRx(a.flow,a.epoch)) return false;
    }
    s={};
    return true;
}

bool Client::beginRx(BaMessage m,uint64_t now) {
    ++ba.counters.rxRequest;
    const auto tid=m.tid;
    auto &s=ba.receive[tid];
    const auto &r=ba.reserved[tid];
    const uint16_t maxRequest=phy.he() ? 256u : 64u;
    uint8_t available=0;
    uint16_t status=baCheckRequest(m,maxRequest,r.storage ? r.width : 0u,available);
    const uint8_t granted=ba.clamp(available);
    if (!status) {
        if (!r.storage || ids.agreement==UINT64_MAX) status=37;
        else if (s.state==BaSession::Active && s.dialog==m.dialog) {
            // The peer may have missed our reply. Repeat the same result without resetting the reorder
            // window.
            if (!baMatchesActive(s.a,s.timeout,m,granted)) status=37;
        } else {
            if ((s.state==BaSession::Active || s.state==BaSession::Retiring) && !endAgreement(s,0))
                return false;
            const Agreement a{{owner,{Interface::Station,0,tid}},++ids.agreement,m.head,granted,false};
            if (!claimRx(a.flow,a.epoch,operating,m.head,a.width,*r.storage)) status=37;
            else if (const auto result=radio.hostAgreement(a,true); result!=Setting::Applied) {
                if (!releaseRx(a.flow,a.epoch) || result!=Setting::Refused) return false;
                status=37;
            } else {
                ++ba.counters.rxGranted;
                s={a,now,m.timeout,m.dialog,BaSession::Active};
                s.clipped=granted<available;
            }
        }
    }
    if (status) ++ba.counters.rxRefused;
    ba.out=BaMessage::response(tid,m.dialog,status,m.timeout,s.a.width);
    ba.sending=true;
    return true;
}

bool Client::handleAction(BaMessage m,uint64_t now) {
    auto &s=ba.send[m.tid];
    if (m.op==BaMessage::Request) return beginRx(m,now);
    if (m.op==BaMessage::Delete) {
        // A remote initiator tears down local RX. Otherwise only local TX changes.
        const bool inbound=m.fromInitiator();
        auto &dir=inbound ? ba.receive[m.tid] : s;
        if (dir.state==BaSession::Active || (inbound && dir.state==BaSession::Retiring))
            return endAgreement(dir,0);
        if (dir.state!=BaSession::Retiring) dir={};
        return true;
    }
    const bool matches=s.state==BaSession::Waiting && s.dialog==m.dialog && !s.expires(now);
#ifdef WA_BA_PROBE
    auto &trace=diagnostics.ba;
    trace.unmatched+=!matches;
    trace.lastCode=m.code;
    trace.lastWidth=m.width;
    trace.lastTid=m.tid;
    trace.lastWaitUs=matches && now>=s.since ? uint32_t(now-s.since) : 0;
#endif
    if (!matches || ba.incompatible(s)) return true;
    const uint16_t maxResponse=phy.he() ? 256u : 64u;
    const uint8_t prevWidth=s.a.width;
    if (!baAcceptResponse(m,maxResponse,s.a.width)) {
        if (m.code) ba.refusedUntil[m.tid]=now+baRefusalUs;
        ++ba.counters.txRefused;
        s={};
        return true;
    }
    if (s.a.width<prevWidth) s.clipped=false; // Raising the local limit does not lift the peer's cap.
    if (const auto result=radio.hostAgreement(s.a,true); result!=Setting::Applied) {
        if (result!=Setting::Refused) return false;
        ++ba.counters.txRefused;
        // Peer accepted but local installation failed. Cancel at the peer before applying rejection
        // backoff.
        ba.refusedUntil[m.tid]=now+baRefusalUs;
        ba.out=BaMessage::delba(m.tid,37,true);
        ba.sending=true;
        s={};
        return true;
    }
    ++ba.counters.txGranted;
    s.state=BaSession::Active;
    s.timeout=m.timeout;
    s.since=now;
    return true;
}

bool Client::serviceBa(uint64_t now,bool initiate) {
    if (ba.sending) {
        auto &s=ba.send[ba.out.tid];
        if (ba.out.op==BaMessage::Request && ba.incompatible(s)) {
            ba.sending=false;
            if (!endAgreement(s,0)) return false;
        } else if (ba.out.op==BaMessage::Request && s.expires(now)) {
            ba.sending=false;
            s={};
        } else {
            if (!sendAction(now)) return false;
            if (ba.sending) return true;
        }
    }
    // Firmware commands may deliver more frames. Only consume events present on entry.
    for (unsigned count=ba.count;count;--count) {
        const auto m=ba.notices[ba.head];
        ba.head=(ba.head+1)%8;
        --ba.count;
        if (!handleAction(m,now)) return false;
        if (ba.sending) {
            if (!sendAction(now)) return false;
            if (ba.sending) return true;
        }
    }
    if (initiate && ba.ready && !changingQueues()) {
        for (uint8_t tid=0;tid<8;++tid) {
            if (!(ba.ready&(1u<<tid))) continue;
            ba.ready&=uint8_t(~(1u<<tid));
            // Freeze the next sequence number for this TID and wait for all completions before sending the
            // request.
            if (now>=ba.refusedUntil[tid]) startTx({owner,{Interface::Station,0,tid}},64,now);
        }
    }
    for (uint8_t tid=0;tid<8;++tid) {
        auto &s=ba.send[tid];
        auto &r=ba.receive[tid];
        if (ba.incompatible(r)) {
            if (!endAgreement(r,37)) return false;
        } else if (r.state==BaSession::Active && r.expires(now) && !endAgreement(r,39)) return false;
        if (ba.sending) return sendAction(now);
        if (s.state==BaSession::Retiring) {
            if (!endAgreement(s,s.retiringReason)) return false;
        } else if (ba.incompatible(s)) {
            if (!endAgreement(s,37)) return false;
        } else if (s.state==BaSession::Active) {
            if (s.expires(now) && !endAgreement(s,39)) return false;
        } else if (s.state!=BaSession::Idle && s.expires(now)) {
            if (s.state==BaSession::Waiting) ++ba.counters.txExpired;
            s={};
        } else if (s.state==BaSession::Request && !ba.flights[tid]) {
            ba.out=BaMessage::request(tid,s.dialog,s.a.head,s.a.width);
            ba.sending=true;
        }
        if (ba.sending) return sendAction(now);
    }
    return true;
}
}
