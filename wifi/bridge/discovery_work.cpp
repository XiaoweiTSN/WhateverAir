#include "coordinator.hpp"

namespace wa {
namespace {
bool same(const uint8_t *a,const uint8_t *b) { return !__builtin_memcmp(a,b,6); }
bool blank(const uint8_t *a) { return !(a[0]|a[1]|a[2]|a[3]|a[4]|a[5]); }

// Project wrapping AW numbers onto one slot start. Require residual below half a basic AW.
bool samePhase(const DiscoveryTiming &t,uint64_t epoch,uint16_t number) {
    const auto unit=uint64_t(t.period)*1024;
    const auto predicted=epoch+uint16_t(t.number-number)*unit;
    return (predicted>t.epoch ? predicted-t.epoch : t.epoch-predicted)<unit/2;
}
}

#include "direct_work.inc"

#ifdef WA_EVENT_PROBE
#include "discovery_observation.inc"
#endif

void DiscoveryWork::reset() {
    data.reset();
#ifdef WA_EVENT_PROBE
    observer.clear();
#endif
    listening={};
    // Device stopped. Preserve counters across boots but discard templates, grants and undelivered
    // messages.
    erase(&io.plan,sizeof io.plan);
    active=leader=activeRoot={};
    observation={};
    for (auto &v:livePeers) v={};
    liveNext=0;
    reference={};
    io.locked=false;
    session=operation=generation=refused=0;
    psfAt=usedMessage=skipped=io.next=attemptedEnd=0;
    pendingTx=serial=sequence=visitNumber=visitLast=0;
    visitAttempted=false;
    io.window={};
    io.consumed();
}

void DiscoveryWork::close(uint64_t now) {
    if (!io.window.channel) return;
    // Residence may last longer than this window's grant. Report actual duration on early cancellation.
    io.finished=now<io.window.end ? now : io.window.end;
    io.window.channel=0;
}

bool DiscoveryWork::follow(const Observation &o,uint64_t now) {
    const auto &a=io.plan.air;
    const auto &t=a.timing;
    const auto cycle=uint64_t(t.period)*1024*t.step*t.count;
    if (!o.at || now<o.at || same(a.master,a.local) || !same(a.master,o.from.bytes) ||
        now-o.at>=cycle) return false;
    auto aligned=t;
    if (!wa_awdl_follow(&aligned,&o.ref,o.at)) {
#ifdef WA_EVENT_PROBE
        ++io.alignRejected;
#endif
        return false;
    }
    // One delayed down sample can shift the projected start. Require an independent preceding sample
    // supporting the shift. Replace observation afterward so repeated reads or identical RX times cannot
    // corroborate themselves.
    if (io.locked && same(o.ref.master,observation.ref.master) &&
        !samePhase(aligned,reference.epoch,reference.number)) {
        auto prior=t;
        if (o.at<=observation.at || o.at-observation.at>=cycle ||
            !wa_awdl_follow(&prior,&observation.ref,observation.at) ||
            !samePhase(aligned,prior.epoch,prior.number)) return false;
    }
    DiscoveryPhase before{},after{};
    if (!wa_awdl_phase(&aligned,now,&after)) return false;
    if (wa_awdl_phase(&reference,now,&before)) {
#ifdef WA_EVENT_PROBE
        io.counters[DiscoveryChannel::AdjustUs]=uint32_t(after.start>before.start ? after.start-before.start : before.start-after.start);
        if (before.number!=after.number || before.index!=after.index) io.data.step.invalidate();
#endif
        // Small corrections within the same slot affect later phases without repeating START.
        if (io.window.channel && io.window.number==after.number && after.end<io.window.end) io.window.end=after.end;
    }
    reference=aligned;
#ifdef WA_EVENT_PROBE
    observer.lastAligned=o.at;
    if (now-o.at>io.sampleAgeUs) io.sampleAgeUs=uint32_t(now-o.at);
#endif
    io.locked=true;
    io.note(DiscoveryChannel::Aligned);
    return true;
}

void DiscoveryWork::select(uint64_t now) {
    const auto &a=io.plan.air;
    const bool restart=io.plan.session!=session;
    if (restart) {
        close(now);
        listening={};
        data.presentCount=0;
        for (auto &v:data.recent) v={};
        for (auto &v:livePeers) v={};
        liveNext=0;
        observation={};
        activeRoot={};
        session=io.plan.session;
        sequence=0;
        psfAt=skipped=attemptedEnd=0;
    }
    const bool changed=!same(a.master,leader.bytes);
    const bool rootChanged=!same(io.plan.root,activeRoot.bytes);
    const bool initClock=restart || !reference.period || !reference.presence ||
        reference.period!=a.timing.period || reference.presence!=a.timing.presence;
#ifdef WA_EVENT_PROBE
    if (initClock || changed || reference.step!=a.timing.step || reference.count!=a.timing.count)
        io.data.step.invalidate();
#endif
    // Reset time only on a new session or incompatible period/presence. Preserve phase across master
    // changes including self-election, then reanchor from fresh samples to avoid a jump back to boot time.
    if (initClock || changed || rootChanged) {
#ifdef WA_EVENT_PROBE
        observer.lastAligned=0;
#endif
        __builtin_memcpy(leader.bytes,a.master,6);
        io.locked=false;
        if (initClock) reference=a.timing;
        follow(observation,now);
    }
    reference.count=a.timing.count;
    reference.step=a.timing.step;
    // After reference changes, immediately bind accepted same-tree samples to syncedLocalRoot. This
    // prevents stale 143 revival on expiry or departure after a root switch.
    if (rootChanged) {
        __builtin_memcpy(activeRoot.bytes,io.plan.root,6);
        for (auto &e:livePeers) { e.syncedLocalRoot={}; e.syncedAt=0; }
    }
    for (auto &e:livePeers) adopt(e,now);
    generation=io.plan.generation;
#ifdef WA_EVENT_PROBE
    const auto oldRoot=observer.root;
    observer.selected(io.trace,io.plan,reference,now,restart,changed,io.locked);
    if (oldRoot!=observer.root) io.data.step.invalidate();
#endif
}

bool DiscoveryWork::receive(const uint8_t *p,unsigned n,uint8_t channel,int level,uint64_t now,RxMoment moment
#ifdef WA_EVENT_PROBE
                            ,RxInstant instant,DirectEvidence::Reject *rejected
#endif
                           ) {
    if (!io.plan.enabled || !fresh() || io.plan.session!=session || !same(active.bytes,io.plan.air.local)) return false;
    const auto &a=io.plan.air;
    const uint8_t all[]={255,255,255,255,255,255};
    SyncReference sync{};
    const auto size=wa_awdl_read(p,n,&sync);
    if (!size || !same(a.bssid,p+16) || same(a.local,p+10) ||
        (!same(p+4,a.local) && !same(p+4,all))) {
#ifdef WA_EVENT_PROBE
        if (rejected) *rejected=size ? DirectEvidence::Reject::Address : DirectEvidence::Reject::Malformed;
#endif
        io.note(DiscoveryChannel::RxRejected);
        return false;
    }
    io.note(DiscoveryChannel::Rx);
#ifdef WA_EVENT_PROBE
    io.rxRates.observe(wa_awdl_rate_elements(p,size));
#endif
    if (size<n) io.note(DiscoveryChannel::RxPadded);
    if (io.count==io.capacity) {
#ifdef WA_EVENT_PROBE
        if (rejected) *rejected=DirectEvidence::Reject::BatchFull;
#endif
        io.note(DiscoveryChannel::Drops);
        return false;
    }
    auto &v=io.batch[io.count++];
    v.session=session;
    v.moment=moment.source && moment.us<=now ? moment : RxMoment{now,RxMoment::Arrival};
    v.channel=channel;
    v.signal=level;
    v.size=unsigned(size);
    __builtin_memcpy(v.frame,p,size);
    // Only MI (kind 3) received within this window proves active presence. Exclude background PSF (kind 0)
    // and earlier frames dequeued late.
    if (sync.kind==3 && io.window.channel==channel && io.window.session==session &&
        io.window.start<=v.moment.us && v.moment.us<io.window.end)
        data.observe(p+10,v.moment.us);
    // Follow only the Apple-selected source. Retain the latest announcement for elections immediately
    // following RX.
#ifdef WA_EVENT_PROBE
    const auto aligned=io.counters[DiscoveryChannel::Aligned];
#endif
    MacAddress sender{},peerRoot{};
    __builtin_memcpy(sender.bytes,p+10,6);
    __builtin_memcpy(peerRoot.bytes,sync.master,6);
    const Observation sample{sender,sync,v.moment.us};
    const bool parent=same(a.master,p+10);
    const bool newer=!(sender==observation.from) || sample.at>observation.at;
    const bool held=parent && (!newer || !follow(sample,now));
    if (newer && (parent || same(a.master,a.local))) observation=sample;
    PeerSequence seq{};
    wa_awdl_peer_sequence(p,size,&seq);
    DirectPeerCaps caps{};
    wa_awdl_peer_caps(p,size,&caps);
    LivePeer *slot=nullptr;
    for (auto &e:livePeers) {
        if (e.session==session && e.address==sender) { slot=&e; break; }
        if (!slot && (e.session!=session || !e.address.valid())) slot=&e;
    }
    if (!slot) {
        constexpr unsigned cap=sizeof livePeers/sizeof *livePeers;
        for (unsigned k=0;k<cap;++k) {
            auto &cand=livePeers[(liveNext+k)%cap];
            bool inUse=false;
            for (const auto &q:io.data.wanted)
                if (q.key && !q.removing && q.destination==cand.address) { inUse=true; break; }
            if (!inUse) { slot=&cand; liveNext=(liveNext+k+1)%cap; break; }
        }
        if (!slot) slot=&livePeers[liveNext++%cap];
    }
    const bool existing=slot->session==session && slot->address==sender;
    if (!existing || v.moment.us>=slot->received) {
        const MacAddress prevSynced=existing ? slot->syncedLocalRoot : MacAddress{};
        const uint64_t prevSyncedAt=existing ? slot->syncedAt : 0;
        const DirectPeerCaps nextCaps=caps.active() ? caps : (existing ? slot->caps : DirectPeerCaps{});
        const uint64_t nextCapsAt=caps.active() ? v.moment.us : (existing ? slot->capsAt : 0);
        DiscoveryTiming peerClock{};
        bool timingOk=false;
        if (seq.valid && seq.count && seq.count<=16 && seq.step) {
            peerClock.period=sync.period;
            peerClock.presence=sync.presence;
            peerClock.step=seq.step;
            peerClock.count=seq.count;
            timingOk=wa_awdl_follow(&peerClock,&sync,v.moment.us);
            // Keep the parent's previous peer phase while accepting updated schedules, capabilities and RX
            // timestamps.
            if (held && timingOk && existing && slot->timingValid && slot->root==peerRoot &&
                slot->timing.period==peerClock.period && slot->timing.presence==peerClock.presence) {
                peerClock.epoch=slot->timing.epoch;
                peerClock.number=slot->timing.number;
            }
        }
        LivePeer next{sender,peerRoot,prevSynced,v.moment.us,prevSyncedAt,nextCapsAt,session,peerClock,seq,nextCaps,
                      uint8_t(timingOk)};
        next.witness(existing ? slot : nullptr,sync,channel,v.moment.source>=RxMoment::Mapped);
        adopt(next,v.moment.us);
        *slot=next;
    }
#ifdef WA_EVENT_PROBE
    observer.heard(io.trace,now,p+10,sync,channel,instant,io.counters[DiscoveryChannel::Aligned]!=aligned);
    v.sample=io.trace.samples;
    v.lane=instant.lane;
#endif
    return true;
}

bool Coordinator::discoveryHome(uint8_t ch) const {
    // Registration alone needs no channel. Check actual channel and sharing rights for announcements, data
    // and TX.
    return online() && !visit.active() && (!ch || (client.home().primary==ch && awdl.permits(client.home(),true))) &&
           (!external || scanGap(front.clock.observed(time),direct.session)) &&
           !operation && !wanted && !client.needsHome() && !front.stopping() &&
           control.apply(Step::Data,client.id(),0,client.home());
}

// Interface enablement and templates alone indicate no traffic. Slice scans only for cache requests,
// in-flight data or recent air activity.
bool DiscoveryWork::activeTraffic(uint64_t now) const {
    if (!io.data.enabled || !fresh() || !io.plan.enabled || !session || io.plan.session!=session ||
        !reference.count || reference.count>16 || !reference.step || !reference.period) return false;
    const auto cycle=uint64_t(reference.period)*1024*reference.step*reference.count;
    const auto recent=[&](uint64_t t) { return t && now>=t && now-t<cycle; };
    if (data.inflight || recent(observation.at)) return true;
    for (const auto &q:io.data.wanted) if (q.key && !q.removing) return true;
    for (const auto &v:io.data.outgoing.items) {
        const auto state=v.state();
        if ((state==DirectState::Staged || state==DirectState::Queued) && v.session==session &&
            now<v.expires) return true;
    }
    for (const auto &entry:data.recent) if (recent(entry.at)) return true;
    return false;
}

// TLV 4 master is the top-level plan.root, matching RX, event 41 root and multihop semantics. Use
// air.master only for clock following and event 41 parent.
Announcement DiscoveryWork::outbound(uint8_t kind) const {
    Announcement out=io.plan.air;
    if (!blank(io.plan.root)) __builtin_memcpy(out.master,io.plan.root,6);
    out.kind=kind;
    out.timing=reference;
    out.sequence=sequence;
    return out;
}

// Project only this sender's schedule. Predict the second MI start from wrapping AW distance. Require less
// than half a basic AW of error to reject neighboring windows and pre-restart clocks.
void DiscoveryWork::LivePeer::witness(const LivePeer *old,const SyncReference &sync,uint8_t channel,
                                     bool calibrated) {
    if (!calibrated || !timingValid || !sequence.valid) return;
    DiscoveryPhase here{};
    if (!wa_awdl_phase(&timing,received,&here) || here.counter!=sync.counter) return;
    background=sync.kind==0;
    const auto consistent=[&](uint64_t last,uint64_t epoch,uint16_t number) {
        return last && received>=last && received-last<ttl() && samePhase(timing,epoch,number);
    };
    if (old && old->root==root && old->timing.period==timing.period &&
        old->timing.presence==timing.presence && old->timing.step==timing.step &&
        old->timing.count==timing.count) {
        if (consistent(old->mi.received,old->mi.epoch,old->mi.number)) mi=old->mi;
        if (background && old->background && consistent(old->received,old->timing.epoch,old->timing.number)) {
            previousPsf=old->timing.number==timing.number ? old->previousPsf : old->received;
        }
    }
    if (sync.kind!=3 || !channel || sequence.channels[here.index]!=channel) return;
    // Duplicate announcements in one slot update schedules only. One timestamp cannot corroborate itself.
    if (!mi.received || timing.number!=mi.number)
        mi={received,timing.epoch,mi.received,timing.number};
}

bool DiscoveryWork::compatible(const LivePeer &e) const {
    return session && e.session==session && e.address.valid() && e.sequence.valid && e.timingValid &&
        reference.count && reference.count<=16 && reference.step && reference.period &&
        e.sequence.count==reference.count && e.sequence.step==reference.step &&
        e.timing.period==reference.period && e.timing.presence==reference.presence && !blank(io.plan.root);
}

uint64_t DiscoveryWork::liveSince(const LivePeer &e,uint64_t now) const {
    if (!compatible(e) || now<e.received) return 0;
    if (same(e.root.bytes,io.plan.root)) return now-e.received<e.ttl() ? e.received : 0;
    return e.mi.pairedSince && now-e.mi.received<e.ttl() ? e.mi.pairedSince : 0;
}

void DiscoveryWork::adopt(LivePeer &e,uint64_t now) const {
    if (const auto since=liveSince(e,now)) {
        __builtin_memcpy(e.syncedLocalRoot.bytes,io.plan.root,6);
        e.syncedAt=since;
    }
}

const DirectPeerCaps *DiscoveryWork::peerCaps(const DirectPeer &peer) const {
    if (peer.caps.active()) return &peer.caps;
    if (!session) return nullptr;
    for (const auto &e:livePeers) {
        if (e.session==session && e.address==peer.destination)
            return e.capsAt>=peer.since && e.caps.active() ? &e.caps : nullptr;
    }
    return nullptr;
}

// Intersect peer wa_awdl_phase with [now, min(phase.end, ttlEnd)). This handles early departure, late
// arrival, step != presence, 16-bit wrap and in-window expiry. Require a valid anchor (down != 0). Never
// revive 143 after an accepted same-tree schedule expires.
DiscoveryWork::PeerWindow DiscoveryWork::peerWindow(const DirectPeer &peer,const DiscoveryPhase &phase,
                                                    uint8_t channel,uint64_t now) const {
    PeerWindow out{};
    if (!session || !reference.count || reference.count>16 || !reference.step || !reference.period ||
        phase.index>=reference.count || now>=phase.end || blank(io.plan.root)) return out;
    for (const auto &e:livePeers) {
        if (e.session!=session || !(e.address==peer.destination)) continue;
        const bool adopted=e.syncedAt>=peer.since && same(e.syncedLocalRoot.bytes,io.plan.root);
        const auto since=liveSince(e,now);
        // During bootstrap two consistent PSFs may correct the 143 index. Both 143 and TLV 18 must permit
        // it. Stop after live schedule acceptance. PSF alone never proves presence.
        const bool bootstrap=!adopted && peer.count==reference.count && e.previousPsf &&
            e.previousPsf>=peer.since && compatible(e) && now>=e.received && now-e.previousPsf<e.ttl();
        if ((since && since>=peer.since) || bootstrap) {
            out.known=true;
            out.allowBootstrap=false;
            const auto base=bootstrap ? e.previousPsf :
                same(e.root.bytes,io.plan.root) ? e.received : e.mi.received;
            const auto limit=phase.end-base<e.ttl() ? phase.end : base+e.ttl();
            DiscoveryPhase peerPhase{};
            if (!channel || now>=limit || !wa_awdl_phase(&e.timing,now,&peerPhase)) return out;
            const auto matches=[&](const DiscoveryPhase &p) {
                return p.index<e.sequence.count && e.sequence.channels[p.index]==channel &&
                       (!bootstrap || peer.shares(p.index,channel));
            };
            DiscoveryPhase span{};
            if (matches(peerPhase)) {
                out.live=true;
                out.overlaps=true;
                out.readyAt=now;
                span=peerPhase;
            } else if (peerPhase.end<limit && wa_awdl_phase(&e.timing,peerPhase.end,&span) &&
                       span.start==peerPhase.end && span.end>span.start && matches(span)) {
                out.overlaps=true;
                out.readyAt=span.start;
            } else return out;
            out.peerClass=span.index<16 ? e.sequence.classes[span.index] : 0;
#ifdef WA_EVENT_PROBE
            out.peerIndex=span.index;
            out.independent=!same(e.root.bytes,io.plan.root);
            out.background=bootstrap;
#endif
            auto peerEnd=span.end;
            for (unsigned hop=0;hop<e.sequence.count && peerEnd<limit;++hop) {
                DiscoveryPhase nextPeer{};
                if (!wa_awdl_phase(&e.timing,peerEnd,&nextPeer) || nextPeer.start!=peerEnd ||
                    nextPeer.end<=peerEnd || !matches(nextPeer)) break;
                const uint8_t nextClass=nextPeer.index<16 ? e.sequence.classes[nextPeer.index] : 0;
                if (nextClass!=out.peerClass) break;
                peerEnd=nextPeer.end;
            }
            out.until=peerEnd<limit ? peerEnd : limit;
            return out;
        }
        out.allowBootstrap=!adopted;
        // Data may continue for cycles without announcements. Expired schedules cannot predict channels.
        // Fresh calibrated unicast permits a reply within one basic AW in the same published window,
        // without refreshing schedules or 143 or overriding a valid veto.
        if (adopted && io.window.published && io.window.session==session &&
            io.window.number==phase.number && io.window.channel==channel && now<io.window.end) {
            const auto *seen=data.lastSeen(peer.destination,peer.since);
            const auto at=seen ? seen->unicast : 0;
            const auto span=uint64_t(reference.period)*1024;
            if (at>e.received && at>=peer.since && at>=io.window.start && now>=at && now-at<span) {
                out.known=out.live=out.overlaps=true;
                out.readyAt=now;
                const auto end=phase.end<io.window.end ? phase.end : io.window.end;
                out.until=end-at<span ? end : at+span;
#ifdef WA_EVENT_PROBE
                out.reply=true;
#endif
            }
        }
        return out;
    }
    return out;
}

// Use the admission phase and schedule TTL. Empty tables, unconfirmed identities and unknown schedules
// cannot prove overlap.
bool DiscoveryWork::allPeersShare5GHz(uint64_t start) const {
    bool any=false;
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=io.data.wanted[i];
        if (!q.key || q.removing) continue;
        const auto &b=data.bound[i];
        if (!q.admitted || !b.installed || b.retiring || b.lifetime!=q.lifetime) return false;
        bool shared=false;
        auto at=start;
        for (unsigned step=0;step<reference.count;++step) {
            DiscoveryPhase slot{};
            if (!wa_awdl_phase(&reference,at,&slot)) return false;
            const auto ch=io.plan.air.slots[slot.index].channel;
            if (ChannelSpec(ch).band==5) {
                const auto pw=peerWindow(q,slot,ch,at);
                if (pw.known ? pw.overlaps : pw.allowBootstrap && q.shares(slot.index,ch)) {
                    shared=true;
                    break;
                }
            }
            at=slot.end;
        }
        if (!shared) return false;
        any=true;
    }
    return any;
}

// Master clock corrections may shift boundaries by milliseconds. Do not repeat event 41 for that slot.
bool DiscoveryWork::alreadyOpened(const DiscoveryPhase &phase,uint64_t now) const {
    const auto &w=io.window;
    if (w.session!=session || w.number!=phase.number || !w.start) return false;
    if (w.key==phase.start || now<w.end) return true;
    const auto span=phase.end>phase.start ? phase.end-phase.start : 0;
    const auto delta=phase.start>w.key ? phase.start-w.key : w.key-phase.start;
    return span && delta<span;
}

// Separate residence from per-frame TX. 129 names channels. 149/225 announcements or cached peers justify
// listening. Prefer verified live schedules. On expiry, listen for updates without transmitting from stale
// 143.
DiscoveryWork::Demand DiscoveryWork::demandsVisit(uint8_t channel,const DiscoveryPhase &phase,uint64_t now) const {
    if (!io.data.enabled || attemptedEnd==phase.end) return Demand::None;
    const auto canSend=[&](const DirectPeer &q) {
        if (!q.admitted || q.removing || !q.lifetime) return false;
        const auto pw=peerWindow(q,phase,channel,now);
        if (pw.known) return pw.overlaps;
        return pw.allowBootstrap && q.listen(phase.index,channel);
    };
    const auto canListen=[&](const DirectPeer &q) {
        const auto pw=peerWindow(q,phase,channel,now);
        return pw.known ? pw.overlaps : q.listen(phase.index,channel);
    };
    for (const auto &v:io.data.outgoing.items) {
        if (v.state()!=DirectState::Queued || v.session!=session || now>=v.expires) continue;
        if (v.kind!=DirectKind::Data) return Demand::Transmit;
        for (unsigned i=0;i<Counters::peers;++i) {
            const auto &q=io.data.wanted[i];
            if (q.lifetime==v.lifetime && q.destination==v.destination && canSend(q)) return Demand::Transmit;
        }
    }
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=io.data.wanted[i];
        // Canceled preparations may request listening again. Count no TX demand until 51.
        if (((q.admitted && !q.removing && q.lifetime) ||
             (q.key && q.key==data.needsWindow[i] && !q.removing)) &&
            canListen(q)) return Demand::Peer;
    }
    const auto &p=io.plan;
    if (p.once.size && p.message!=usedMessage) return Demand::Announcement;
    if (!p.periodic.size || !(p.bitmap&(1u<<phase.index)) || p.offset>=phase.end-phase.start)
        return Demand::None;
    return Demand::Announcement;
}

// Project by time within one reference and by logical slot across corrections. Late readiness may skip
// missed initial slots. Once 41 is attempted, only an accepted window's immediate successor qualifies.
// Verify grants before 41.
bool DiscoveryWork::continues(uint8_t ch,const DiscoveryPhase &phase,uint64_t now) const {
    const auto advance=uint16_t(phase.number-visitNumber);
    if (advance>uint16_t(visitLast-visitNumber) || advance%reference.presence) return false;
    if (visitAttempted && (!io.window.published || advance!=reference.presence)) return false;
    return demandsVisit(ch,phase,now)!=Demand::None;
}

namespace {
uint8_t opClassWidth(uint8_t cls) {
    if (cls==128) return 80;
    if (cls==116 || cls==117 || cls==119 || cls==120 || cls==122 || cls==123 ||
        cls==126 || cls==127 || cls==83 || cls==84) return 40;
    if (cls==81 || cls==115 || cls==118 || cls==121 || cls==124 || cls==125) return 20;
    return 0;
}

uint8_t center5GHz80(uint8_t ch) {
    if (ch>=36 && ch<=48) return 42u;
    if (ch>=52 && ch<=64) return 58u;
    if (ch>=100 && ch<=112) return 106u;
    if (ch>=116 && ch<=128) return 122u;
    if (ch>=132 && ch<=144) return 138u;
    if (ch>=149 && ch<=161) return 155u;
    return 0;
}

uint8_t annexEOpClass(ChannelSpec spec) {
    if (!spec.valid()) return 0;
    if (spec.band==2) {
        if (spec.widthMHz==40) return spec.center>spec.primary ? 83u : 84u;
        return 81u;
    }
    if (spec.widthMHz>=80) return 128u;
    if (spec.widthMHz==40) {
        const bool above=spec.center>spec.primary;
        if (spec.primary<=48) return above ? 116u : 117u;
        if (spec.primary<=64) return above ? 119u : 120u;
        if (spec.primary<=144) return above ? 122u : 123u;
        return above ? 126u : 127u;
    }
    if (spec.primary<=48) return 115u;
    if (spec.primary<=64) return 118u;
    if (spec.primary<=144) return 121u;
    return spec.primary==165 ? 125u : 124u;
}
}

// 129 sets each slot's maximum desired width. Sharing follows actual STA width. Intersect with local
// capability, region and backend permits.
ChannelSpec Coordinator::directSlotSpec(const Announcement::Slot &slot) const {
    const auto ch=slot.channel;
    if (!ch) return {};
    const auto home=client.home();
    if (ch==home.primary && region.permits(home) && awdl.permits(home,true)) return home;
    const auto allowed=[&](ChannelSpec spec) { return region.permits(spec) && awdl.permits(spec,false); };
    const uint8_t want=ch<=14 || ch==165 ? 20 : opClassWidth(slot.opClass);
    if (want>=80 && device.enabled.widthMHz>=80 && device.phy.htEnabled && device.phy.vht()) {
        if (const uint8_t center=center5GHz80(ch)) {
            const ChannelSpec wide80(5,ch,center,80);
            if (allowed(wide80)) return wide80;
        }
    }
    if (want>=40 && device.enabled.widthMHz>=40 && device.phy.htEnabled) {
        const bool above=(slot.opClass==116 || slot.opClass==119 || slot.opClass==122 || slot.opClass==126) ? true :
                         (slot.opClass==117 || slot.opClass==120 || slot.opClass==123 || slot.opClass==127) ? false :
                         (ch<=144 ? ((ch-36)%8==0) : (ch==149 || ch==157));
        const uint8_t center=above ? uint8_t(ch+2) : uint8_t(ch-2);
        const ChannelSpec wide40(5,ch,center,40);
        if (allowed(wide40)) return wide40;
    }
    return allowed(ch) ? ChannelSpec(ch) : ChannelSpec{};
}

uint64_t Coordinator::directResidenceEnd(ChannelSpec currentSpec,const DiscoveryPhase &phase,
                                         bool linked) const {
    auto end=phase.end;
    const auto &w=direct;
    for (unsigned i=1;i<w.reference.count;++i) {
        DiscoveryPhase next{};
        if (!wa_awdl_phase(&w.reference,end,&next) || next.start!=end || next.end<=end ||
            directSlotSpec(w.io.plan.air.slots[next.index])!=currentSpec ||
            (linked && w.demandsVisit(currentSpec.primary,next,next.start)==DiscoveryWork::Demand::None)) break;
        end=next.end;
    }
    return end;
}

// Broadcast and unicast indications advertise executable slot specs in TLV 18 consistently with 41 and
// getCHANNEL.
Announcement Coordinator::outboundAnnouncement(uint8_t kind) const {
    auto out=direct.outbound(kind);
    for (unsigned i=0;i<out.timing.count && i<16;++i) {
        if (!out.slots[i].channel) continue;
        const auto spec=directSlotSpec(out.slots[i]);
        if (const auto cls=annexEOpClass(spec)) out.slots[i].opClass=cls;
        else out.slots[i]={};
    }
    return out;
}

LinkPhy Coordinator::directPeerPhy(const DirectPeer &demand,ChannelSpec actual,uint8_t peerClass) const {
    ChannelSpec peerSpec=actual;
    if (peerClass && actual.widthMHz>20) {
        const uint8_t pw=opClassWidth(peerClass);
        if (pw==20) {
            peerSpec=ChannelSpec(actual.primary);
        } else if (pw==40 && actual.band==5) {
            const bool above=peerClass==116 || peerClass==119 || peerClass==122 || peerClass==126;
            const uint8_t c40=above ? uint8_t(actual.primary+2) : uint8_t(actual.primary-2);
            const ChannelSpec narrow40(5,actual.primary,c40,40);
            if (narrow40.valid() && (actual.widthMHz==80 || narrow40==actual)) peerSpec=narrow40;
            else peerSpec=ChannelSpec(actual.primary);
        } else if (pw==40 && actual.band==2 && actual.widthMHz==40) {
            const bool above=peerClass==83;
            if ((actual.center>actual.primary)!=above) peerSpec=ChannelSpec(actual.primary);
        }
    }
    const auto *caps=direct.peerCaps(demand);
    if (!caps || !caps->active() || !device.phy.htEnabled) return LinkPhy::legacy(peerSpec);
    LinkPhy out{};
    wa_wifi_negotiate_direct(peerSpec.packed(),caps,&device.phy,device.enabled.streams,
                             peerSpec.band==5 && device.phy.vht(),&out);
    return out.channel ? out : LinkPhy::legacy(peerSpec);
}

#include "arbitration.inc"

bool Coordinator::discovery(bool suspended,const MacAddress &stationAddress,const ScanPlan *pending) {
    using W=DiscoveryChannel;
    auto &w=direct;
    w.io.next=0;
    auto &p=w.io.plan;
    if (!p.generation && !w.active.valid() && !w.operation) return true;
    auto now=front.clock.observed(time);
    // SET 149/151/225 may reenter synchronously. Stop TX from old snapshots and wait for fresh control
    // values before deciding to return. Template changes preserve acquired channel and time.
    if (!w.fresh() && !suspended && !front.stopping() && !w.data.releasing.request) return true;
    if (w.generation!=p.generation) w.select(now);
    const bool enabled=p.enabled && p.session && !blank(p.air.bssid) && !blank(p.air.local) &&
                       p.air.timing.count<=16 && p.air.primary && w.fresh() && !front.stopping();
    DiscoveryPhase phase{};
    const bool validPhase=enabled && wa_awdl_phase(&w.reference,now,&phase);
    const auto choice=chooseRadio(now,phase,suspended,pending);
    const auto &proposed=choice.decision;
    // Ordinary scans wait for the committed window. Shutdown and address changes may cancel immediately.
    if (pending) {
        const auto activeNumber=w.io.window.channel ? w.io.window.number : w.visitNumber;
        const bool finishing=proposed.action==RadioDecision::Finish && proposed.reason==RadioDecision::InUse &&
                             visit.matches(w.operation) && phase.number==activeNumber;
        if (!finishing) suspended=true;
    }
    const bool gap=scanGap(now,p.session);
    const bool scheduled=validPhase && !suspended && !wanted && (!external || gap) && !operation &&
                         !client.needsHome();
    const auto ch=scheduled ? p.air.slots[phase.index].channel : uint8_t(0);
#ifdef WA_EVENT_PROBE
    using T=ClockTrace;
    auto &trace=w.io.trace;
    if (enabled) recordPhase(phase,now,scheduled,gap,suspended);
#endif
    const auto gapEnd=intermission.choice.returnBy;
    if (scheduled) w.schedule(gap && gapEnd<phase.end ? gapEnd : phase.end);
    // STA address changes take priority. Never install the same address for two interfaces.
    const bool yieldAddress=w.active.valid() && w.active==stationAddress;
    const bool retired=!enabled || !same(w.active.bytes,p.air.local);
    const bool changing=yieldAddress || retired;
    if (changing || suspended) w.listening={};
    if (w.io.window.channel && (changing || !scheduled || w.io.window.number!=phase.number ||
                             w.io.window.channel!=ch || w.io.window.end<=now)) w.close(now);
    if (!retireDirect(retired,now)) return false;
    if (w.operation && !visit.matches(w.operation)) {
#ifdef WA_EVENT_PROBE
        if (w.attemptedEnd && !w.awayGranted) w.io.data.note(DirectChannel::AwayMissed);
#endif
        w.io.note(W::Returns);
        w.operation=0;
        w.close(now);
    }
    if (w.operation) {
        const auto &plan=visit.request.plan;
        const bool samePrimary=ch && plan.channel.primary==ch && plan.channel.band==ChannelSpec(ch).band;
        const bool sameSpec=samePrimary && directSlotSpec(p.air.slots[phase.index])==plan.channel;
        const bool revoke=changing || !sameSpec || plan.scope.session!=p.session;
        const bool crossed=(visit.request.home.primary || gap) && w.visitNumber!=phase.number;
        if (revoke || (crossed && (pending || !w.continues(ch,phase,now)))) {
            if (!visit.cancel) {
#ifdef WA_EVENT_PROBE
                recordStep(StepTrace::Closing,now,unsigned(changing)|unsigned(!ch)<<1|
                           unsigned(!samePrimary)<<2|
                           unsigned(plan.scope.session!=p.session)<<3|unsigned(crossed)<<4);
#endif
                w.io.note(W::Revoked);
                cancelVisit(w.operation);
            }
            w.close(now);
            return true;
        }
    }
    if ((suspended && !yieldAddress) || (external && !gap) || wanted || operation || peers.waiting() || (!w.operation && visit.active()) ||
        client.needsHome() || front.stopping()) return true;
    // Template updates cannot retry rejected hardware settings in this session. Recheck on enable, address
    // change or reset.
    if (p.session && w.refused==p.session) return true;
    if (changing && w.active.valid()) {
        if (w.pendingTx || w.data.inflight) return true;
        for (const auto &b:w.data.bound) if (b.flow.owner) return true;
        const auto answer=w.identity(awdl,w.active,false);
        if (answer==Setting::Fault) return false;
        if (answer!=Setting::Applied) { w.refused=p.session; return true; }
        w.active={};
    }
    if (!scheduled) return true;
    const bool linked=client.active();
    const auto home=client.home();
    const bool leaving=linked && (w.operation || proposed.action==RadioDecision::Request);
    const bool setupOnly=!ch || (linked && !leaving &&
        (proposed.action!=RadioDecision::Share || !discoveryHome(ch)));
#ifdef WA_EVENT_PROBE
    auto &row=trace.latest();
    if (linked && ch && !w.operation && (ch!=home.primary || !awdl.permits(home,true)))
        recordDemand(choice,now,leaving);
#endif
    if (setupOnly) {
        if (w.skipped!=phase.end) { w.io.note(ch ? W::OffHome : W::Idle); w.skipped=phase.end; }
        w.close(now);
        if (!linked || !w.io.data.enabled || !discoveryHome(0)) return true;
        bool pendingPeer=false;
        for (const auto &q:w.io.data.wanted) pendingPeer|=q.key && !q.removing && !q.admitted;
        if (!pendingPeer) return true;
    }
    if (!linked && !w.operation && proposed.action!=RadioDecision::Request) return true;
    const ChannelSpec actual=w.operation ? visit.request.plan.channel :
                             (linked && !leaving) ? home :
                             directSlotSpec(p.air.slots[phase.index]);
    if (!actual.primary) return true;
    if (!w.active.valid()) {
        MacAddress mac;
        __builtin_memcpy(mac.bytes,p.air.local,6);
        if (!mac.valid() || mac==local || mac==stationAddress) return true;
        const auto answer=w.identity(awdl,mac,true);
        if (answer==Setting::Fault) return false;
        if (answer!=Setting::Applied) { w.refused=p.session; return true; }
        w.active=mac;
        now=front.clock.observed(time);
    }
    if (!w.fresh() || now>=phase.end) return true;
    if (setupOnly) return prepareDirect(actual,now,nullptr);
    if (!linked || leaving) {
        if (!w.operation) {
            const VisitPlan proposal{{},actual,proposed.start,proposed.end,proposed.returnBy,
                                     {p.session,w.io.data.enabled ? VisitScope::all : VisitScope::announce},
                                     actual.band==2 && w.allPeersShare5GHz(proposed.start)};
            w.operation=requestVisit(proposal,awdl);
#ifdef WA_EVENT_PROBE
            recordStep(w.operation ? StepTrace::Request : StepTrace::Denied,now);
#endif
            if (w.operation) {
#ifdef WA_EVENT_PROBE
                recordVisit(choice.demand,ch,linked ? home.primary : 0);
#endif
                w.attemptedEnd=linked ? phase.end : 0;
                w.visitNumber=phase.number;
                w.visitAttempted=false;
                DiscoveryPhase last{};
                w.visitLast=wa_awdl_phase(&w.reference,proposed.end-1,&last) ? last.number : phase.number;
                w.io.note(W::Visits);
                return serviceVisit();
            }
            w.io.note(W::Busy);
#ifdef WA_EVENT_PROBE
            row.flags|=T::Busy;
#endif
            return true;
        }
        const auto until=visit.grantedEnd ? visit.grantedEnd : visit.request.plan.until();
        if (phase.end>until) phase.end=until;
        // Expired grants await physical return. Requeuing the old deadline would spin.
        if (phase.end>now) w.schedule(phase.end);
        if (visit.grantedStart>now) w.schedule(visit.grantedStart);
        if (!canAnnounce(w.operation,p.session,now,actual)) {
            w.close(now);
            return true;
        }
    }
    if (gap && phase.end>gapEnd) phase.end=gapEnd;
    if (!w.io.window.channel) {
        // Report only the currently ready window. Skip missed or already reported slots after clock drift.
        if (w.alreadyOpened(phase,now)) return true;
        const bool continued=w.operation && w.visitAttempted && w.io.window.published;
        if (w.operation) {
            w.visitAttempted=true;
            w.visitNumber=phase.number;
            if (linked) w.attemptedEnd=phase.end;
        }
        w.data.presentCount=0;
        w.io.window={now,phase.end,phase.start,p.session,actual,phase.number,ch};
        __builtin_memcpy(w.io.window.master,p.air.master,6);
        __builtin_memcpy(w.io.window.root,p.root,6);
        w.io.opening=true;
#ifdef WA_EVENT_PROBE
        row.flags|=T::Open;
        recordStep(StepTrace::Opened,now);
        row.opened=uint32_t(now);
        row.operation=uint32_t(w.operation);
        row.center=actual.center;
        row.widthMHz=actual.widthMHz;
#endif
        w.io.note(W::Ready);
        w.io.window.continued=continued;
        if (gap) w.io.data.note(DirectChannel::ScanWindows);
    }
    if (phase.end<w.io.window.end) w.io.window.end=phase.end;
    else phase.end=w.io.window.end;
    // If correction delays the next window, deliver 43 at the original end and stay silent in the gap
    // without repeating 41.
    w.schedule(phase.end);
    return broadcast(actual,phase,now) && transfer(actual,phase,now);
}

bool Coordinator::broadcast(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now) {
    auto &w=direct;
    auto &p=w.io.plan;
    const uint8_t *bytes=nullptr;
    unsigned length=0;
    const bool once=p.once.size && p.message!=w.usedMessage;
    const auto at=phase.start+p.offset;
    const bool recurring=p.periodic.size && !w.io.window.periodicSent &&
                         (p.bitmap&(1u<<phase.index)) && at<phase.end;
    const bool periodic=recurring && now>=at;
    if (recurring && now<at) w.schedule(at);
    if (once) { bytes=p.once.bytes; length=p.once.size; }
    else if (periodic) { bytes=p.periodic.bytes; length=p.periodic.size; }
    else if (p.psf.size && now>=w.psfAt) { bytes=p.psf.bytes; length=p.psf.size; }
    else {
        if (p.psf.size) w.schedule(w.psfAt);
        return true;
    }
    if (w.pendingTx) return true;
    const auto out=outboundAnnouncement(once || periodic ? 3 : 0);
    const auto n=wa_awdl_write(&out,now,bytes,length,w.frame,sizeof w.frame);
    if (!n) { w.io.note(DiscoveryChannel::Failed); return true; }
    const auto stamp=front.clock.observed(now);
    if (stamp>=phase.end || !w.fresh() || front.stopping() ||
        (w.operation ? !canAnnounce(w.operation,p.session,stamp,actual) : !discoveryHome(actual.primary))) {
        w.io.note(DiscoveryChannel::Missed);
        return true;
    }
    Ticket task{w.session,++w.serial,Kind::Announcement};
    if (!task.serial) task.serial=++w.serial;
    const auto answer=awdl.transmitDirect(task,phase.end,actual,w.frame,unsigned(n));
    if (answer==Offer::Fault) return false;
    if (answer==Offer::Busy) { w.io.note(DiscoveryChannel::Busy); return true; }
    if (answer==Offer::Queued) {
        w.pendingTx=task.owner;
        w.io.note(out.kind ? DiscoveryChannel::Mi : DiscoveryChannel::Psf);
#ifdef WA_EVENT_PROBE
        auto &step=w.io.data.step;
        step.evidence.submitted(p,w.frame,unsigned(n),step.log.boot,w.io.trace.slots,w.operation,
            once ? 149 : periodic ? 225 : 151,now,stamp,task.serial,w.observer.parent,w.observer.root,
            once ? uint32_t(p.message) : periodic ? p.periodicRevision : p.psfRevision);
        w.io.txRates.observe(wa_awdl_rate_elements(w.frame,n));
#endif
        w.sequence=uint16_t((w.sequence+1)&4095);
    } else w.io.note(DiscoveryChannel::Failed);
    if (once) w.usedMessage=p.message;
    else if (periodic) w.io.window.periodicSent=true;
    else {
        w.psfAt=now+uint64_t(out.interval)*1024;
        w.schedule(w.psfAt);
    }
    return true;
}
}
