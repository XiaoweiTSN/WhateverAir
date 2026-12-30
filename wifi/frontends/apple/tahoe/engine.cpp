#include "engine.hpp"

namespace wa::tahoe {
const RoamBand::Bracket *Roaming::bracket(const Profile &current) const {
    const auto &band=config.bands[current.channel>14];
    if (band.enabled) for (auto &b:band.brackets) {
        if (!b.trigger) break;
        if ((b.bands&3) && current.signal<=b.trigger && current.signal>=b.lower) return &b;
    }
    return nullptr;
}

bool Roaming::matches(const Profile &current,const Profile &p,int &value) const {
    if (!p.channel || !p.length || p.protection!=current.protection || p.length!=current.length ||
        __builtin_memcmp(p.name,current.name,p.length) || !__builtin_memcmp(p.bssid,current.bssid,6) ||
        excluded.contains(p.bssid) || (locked && (!forced || request.any()))) return false;
    value=p.signal;
    if (forced) {
        if (request.prune<0 && p.signal<request.prune) return false;
        if (request.length && (request.length!=p.length || __builtin_memcmp(request.name,p.name,p.length)))
            return false;
        if (request.any()) return true;
        for (unsigned i=0;i<request.count;++i)
            if (!__builtin_memcmp(request.peers[i],p.bssid,6)) return true;
        return false;
    }
    const auto *b=bracket(current);
    if (!b || !(b->bands&(p.channel>14 ? 2 : 1))) return false;
    const auto &dest=b->score[p.channel>14];
    if (p.signal>=dest.threshold) value+=dest.boost;
    return value>=current.signal+dest.delta;
}

void Roaming::consider(const Profile &current,const Profile &p) {
    int value;
    if (matches(current,p,value) && (!best.channel || value>score)) {
        best=p;
        score=value;
    }
}

bool Engine::roamCycle(Runtime &r,uint64_t now) {
    auto &m=roam;
    if (m.awaiting || m.scanning || m.moving || m.failed || !published || running!=published || !r.online()) return true;
    if (m.finished) {
        if (!r.available()) return true;
        m.finished=false;
        int value;
        if (m.matches(ap,m.best,value)) {
            m.started=now;
            m.moving=true;
            r.roamTo=m.best;
#ifdef WA_EVENT_PROBE
            ++m.trace.selected;
#endif
        } else {
            m.failed=m.forced;
#ifdef WA_EVENT_PROBE
            ++m.trace.noMatch;
#endif
        }
        return true;
    }
    const auto *b=m.bracket(ap);
    if (!m.forced) {
        if (!b) {
            m.nextScan=m.lastFull=m.partial=m.period=0;
            return true;
        }
        if (m.locked || now<m.nextScan) return true;
    }
    if (!r.available()) return true;
    m.started=now;
    erase(&m.plan,sizeof m.plan);
    auto &q=m.plan;
    q.method=ScanMethod::Active;
    q.count=1;
    q.targets[0][0]=ap.length;
    __builtin_memcpy(q.targets[0]+1,ap.name,ap.length);
    if (m.forced) {
        q.specified=m.request.channelCount!=0;
        for (unsigned i=0;i<m.request.channelCount;++i) {
            // sendReassocCommand converts to 20 MHz primaries. Interpret channel number and band bits
            // together.
            const auto spec=m.request.channels[i];
            const auto channel=unsigned(spec&255);
            if (channel && channel<sizeof q.channels && (spec&0xc000)==(channelSpec(channel)&0xc000))
                q.channels[channel]=2;
        }
    } else if (b) {
        // Use hot channels from this connection's cache. Initial and configured full scans cover all
        // permitted channels.
        if (m.lastFull && m.partial<b->nfscan && (!b->full || now-m.lastFull<uint64_t(b->full)*1000000)) {
            r.neighbors(m.neighbors);
            for (unsigned i=0;i<m.neighbors.count;++i) {
                const auto &row=m.neighbors.rows[i];
                if (now>=row.seen && now-row.seen<=Neighbors::lifetime && (b->bands&(row.channel>14 ? 2 : 1))) {
                    q.channels[row.channel]=2;
                    q.specified=1;
                }
            }
        }
        if (!q.specified) { m.lastFull=now; m.partial=0; }
        else ++m.partial;
        for (unsigned i=1;i<sizeof q.channels;++i) {
            if (!(b->bands&(i<=14 ? 1 : 2))) q.channels[i]=0;
            else if (!q.specified) q.channels[i]=2;
        }
        q.specified=1;
        const auto delay=m.period && b->multiplier ? m.period*b->multiplier : b->initial;
        m.period=b->maximum && delay>b->maximum ? b->maximum : delay;
        m.nextScan=now+m.period*1000000;
#ifdef WA_EVENT_PROBE
        m.trace.trigger=b->trigger;
        m.trace.delta=b->score[ap.channel>14].delta;
#endif
    }
    m.best={};
    m.scanning=true;
#ifdef WA_EVENT_PROBE
    ++m.trace.scans;
#endif
    return r.scan(running,q,now);
}

bool Engine::cycle(Runtime &r, uint64_t now, bool waitForDown) {
    r.policy=linkPolicy;
#ifdef WA_EVENT_PROBE
    r.linkObservation.watchTight=32;
    r.linkObservation.watchNormal=2347;
#endif
    if (search && cancelSearch && !scanReady) {
        if (!activeSearch) scanned(search,Result::Cancelled);
        else if (!r.cancel(search)) return false;
    }
    if (leaveReason != Cause::None) {
        const Cause why = leaveReason;
        leaveReason = Cause::None;
        if (running && !lost && !r.leave(why)) return false;
    }
    if (roam.scanning && (search || (roam.locked && (!roam.forced || roam.request.any()))))
        if (!r.cancel(running)) return false;
    if (r.roamTo.channel) {
        int value;
        if (!roam.matches(ap,r.roamTo,value)) r.roamTo={};
    }
    if (!r.update(now)) return false;
    // Still online without a Link event means peer release was refused before departure. The original
    // connection remains.
    if (roam.moving && !r.roamTo.channel && r.online() && !linked && !lost) {
        roam.moving=false;
        roam.failed=true;
    }
#ifdef WA_AWDL
    // Keep direction and deadline for accepted 441 requests awaiting device handoff. Return 237 for
    // completed requests first.
    const auto *pending=search && !activeSearch && !scanReady && !plan.empty ? &plan : nullptr;
    if (!r.discovery(waitForDown || stopping() || lost || desired || scanReady || roam.moving || roam.finished || r.joining() ||
                     !(requested==applied),requested,pending)) return false;
#endif
    if (search && !activeSearch && !scanReady && plan.deadlineUs && now>=plan.deadlineUs)
        scanned(search,Result::TimedOut);
    // If teardown fails, process firmware completions and cancellations without changing addresses or
    // starting radio work.
    if (lost || scanReady || stopping() || waitForDown) return true;
    // Wait for full departure before changing addresses. Probe and join only after firmware and ifnet
    // accept the same address.
    if (requested.valid() && !(requested==applied)) {
        if (running || !r.idle()) return true;
        // On system rejection, refrain from probing with the old address. Wait for a new request without
        // restarting.
        if (!search && !desired && requested==refused && addressRevision==refusedRevision) return true;
        // For independent peers like AWDL, verify context compatibility or await removal before changing
        // ifnet and device addresses.
        const auto peersReady=r.prepareAddress(requested,addressRevision);
        if (peersReady==BeforeScan::Releasing) return true;
        if (peersReady==BeforeScan::Refused || !stream.setAddress(requested)) {
            refused=requested;
            refusedRevision=addressRevision;
            applied={};
            if (search) scanned(search,Result::Failed);
            if (desired) {
                running=desired;
                desired=0;
                erase(&join,sizeof join);
                ended(running,Cause::AddressChange,0);
            }
            return true;
        }
        if (stopping() || !r.localAddress(requested)) return false;
        applied=requested;
        refused={};
        refusedRevision=0;
    }
    if (desired && !running && r.idle()) {
        running = desired;
        desired = 0;
        const bool ok = r.join(running,join,now);
        erase(&join,sizeof join);
        if (!ok) return false;
    }
    if (!search && !desired && !roamCycle(r,now)) return false;
    if (search && !activeSearch && !desired && (plan.empty || r.available())) {
        activeSearch = true;
        if (plan.empty) scanned(search,Result::Complete);
        else if (!r.scan(search,plan,now)) return false;
    }
    return true;
}

bool Engine::receiveReady() {
    if (incoming.available()) return true;
    if (!running || published!=running || leaveReason!=Cause::None || lost || stopping()) return false;
    deliver(true);
    return true;
}

void Engine::deliver(bool online) {
    while (auto *p = incoming.peek()) {
        if (p->id==running && !lost && !stopping() && online && stream.input(*p)) {
#ifdef WA_EVENT_PROBE
            const auto done=diagnostics.timing.stamp();
            diagnostics.timing.stats.rxDeliver.record(p->queuedUs,done);
            diagnostics.timing.echo.note(EchoTrace::Input,p->id,EchoTrace::key(p->bytes,p->size,true),
                                          p->queuedUs,done);
#endif
            traffic.note(*p,false,lease);
            rxBytes += p->size;
            incomingAc.note(p->ac);
            infraBatch.add(InfraBatch::input,p->size);
            ++rxPackets;
        }
        incoming.pop();
    }
}

bool Engine::packets(Runtime &r, uint64_t now) {
    txMore=false;
    if (leaveReason!=Cause::None) return true;
    deliver(r.online());
    const bool queued=search && !activeSearch && !cancelSearch && !plan.empty;
    if (!running || lost || roam.moving) return true;
    // Tahoe supplies a class. Common code applies AP ACM downgrade at both admission and submission.
    const auto flowFor=[&](unsigned lane) {
        constexpr uint8_t tid[]={0,1,5,6};
        return Flow{running,{Interface::Station,0,tid[lane]}};
    };
    unsigned blocked=0, sent=0;
    for (; sent<32 && !stopping(); ++sent) {
        const auto base=r.pull(flowFor(0),queued);
        if (base==Pull::Stop) break;
        unsigned allowed=base==Pull::All;
        if (ap.wmm) for (unsigned lane=1;lane<4;++lane)
            if (r.pull(flowFor(lane),queued)==Pull::All) allowed|=1u<<lane;
        allowed&=~blocked;
        Packet *packet=nullptr;
        for (unsigned lane=0;lane<4;++lane) {
            auto &prior=held[lane];
            if (prior.size && (allowed&(1u<<lane)) && (!packet || prior.order<packet->order)) packet=&prior;
        }
        // Retry deferred address maintenance first. Keep FIFO within busy classes while serving other ACs.
        if (next.size || stream.take(next,allowed,packet ? packet->order : 0)) packet=&next;
        if (!packet) break;
        const auto lane=unsigned(packet->ac);
        if (lane>=4) return false;
        const auto flow=flowFor(lane);
#ifdef WA_EVENT_PROBE
        const auto offered=diagnostics.timing.stamp();
#endif
        const auto result = packet->id==running ?
            r.send(flow,now,packet->bytes,packet->size) : Offer::Drop;
        if (result==Offer::Busy) {
            if (priority(wa_wifi_traffic(packet->bytes,packet->size))) break;
            if (packet==&next) {
                held[lane]=next;
                erase(&next,sizeof next);
            }
            if (!ap.wmm) break;
            blocked|=1u<<lane;
            continue;
        }
        if (result==Offer::Fault) return false;
        if (result==Offer::Queued) {
#ifdef WA_EVENT_PROBE
            // Retain original enqueue times across Busy. Count once on actual backend acceptance.
            auto &delay=priority(wa_wifi_traffic(packet->bytes,packet->size)) ?
                diagnostics.timing.stats.priorityWait : diagnostics.timing.stats.txWait;
            delay.record(packet->queuedUs,offered);
            diagnostics.timing.echo.note(EchoTrace::Offer,packet->id,EchoTrace::key(packet->bytes,packet->size,false),
                                          packet->queuedUs,offered);
#endif
            traffic.note(*packet,true,lease);
            txBytes += packet->size;
            ++txPackets;
        }
        else ++txDrops;
        erase(packet,sizeof *packet);
    }
    txMore=sent==32;
    return true;
}
}
