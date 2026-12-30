// The device task owns entries, windows and completions. The Apple gate handles submission and return only.
void DirectWork::reset() {
    ba.reset();
    for (unsigned i=0;i<Counters::peers;++i) {
        bound[i]={};
        io.wanted[i]={};
        io.ready[i]=refused[i]=needsWindow[i]=0;
    }
    io.changed=io.enabled=false;
    for (auto &v:io.outgoing.items)
        if (v.state()!=DirectState::Free) finish(v,false);
    for (auto &r:recent) r={};
    io.received=inflight=history=sequence=presentCount=nextLane=0;
    io.nextPost=io.nextService=0;
    releasing={};
}

void DirectWork::completed(Ticket t,TxResult result) {
    if (!t.owner || !t.serial) return;
    for (auto &v:io.outgoing.items) {
        const auto &old=v.ticket;
        if (!v.sent() || old.owner!=t.owner || old.serial!=t.serial || old.kind!=t.kind ||
            !(old.path==t.path)) continue;
        --inflight;
        const bool ok=result==TxResult::Confirmed || (v.kind==DirectKind::Group && result==TxResult::Sent);
        v.reportable=ok || result==TxResult::Failed;
#ifdef WA_EVENT_PROBE
        if (v.kind==DirectKind::Data) {
            if (ok) {
                ++io.step.evidence.confirmed;
                io.step.evidence.confirmedBytes+=v.size-DirectPacket::header+14;
            }
            v.probe.complete=io.step.completion;
            if (ok) v.probe.flags|=StepTrace::Ack;
            if (result==TxResult::Reclaimed) v.probe.flags|=StepTrace::ReclaimedOnly;
            if (result==TxResult::Sent) v.probe.flags|=StepTrace::NoAckInfo;
        } else if (v.kind==DirectKind::Indication)
            io.step.evidence.complete(t.serial,true,io.step.completion,unsigned(result));
#endif
        if (v.kind==DirectKind::Data && ok && !old.withoutTid &&
            t.path.peer && t.path.peer<=Counters::peers) {
            const auto &b=bound[t.path.peer-1];
            if (b.flow.owner==t.owner && b.activePhy.active()) ba.noteTxConfirmed(t.path.peer-1);
        }
        if (v.kind==DirectKind::Group) io.note(DirectChannel::GroupDone);
        else if (v.reportable) {
            if (v.kind==DirectKind::Indication) io.note(ok ? DirectChannel::UmiAck : DirectChannel::UmiMiss);
            else io.note(ok ? DirectChannel::DataAck : DirectChannel::DataMiss);
        }
        finish(v,ok);
        return;
    }
}

bool DirectWork::receive(const uint8_t *p,unsigned n,MacAddress local,const uint8_t *bssid,
                         uint64_t session,uint64_t now,bool inSlot,bool retained,
                         bool heardInSlot,uint64_t rxAt,bool rxCalibrated) {
    if (!io.enabled) return rejectRx(p,n,bssid,DirectChannel::RxInactive);
    if (n<40) return rejectRx(p,n,bssid,DirectChannel::RxMetadata);
    MacAddress from;
    __builtin_memcpy(from.bytes,p+10,6);
    const uint16_t sn=uint16_t((p[22]>>4)|(p[23]<<4));
    const auto tid=uint8_t(*p==0x88 ? p[24]&15 : 16);
    const uint64_t at=rxAt ? rxAt : now;
    const auto accepted=[&] {
        if (retained) io.note(DirectChannel::RxRetained);
        else if (!inSlot) io.note(DirectChannel::RxHomePassive);
        else if (heardInSlot) observe(from.bytes,at,rxCalibrated && !(p[4]&1));
        return true;
    };
    // QoS unicast with direct RX BA uses the shared 12-bit reorder window for deduplication and ordered
    // delivery.
    if (*p==0x88 && !(p[4]&1) && tid<8) {
        const auto handled=ba.receiveData(*this,p,n,local,bssid,from,sn,tid,session,now,at,rxCalibrated);
        if (handled!=DirectBa::RxData::Bypass) return handled==DirectBa::RxData::Delivered && accepted();
    }
    if (io.received>=DirectChannel::inputCapacity) {
#ifdef WA_EVENT_PROBE
        ++io.step.evidence.entryFull;
        io.step.evidence.lastEntry=sn|(uint32_t(tid)<<12);
        io.step.evidence.congested(now);
#endif
        return rejectRx(p,n,bssid,DirectChannel::RxFull);
    }
    auto &v=io.input[io.received];
    const auto bytes=wa_awdl_decap(local.bytes,bssid,p,n,v.bytes,sizeof v.bytes);
    if (!bytes) return rejectRx(p,n,bssid,DirectChannel::RxDecap);
    if (p[1]&8) for (const auto &e:recent)
        if (e.from==from && e.sequence==sn && e.tid==tid && now>=e.at && now-e.at<1000000) {
            io.note(DirectChannel::DataRetry);
            return false;
        }
    recent[history++%recentCount]={from,now,at,sn,tid,!(p[4]&1),rxCalibrated};
    v.n=unsigned(bytes);
    v.session=session;
    ++io.received;
    io.note(DirectChannel::DataRx);
    return accepted();
}

// Remove and expire entries even without a TX window. Cancellation does not prove firmware has stopped.
bool Coordinator::retireDirect(bool changing,uint64_t now) {
    auto &w=direct;
    auto &d=w.data;
    if (d.io.nextPost) {
        if (now>=d.io.nextPost) d.io.changed=true;
        else w.schedule(d.io.nextPost);
    }
    for (auto &v:d.io.outgoing.items) {
        const auto state=v.state();
        if (state==DirectState::Staged) {
            if (!w.fresh()) continue;
            v.moveTo(DirectState::Queued);
        } else if (state!=DirectState::Queued) continue;
        // System packets may arrive before hardware identity activation. Cancel only expired sessions.
        bool obsolete=(changing && w.active.valid()) || !d.io.enabled || v.session!=w.session || now>=v.expires;
        if (v.kind!=DirectKind::Group) {
            const DirectPeer *found=nullptr;
            for (const auto &p:d.io.wanted) if (p.key && p.destination==v.destination) { found=&p; break; }
            if (found && !v.lifetime) v.lifetime=found->lifetime;
            if ((found && found->removing) || (v.lifetime && (!found || v.lifetime!=found->lifetime)))
                obsolete=true;
        }
        if (obsolete) {
#ifdef WA_EVENT_PROBE
            if (v.kind==DirectKind::Data)
                v.probe.flags|=now>=v.expires ? StepTrace::Expired : StepTrace::Obsolete;
#endif
            if (now>=v.expires) d.io.note(DirectChannel::DataExpired);
            d.finish(v,false);
        }
        else w.schedule(v.expires);
    }
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &p=d.io.wanted[i];
        auto &b=d.bound[i];
        auto &owed=d.ba.deletes[i];
        if (owed.session && (changing || !d.io.enabled || !p.key || p.removing ||
            owed.session!=w.session || owed.lifetime!=p.lifetime || !(owed.remote==p.destination)))
            d.ba.forgetDeletes(w,i,now);
        if (d.io.ready[i]!=p.key) d.io.ready[i]=0;
        if (d.needsWindow[i]!=p.key) d.needsWindow[i]=0;
        // Cancel pending preparation when no usable window follows. Adjacent windows can share one
        // off-channel grant. Home has no visit ID, so preparation requires an open shared window.
        if (b.preparing.channel) {
            const auto prepSpec=b.prepareChannel;
            const bool active=b.prepareVisit ?
                b.prepareVisit==w.operation && canUse(b.prepareVisit,w.session,now,prepSpec,Step::Direct) :
                w.io.window.channel==prepSpec.primary && w.io.window.published &&
                prepSpec==client.home() && discoveryHome(prepSpec.primary);
            if (!active) b.retiring=true;
        }
        if (b.flow.owner && (changing || b.retiring || !d.io.enabled || !p.key || p.removing ||
                b.session!=w.session || p.lifetime!=b.lifetime || !(p.destination==b.remote) ||
                !same(b.network.bytes,w.io.plan.air.bssid) ||
                !peers.bound(b.flow,client.id(),client.home()))) {
            b.retiring=true;
            d.io.ready[i]=0;
            const bool awaited=d.releasing.request && d.releasing.peer.path.peer==i+1;
            if (d.busy(b.flow) || operation || (peers.waiting() && !awaited)) continue;
            if (now<b.retryAt) { w.schedule(b.retryAt); continue; }
            const bool graceful=!changing && d.io.enabled && p.key && !p.removing &&
                                b.session==w.session && p.lifetime==b.lifetime && b.remote==p.destination;
            if (!teardownDirectBa(i,graceful,true)) return false;
            // Under input backpressure, drain valid same-generation RX tails in order before releasing
            // bindings and reorder slots.
            if (graceful && d.ba.hasRetiringRx(i)) continue;
            const auto status=d.result(awdl.releasePeer(b.identity()));
            if (status==PeerResult::Fault) return false;
            if (status==PeerResult::Pending) continue;
            if (status==PeerResult::Refused) {
                b.retryAt=now+100000;
                w.schedule(b.retryAt);
                continue;
            }
            if (awaited) {
                if (!released(d.releasing,true)) return false;
                d.releasing={};
            } else peers.detach(b.flow);
            d.clearBinding(i);
        }
        if (p.removing && !b.flow.owner && !d.io.ready[i]) {
            d.io.ready[i]=p.key;
            d.io.changed=true;
        }
    }
    return true;
}

// Apple may request caching before data. Register only identity in empty windows. Prepare for listening
// independently of TX queues. Unscheduled listening still requires separate unicast admission.
bool Coordinator::prepareDirect(ChannelSpec actual,uint64_t now,
                                const DiscoveryPhase *window) {
    auto &w=direct;
    auto &d=w.data;
    auto &p=w.io.plan;
    if (!d.io.enabled || peers.waiting()) return true;
#ifdef WA_EVENT_PROBE
    struct Preparation {
        ClockObserver::HomePreparation *sample;
        const DeviceClock &clock;
        uint64_t tick;
        bool started=false;
        void begin(uint8_t channel) {
            if (sample && !started) {
                *sample={clock.observed(tick),0,channel};
                started=true;
            }
        }
        ~Preparation() { if (started) sample->done=clock.observed(tick); }
    } mark{w.operation ? nullptr : &w.observer.home,front.clock,now};
#endif
    const auto usable=[&](uint64_t t) {
        if (!w.fresh() || front.stopping() || w.session!=p.session || (window && t>=window->end)) return false;
        return w.operation ? t<w.io.window.end && canUse(w.operation,p.session,t,actual,Step::Direct) :
               actual==client.home() && discoveryHome(window ? actual.primary : 0);
    };
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &demand=d.io.wanted[i];
        auto &b=d.bound[i];
        if (!demand.key || demand.removing || d.refused[i]==demand.key) continue;
        if (b.retiring || b.denied(demand.key,now)) continue;
        if (b.flow.owner && (demand.lifetime!=b.lifetime || !same(b.network.bytes,p.air.bssid))) continue;
        const auto pw=window ? w.peerWindow(demand,*window,actual.primary,now) : DiscoveryWork::PeerWindow{};
        const bool contact=window && (pw.known ? pw.overlaps : demand.listen(window->index,actual.primary));
        const auto phy=contact ? directPeerPhy(demand,actual,pw.known ? pw.peerClass : 0) : LinkPhy{};
        if (b.preparing.channel && (!contact || b.prepareChannel!=actual || __builtin_memcmp(&b.preparing,&phy,sizeof phy) ||
                                    b.prepareVisit!=w.operation)) {
            // Cancel pending preparation before restoring an Apple-held identity in another residence.
            b.retiring=true;
            d.io.ready[i]=0;
            w.schedule(now);
            continue;
        }
        if (!contact && d.needsWindow[i]==demand.key) continue;
        if (!b.flow.owner) {
            // Previously confirmed scan detachments may wait for a relevant window. New 143 requests cannot
            // wait for data.
            if (demand.admitted && !contact) continue;
            if (!usable(front.clock.observed(now)) || ids.peerOwner[i]==UINT64_MAX || peers.waiting()) return true;
            // Register before submission so scan, address change and join constraints cover pending
            // entries.
            const Flow f{ids.peerOwner[i]+1,{Interface::Direct,uint8_t(i+1),0}};
            if (!peers.attach(f,client.id(),client.home(),d)) continue;
            b.flow=f;
            b.session=p.session;
            b.remote=demand.destination;
            b.lifetime=demand.lifetime;
            __builtin_memcpy(b.network.bytes,p.air.bssid,6);
        }
        if (!b.installed) {
            if (!usable(front.clock.observed(now))) return true;
#ifdef WA_EVENT_PROBE
            mark.begin(actual.primary);
#endif
            const auto reply=awdl.bindPeer(b.identity());
            const auto status=d.result(reply);
            if (status==PeerResult::Fault) return false;
            if (status==PeerResult::Pending) continue;
            if (status==PeerResult::Refused) {
                d.refused[i]=demand.key;
                if (!peers.detach(b.flow)) return false;
                d.clearBinding(i);
                continue;
            }
            if (reply.scope==PeerScope::Interface && !peers.bindToInterface(b.flow)) return false;
            b.installed=true;
            b.scan=reply.scan;
            d.io.note(DirectChannel::PeerReady);
        }
        if (contact && (b.preparing.channel || !awdl.peerReady(b.identity(),actual,phy))) {
            if (!usable(front.clock.observed(now))) return true;
#ifdef WA_EVENT_PROBE
            mark.begin(actual.primary);
#endif
            const auto reply=awdl.preparePeer(b.identity(),actual,phy);
            const auto result=d.result(reply);
            if (result==PeerResult::Fault) return false;
            b.prepareChannel=result==PeerResult::Pending ? actual : ChannelSpec{};
            b.preparing=result==PeerResult::Pending ? phy : LinkPhy{};
            b.prepareVisit=result==PeerResult::Pending ? w.operation : 0;
            if (result==PeerResult::Pending) {
                if (!demand.admitted) {
                    d.io.ready[i]=0;
                    d.needsWindow[i]=demand.key;
                }
                continue;
            }
            if (result==PeerResult::Refused) {
                d.io.ready[i]=d.needsWindow[i]=0;
                if (!demand.admitted && !b.activePhy.channel) {
                    // Initial binding unconfirmed. Release registration and require a new Apple request.
                    d.refused[i]=demand.key;
                    b.retiring=true;
                    w.schedule(now);
                } else {
                    // Deny a same-lifetime update for this window only. Preserve the binding and confirm on
                    // successful preparation in a later common window.
                    if (!demand.admitted) d.needsWindow[i]=demand.key;
                    b.deniedKey=demand.key;
                    b.deniedUntil=window->end;
                }
                continue;
            }
            b.scan=reply.scan;
            b.activePhy=phy;
            if (reply.contextReset && !teardownDirectBa(i,true,false)) return false;
        } else if (contact && b.installed) {
            b.activePhy=phy;
        }
        // Updates attempted here must await results. Without a common window, confirm 51 only on actual
        // identity binding.
        if (!demand.admitted && !d.io.ready[i]) {
            d.needsWindow[i]=0;
            d.io.ready[i]=demand.key;
            d.io.changed=true;
        }
    }
    return true;
}

bool Coordinator::transfer(ChannelSpec actual,const DiscoveryPhase &phase,uint64_t now) {
    auto &w=direct;
    auto &d=w.data;
    auto &p=w.io.plan;
    if (!d.io.enabled || peers.waiting()) return true;
    // Report actual residence before potentially blocking peer preparation. Rejected event 41 blocks
    // unicast. prepareDirect can still handle independent cache requests in empty slots.
    if (!w.io.window.published) {
#ifdef WA_EVENT_PROBE
        if (d.io.outgoing.queued(p.session)) recordStep(StepTrace::AwaitWindow,now,w.io.opening);
#endif
        return true;
    }
    if (!prepareDirect(actual,now,&phase)) return false;
    const auto usable=[&](uint64_t t,DirectKind kind) {
        if (!w.fresh() || front.stopping() || w.session!=p.session || t>=phase.end) return false;
        if (!w.operation) return discoveryHome(actual.primary);
        const auto use=kind==DirectKind::Data ? Step::Direct :
                       kind==DirectKind::Indication ? Step::Indication : Step::DirectGroup;
        return canUse(w.operation,p.session,t,actual,use);
    };
    const bool baPending=d.ba.hasWork(device.directBlockAck);
    // Identity registration may precede opening. Every logical window needs frontend acceptance even during
    // uninterrupted residence.
    if (!d.io.outgoing.queued(p.session) && !baPending) return true;
    RadioBatch facts{};
    facts.now=front.clock.observed(now);
    facts.until=phase.end;
    facts.granted=usable(facts.now,DirectKind::Data);
    const auto &win=w.io.window;
    facts.published=win.published && win.number==phase.number && win.session==p.session &&
                    win.channel==actual.primary;
#ifdef WA_EVENT_PROBE
    uint32_t refusal[Counters::peers]{};
#endif
    uint64_t peerUntil[Counters::peers]{};
    for (unsigned i=0;i<Counters::peers;++i) {
        const auto &q=d.io.wanted[i];
        const auto &b=d.bound[i];
        if (!q.admitted || !q.key || !q.lifetime || q.removing) continue;
        const uint32_t bit=1u<<i;
        facts.admitted|=bit;
        const auto pw=w.peerWindow(q,phase,actual.primary,facts.now);
        peerUntil[i]=pw.until;
#ifdef WA_EVENT_PROBE
        refusal[i]=pw.known ? (pw.overlaps ? 1u : 2u) :
            !pw.allowBootstrap ? 3u : q.count ? 4u : 5u;
#endif
        const auto phy=directPeerPhy(q,actual,pw.known ? pw.peerClass : 0);
        if (b.lifetime==q.lifetime && b.installed && !b.retiring && !b.preparing.channel && !b.denied(q.key,facts.now) &&
            b.remote==q.destination && peers.bound(b.flow,client.id(),client.home()) &&
            awdl.peerReady(b.identity(),actual,phy))
            facts.installed|=bit;
        if (pw.known) {
            facts.known|=bit;
            if (pw.live) {
                facts.live|=bit;
                if (pw.until<phase.end) w.schedule(pw.until);
            } else if (pw.overlaps && pw.readyAt>facts.now) w.schedule(pw.readyAt);
        } else if (pw.allowBootstrap) {
            if (q.count) facts.scheduled|=bit;
            if (q.shares(phase.index,actual.primary)) facts.shared|=bit;
            if (d.lastSeen(q.destination,q.since)) facts.heard|=bit;
        }
    }
    RadioAdmission permit{};
    wa_admit_direct(&facts,&permit);
    if (!facts.granted || !facts.published) {
#ifdef WA_EVENT_PROBE
        if (d.io.outgoing.queued(p.session)) recordStep(StepTrace::Stop,facts.now,4);
#endif
        return true;
    }
    if (baPending && !serviceDirectBa(actual,phase,facts.now,permit.allowed)) return false;
    if (!d.io.outgoing.queued(p.session)) return true;
#ifdef WA_EVENT_PROBE
    uint32_t rejected=0;
    static_assert(Counters::peers<=8);
    recordStep(StepTrace::Admission,facts.now,permit.projected|(facts.known<<8),permit.allowed);
#endif
    // Round-robin FIFO queues per peer and multicast. On refusal skip just that queue this pass and retain
    // its head.
    constexpr unsigned lanes=Counters::peers+1;
    uint32_t busy=0;
    for (unsigned batch=0;batch<DirectChannel::batchSize;++batch) {
        DirectPacket *choice=nullptr;
        Flow flow;
        unsigned lane=0,rank=0;
        for (auto &v:d.io.outgoing.items) {
            if (v.state()!=DirectState::Queued || v.session!=p.session) continue;
            const bool umi=v.kind==DirectKind::Indication;
            Flow selected;
            if (v.kind==DirectKind::Data) {
                for (unsigned i=0;i<Counters::peers;++i) {
                    const auto &q=d.io.wanted[i];
                    const auto &b=d.bound[i];
                    if (!(facts.admitted&(1u<<i)) || !(q.destination==v.destination) ||
                        q.lifetime!=v.lifetime || !peers.ready(b.flow)) continue;
                    // Drain outstanding unicast during TX BA request, activation or teardown to preserve
                    // SSN.
                    if (d.ba.txPaused(i)) continue;
                    if (!(permit.allowed&(1u<<i))) {
                        if (!(permit.offSlot&(1u<<i))) continue;
                        d.io.note(DirectChannel::DataOffSlot);
#ifdef WA_EVENT_PROBE
                        if (!(rejected&(1u<<i))) {
                            rejected|=1u<<i;
                            recordStep(StepTrace::OffSlot,now,1u<<i,refusal[i]);
                        }
#endif
                        continue;
                    }
                    selected=b.flow;
                    break;
                }
                if (!selected.owner) continue;
            }
            const unsigned index=umi ? lanes : selected.owner ? selected.path.peer-1u : Counters::peers;
            if (busy&(1u<<index)) continue;
            const unsigned priority=umi ? 0 : 1+(index+lanes-d.nextLane)%lanes;
            if (choice && (priority>rank || (priority==rank && v.order>=choice->order))) continue;
            lane=index;
            rank=priority;
            flow=selected;
            choice=&v;
        }
        if (!choice) break;
        auto &v=*choice;
        auto stamp=front.clock.observed(now);
        const bool umi=v.kind==DirectKind::Indication;
        // HT/VHT unicast uses QoS TID 0 for higher MCS. As in Client, switch to non-QoS only while awaiting
        // ADDBA to preserve SSN.
        const bool qos=flow.owner && d.bound[flow.path.peer-1u].activePhy.active() &&
                       !d.ba.txSuppressQos(flow.path.peer-1u);
#ifdef WA_EVENT_PROBE
        const auto built=stamp;
#endif
        auto *air=umi ? w.frame : qos ? v.bytes : v.bytes+2;
        unsigned n=0;
        if (umi) {
            const auto out=outboundAnnouncement(3);
            n=unsigned(wa_awdl_write(&out,stamp,v.bytes,v.size,air,sizeof w.frame));
            if (n>=40) __builtin_memcpy(air+4,v.destination.bytes,6);
        } else if (qos) {
            n=unsigned(wa_awdl_encap_qos(p.air.local,p.air.bssid,v.ethernet,d.sequence,
                                         d.bound[flow.path.peer-1u].qosSequence,air,v.size));
        } else {
            n=unsigned(wa_awdl_encap(p.air.local,p.air.bssid,v.ethernet,d.sequence,w.sequence,air,v.size-2));
        }
        if (!n) { d.io.note(DirectChannel::DataBad); d.finish(v,false); continue; }
        const auto kind=flow.owner ? Kind::Network : umi ? Kind::UnicastMI : Kind::DirectGroup;
        stamp=front.clock.observed(stamp);
        if (!usable(stamp,v.kind)) {
#ifdef WA_EVENT_PROBE
            recordStep(StepTrace::Stop,stamp,stamp>=phase.end ? 1u : 4u);
#endif
            break;
        }
        if (stamp>=v.expires) {
#ifdef WA_EVENT_PROBE
            if (v.kind==DirectKind::Data) v.probe.flags|=StepTrace::Expired;
#endif
            d.io.note(DirectChannel::DataExpired);
            d.finish(v,false);
            continue;
        }
        auto frameDeadline=v.expires<phase.end ? v.expires : phase.end;
#ifdef WA_EVENT_PROBE
        uint32_t projection=0;
#endif
        if (flow.owner) {
            const unsigned idx=flow.path.peer-1u;
            const auto &q=d.io.wanted[idx];
            const auto &b=d.bound[idx];
            const auto pwNow=w.peerWindow(q,phase,actual.primary,stamp);
            if (pwNow.known ? (!pwNow.live || pwNow.until<=stamp) : !pwNow.allowBootstrap) {
                busy|=1u<<lane;
                continue;
            }
            const auto phyNow=directPeerPhy(q,actual,pwNow.known ? pwNow.peerClass : 0);
            if (phyNow.channel!=b.activePhy.channel || phyNow.mode!=b.activePhy.mode ||
                !awdl.peerReady(b.identity(),actual,phyNow)) {
                busy|=1u<<lane;
                w.schedule(stamp);
                continue;
            }
            if (peerUntil[idx] && peerUntil[idx]<frameDeadline) frameDeadline=peerUntil[idx];
            if (pwNow.known && pwNow.until<frameDeadline) frameDeadline=pwNow.until;
            if (pwNow.known && pwNow.until<phase.end) w.schedule(pwNow.until);
#ifdef WA_EVENT_PROBE
            if (pwNow.reply) projection=StepTrace::Reply;
            else if (pwNow.known) projection=StepTrace::Projected|(uint32_t(pwNow.peerIndex)<<18)|
                (pwNow.independent ? StepTrace::Independent : 0u)|
                (pwNow.background ? StepTrace::BackgroundClock : 0u);
#endif
        }
        if (stamp>=frameDeadline) {
            busy|=1u<<lane;
            continue;
        }
        auto submit=[&](Ticket &t) {
            if (flow.owner) t.withoutTid=!qos;
#ifdef WA_EVENT_PROBE
            if (flow.owner) {
                t.probeId=v.order;
                t.probeEpoch=d.ba.peers[flow.path.peer-1u].tx.a.epoch;
                t.probeSlot=w.io.trace.slots;
            }
#endif
            const auto answer=awdl.transmitDirect(t,frameDeadline,actual,air,n);
            if (answer==Offer::Queued) v.ticket=t;
            return answer;
        };
        Offer result;
        if (flow.owner) result=peers.submit(flow,stamp,submit);
        else {
            if (!++d.serial) ++d.serial;
            Ticket t{w.session,d.serial,kind};
            result=submit(t);
        }
        if (result==Offer::Fault) return false;
        if (result==Offer::Busy) {
#ifdef WA_EVENT_PROBE
            recordStep(StepTrace::Busy,stamp);
#endif
            if (umi) break; // Deliver unicast indications first to preserve control frame order.
            busy|=1u<<lane;
            continue;
        }
        if (result!=Offer::Queued) { d.finish(v,false); continue; }
#ifdef WA_EVENT_PROBE
        if (v.kind==DirectKind::Data) {
            ++d.io.step.evidence.sent;
            d.io.step.evidence.sentBytes+=v.size-DirectPacket::header+14;
            v.probe.flags|=projection;
            recordSubmission(v,stamp,actual,phase);
        } else if (umi) {
            uint32_t targetId=0;
            for (const auto &s:w.observer.source)
                if (s.id && !__builtin_memcmp(s.address,v.destination.bytes,6)) targetId=s.id;
            d.io.step.evidence.submitted(p,air,n,d.io.step.log.boot,w.io.trace.slots,
                w.operation,1,built,stamp,v.ticket.serial,w.observer.parent,w.observer.root,uint32_t(v.order),targetId);
        }
#endif
        if (!umi) d.nextLane=(lane+1)%lanes;
        v.moveTo(DirectState::Sent);
        d.io.note(umi ? DirectChannel::UmiSent : v.kind==DirectKind::Group ? DirectChannel::GroupSent : DirectChannel::DataSent);
        if (v.kind==DirectKind::Data) d.io.sentOn(actual.primary,!w.operation);
        ++d.inflight;
        if (qos) {
            auto &b=d.bound[flow.path.peer-1u];
            b.qosSequence=uint16_t((b.qosSequence+1)&4095);
            d.ba.noteTxActivity(flow.path.peer-1u,stamp);
        } else w.sequence=uint16_t((w.sequence+1)&4095);
        if (!umi) ++d.sequence;
    }
    return true;
}
