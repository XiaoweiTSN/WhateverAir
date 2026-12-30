#ifdef WA_AWDL
LinkPhy DirectTable::sanitize(const LinkPhy &in) {
    LinkPhy hw=in;
    if (hw.active()) {
        // On MT7922 Connac2, enabling RX STBC on HW_BSSID_1 makes firmware RA select 0x2487/0x2507 and LMAC
        // silently drop frames. Force HT SMPS disabled (0x000c) for stable two-stream HT/VHT.
        hw.htCap=uint16_t((hw.htCap & ~0x030cu) | 0x000cu);
        if (hw.vht()) hw.vhtCap &= ~0x0700u;
    }
    return hw;
}

LinkPhy DirectTable::bandBssPhy(ChannelSpec ch,bool allowHt,bool allowVht) {
    LinkPhy p=LinkPhy::legacy(ch);
    if (allowHt) p.mode=(ch.band==5 && allowVht) ? PhyMode::Vht : PhyMode::Ht;
    return p;
}

bool DirectTable::samePhy(const LinkPhy &a,const LinkPhy &b) {
    const auto ac=a.operating(), bc=b.operating();
    return a.mode==b.mode && ac.band==bc.band && ac.widthMHz==bc.widthMHz &&
           a.streams==b.streams && a.peerRxNss==b.peerRxNss &&
           a.htCap==b.htCap && a.htAmpdu==b.htAmpdu &&
           a.htMcs[0]==b.htMcs[0] && a.htMcs[1]==b.htMcs[1] &&
           a.vhtCap==b.vhtCap && a.vhtRxMcs==b.vhtRxMcs && a.vhtTxMcs==b.vhtTxMcs;
}

bool DirectTable::needsDrain(ChannelSpec target,Flow f,const LinkPhy &phy) const {
    if (!count) return false;
    if (needsRebuild(target) || programmedSpec.widthMHz!=target.widthMHz) return true;
    const auto hw=sanitize(phy);
    if (f.valid() && f.path.interface==Interface::Direct && f.path.peer && f.path.peer<=Counters::peers) {
        const auto &e=entries[f.path.peer-1];
        if (e.owner==f.owner && e.phy.channel && !samePhy(e.phy,hw)) return true;
    }
    return false;
}

// AP-role firmware BSSID uses OMAC 1's address. The manager supplies a separate on-air AWDL BSSID.
SettingResult DirectTable::bss(Pipe &pipe,const uint8_t (&local)[6],const LinkPhy &phy,bool add) {
    const LinkPhy activePhy=add ? phy : bssPhy;
    const auto ch=activePhy.operating();
    const bool low=ch.band==2;
    uint8_t b[44]{1};
    tlv(b+4,0,32);
    b[8]=add;
    b[9]=b[10]=1;
    wire::put32(b+12,0x10002);
    b[16]=!add;
    __builtin_memcpy(b+18,local,6);
    b[24]=b[30]=18; // Reserve 19 for STA, 18 for the second BSS and 14..7 for direct unicast.
    if (add) { b[26]=100; b[28]=1; }
    b[29]=bssPhyMode(low,activePhy);
    b[32]=phyTypeBits(low,activePhy);
    const bool qos=add && activePhy.active();
    if (qos) {
        tlv(b+36,15,8);
        b[40]=1;
    }
#ifdef WA_EVENT_PROBE
    pipe.visit.observedProgrammed=programmedSpec.primary;
    pipe.visit.command(add ? VisitTrace::BssAdd : VisitTrace::BssRemove);
#endif
    const auto status=pipe.directCommand(2,b,qos ? 44u : 36u);
    if (status.state==Setting::Applied) bssPhy=add ? activePhy : LinkPhy{};
    return status;
}

SettingResult DirectTable::tune(Pipe &pipe,ChannelSpec ch) {
    uint8_t b[20];
    if (!encodeRlm(ch,true,b)) return {Setting::Refused};
    b[0]=1;
#ifdef WA_EVENT_PROBE
    pipe.visit.observedProgrammed=programmedSpec.primary;
    pipe.visit.command(VisitTrace::Rlm);
#endif
    const auto status=pipe.directCommand(2,b,sizeof b);
    if (status.state==Setting::Applied) programmedSpec=logicalSpec=ch;
    return status;
}

SettingResult DirectTable::change(Pipe &pipe,const uint8_t (&mac)[6],uint8_t id,
                                  const LinkPhy &hwPhy,Update update) {
    const bool add=update!=Update::Remove,create=update==Update::Create;
    uint8_t b[256]{1,id,1,0,1,1};
    auto *p=b+8;
    tlv(p,0,20);
    wire::put32(p+4,0x10001);
    p[8]=add ? 2 : 0;
    p[9]=p[10]=add;
    __builtin_memcpy(p+12,mac,6);
    p[18]=create ? 3 : 1;
    p+=20;
    if (add) {
        unsigned countPhy=0;
        p+=encodeStaPhyTlvs(hwPhy,0xff0,0x150,create,p,countPhy);
        b[2]+=uint8_t(countPhy);
    }
    if (update!=Update::Associate) {
        ++b[2];
        if (!add) {
            tlv(p,13,12);
            p[4]=id;
            p[5]=1;
            p+=12;
        } else {
            auto *start=p;
            p[4]=id;
            p[5]=1;
            p+=12;
            tlv(p,0,20);
            __builtin_memcpy(p+4,mac,6);
            p[10]=p[13]=1;
            p+=20;
            tlv(p,1,12);
            p[5]=p[6]=p[7]=1;
            p+=12;
            tlv(p,6,8);
            p[6]=1;
            p+=8;
            unsigned phyNested=0;
            p+=encodeWtblPhyTlvs(hwPhy,p,phyNested);
            const auto bytes=unsigned(p-start);
            tlv(start,13,bytes);
            put16(start+6,3+phyNested);
        }
    }
#ifdef WA_EVENT_PROBE
    pipe.visit.observedProgrammed=programmedSpec.primary;
    pipe.visit.command(!add ? VisitTrace::StaRemove : create ? VisitTrace::StaCreate :
                       VisitTrace::StaAssociate,id);
#endif
    return pipe.directCommand(3,b,unsigned(p-b));
}

// Peers share BSS 1. Quiesce all WCIDs before removal. Initial refusal leaves state intact. Recover on
// failure after any mutation to avoid partial tables.
SettingResult DirectTable::suspend(Pipe &pipe,WcidMap &map,const uint8_t (&local)[6]) {
    // If BSS removal fails after the last peer, retry under the original release. Excursions cannot inherit
    // this cleanup.
    if (!count) return {Setting::Refused};
    if (!logicalSpec.primary || !programmedSpec.primary) return {Setting::Fault};
    for (unsigned i=0;i<Counters::peers;++i) if (entries[i].phy.channel) {
        const Flow f{entries[i].owner,{Interface::Direct,uint8_t(i+1),0}};
        if (!map.matches(f,14-i)) return {Setting::Fault};
        if (!map.idle(f)) return {Setting::Refused};
    }
    bool removed=false;
    for (unsigned i=0;i<Counters::peers;++i) if (entries[i].phy.channel) {
        const auto result=change(pipe,entries[i].mac,uint8_t(14-i),entries[i].phy,Update::Remove);
        if (result.state!=Setting::Applied) return removed ? incomplete(result) : result;
        removed=true;
        // Report invalidated WCIDs even for pending ADDBA without a hardware epoch.
        entries[i].baReset=true;
        for (unsigned dir=0;dir<2;++dir) for (unsigned tid=0;tid<8;++tid) {
            if (entries[i].agreements[dir][tid].epoch) {
                if (dir==1) map.permitAggregate({entries[i].owner,{Interface::Direct,uint8_t(i+1),uint8_t(tid)}},false);
                entries[i].agreements[dir][tid]={};
            }
        }
    }
    const auto status=bss(pipe,local,bssPhy,false);
    if (status.state!=Setting::Applied) return incomplete(status);
    programmedSpec=logicalSpec={};
#ifdef WA_EVENT_PROBE
    pipe.visit.observedProgrammed=0;
#endif
    return status;
}

// Within one band preserve BSS 1 and other peers. Update RLM on width changes and rebuild only the affected
// WCID on Legacy/HT/VHT transitions. Rebuild all across bands or after suspension.
SettingResult DirectTable::move(Pipe &pipe,WcidMap &map,const uint8_t (&local)[6],
                                ChannelSpec target,unsigned peerIdx,const LinkPhy &hwPhy,
                                bool allowHt,bool allowVht) {
#ifdef WA_EVENT_PROBE
    // Keep B's logical channels and timing. detail holds the last firmware-confirmed channel.
    struct End {
        VisitProbe &probe;
        const DirectTable &table;
        ~End() { probe.record(VisitTrace::EndMove,table.logicalSpec.primary,table.programmedSpec.primary); }
    } end{pipe.visit,*this};
    pipe.visit.record(VisitTrace::Move,logicalSpec.primary,programmedSpec.primary);
#endif
    if (!count || bool(logicalSpec.primary)!=bool(programmedSpec.primary)) return {Setting::Fault};
    if (!needsRebuild(target)) {
        // Update BSS 1 RLM on width change (e.g. 20 to 80 MHz). Reuse directly within one band and width.
        if (programmedSpec.widthMHz!=target.widthMHz) {
            const auto r=tune(pipe,target);
            if (r.state!=Setting::Applied) return r;
        }
        if (peerIdx<Counters::peers && entries[peerIdx].owner && !samePhy(entries[peerIdx].phy,hwPhy)) {
            auto &e=entries[peerIdx];
            const auto id=uint8_t(14-peerIdx);
            const Flow pf{e.owner,{Interface::Direct,uint8_t(peerIdx+1),0}};
            if (e.phy.active()!=hwPhy.active() || e.phy.vht()!=hwPhy.vht()) {
                if (!map.idle(pf)) return {Setting::Refused};
                auto r=change(pipe,e.mac,id,e.phy,Update::Remove);
                if (r.state!=Setting::Applied) return r;
                e.baReset=true;
                for (unsigned dir=0;dir<2;++dir) for (unsigned tid=0;tid<8;++tid) {
                    if (e.agreements[dir][tid].epoch) {
                        if (dir==1) map.permitAggregate({e.owner,{Interface::Direct,uint8_t(peerIdx+1),uint8_t(tid)}},false);
                        e.agreements[dir][tid]={};
                    }
                }
                r=change(pipe,e.mac,id,hwPhy,Update::Create);
                if (r.state==Setting::Applied) r=change(pipe,e.mac,id,hwPhy,Update::Associate);
                if (r.state!=Setting::Applied) return incomplete(r);
            } else {
                const auto r=change(pipe,e.mac,id,hwPhy,Update::Associate);
                if (r.state!=Setting::Applied) return r;
            }
            e.phy=hwPhy;
        }
        if (logicalSpec!=target) {
#ifdef WA_EVENT_PROBE
            pipe.visit.record(VisitTrace::Reuse,programmedSpec.primary);
#endif
            logicalSpec=target;
        }
        return {Setting::Applied};
    }
    if (!suspended()) {
        const auto result=suspend(pipe,map,local);
        if (result.state!=Setting::Applied) return result;
    }
    auto peerPhyFor=[&](unsigned i) -> LinkPhy {
        if (i==peerIdx && hwPhy.channel) return hwPhy;
        const auto &prev=entries[i].phy;
        if (prev.active() && prev.operating().band==target.band &&
            prev.operating().widthMHz<=target.widthMHz && (!prev.vht() || target.band==5)) {
            LinkPhy kept=prev;
            kept.channel=target.widthMHz==prev.operating().widthMHz ? target.packed() :
                         ChannelSpec(target.band,target.primary,target.primary,20).packed();
            if (kept.operating().widthMHz<40) kept.htCap&=~0x0042u;
            return sanitize(kept);
        }
        return LinkPhy::legacy(target);
    };
    auto status=bss(pipe,local,bandBssPhy(target,allowHt,allowVht),true);
    if (status.state!=Setting::Applied) return incomplete(status);
    status=tune(pipe,target);
    if (status.state!=Setting::Applied) return incomplete(status);
    for (unsigned i=0;i<Counters::peers;++i) if (entries[i].phy.channel) {
        const auto id=uint8_t(14-i);
        const auto &mac=entries[i].mac;
        const auto p=peerPhyFor(i);
        status=change(pipe,mac,id,p,Update::Create);
        if (status.state==Setting::Applied) status=change(pipe,mac,id,p,Update::Associate);
        if (status.state!=Setting::Applied) return incomplete(status);
        entries[i].phy=p;
    }
    return status;
}

// Keep only identity and WCID in empty windows. Write BSS and STA once at the first actual common width.
bool DirectTable::bind(WcidMap &map,Flow f,const uint8_t (&remote)[6],const uint8_t (&network)[6]) {
    if (!f.valid() || f.path.interface!=Interface::Direct || f.path.tid || !f.path.peer ||
        f.path.peer>Counters::peers) return false;
    auto &e=entries[f.path.peer-1u];
    if (e.owner || !map.assign(f,{uint8_t(15-f.path.peer),0})) return false;
    __builtin_memcpy(e.mac,remote,6);
    __builtin_memcpy(e.bssid,network,6);
    e.owner=f.owner;
    ++bound;
    return true;
}

SettingResult DirectTable::update(Pipe &pipe,WcidMap &map,Flow f,const uint8_t (&local)[6],
        const uint8_t (&remote)[6],const uint8_t (&network)[6],ChannelSpec target,
        const LinkPhy &phy,bool allowHt,bool allowVht,PeerChange op) {
    if (!f.valid() || f.path.interface!=Interface::Direct || f.path.tid || f.path.peer>Counters::peers)
        return {Setting::Refused};
    const unsigned peerIdx=f.path.peer-1u;
    auto &e=entries[peerIdx];
    const auto id=uint8_t(15-f.path.peer);
    const auto close=[&]() {
        const auto answer=bss(pipe,local,bssPhy,false);
        if (answer.state==Setting::Applied) programmedSpec=logicalSpec={};
        return answer;
    };
    if (!e.owner && op==PeerChange::Remove)
        return !count && logicalSpec.primary ? close() : SettingResult{Setting::Applied};
    if (e.owner!=f.owner || !map.matches(f,id) || __builtin_memcmp(remote,e.mac,6) ||
        __builtin_memcmp(network,e.bssid,6)) return {Setting::Refused};
    if (op==PeerChange::Remove || e.phy.channel) {
        if (op==PeerChange::Update) {
            const auto hw=sanitize(phy.channel ? phy : LinkPhy::legacy(target));
            return move(pipe,map,local,target,peerIdx,hw,allowHt,allowVht);
        }
        if (op!=PeerChange::Remove) return {Setting::Refused};
        if (!map.idle(f)) return {Setting::Refused};
        const bool configured=e.phy.channel!=0;
        const bool detached=!configured || suspended();
        const auto status=detached ? SettingResult{Setting::Applied} :
                          change(pipe,remote,id,e.phy,Update::Remove);
        if (status.state!=Setting::Applied) return status;
        for (unsigned dir=0;dir<2;++dir) for (unsigned tid=0;tid<8;++tid) {
            if (dir==1 && e.agreements[dir][tid].epoch)
                map.permitAggregate({e.owner,{Interface::Direct,f.path.peer,uint8_t(tid)}},false);
            e.agreements[dir][tid]={};
        }
        if (!map.remove(f)) return {Setting::Fault};
        e={};
        --bound;
        if (!configured || --count || detached) return status;
        return close();
    }
    if (op!=PeerChange::Create || (!count && logicalSpec.primary)) return {Setting::Refused};
    const auto hw=sanitize(phy.channel ? phy : LinkPhy::legacy(target));
    SettingResult status{Setting::Applied};
    if (!count) {
        status=bss(pipe,local,bandBssPhy(target,allowHt,allowVht),true);
        if (status.state==Setting::Applied) {
            logicalSpec=target;
            status=tune(pipe,target);
        }
    } else if (logicalSpec!=target || programmedSpec!=target) {
        status=move(pipe,map,local,target,Counters::peers,hw,allowHt,allowVht);
    }
    if (status.state==Setting::Applied) status=change(pipe,remote,id,hw,Update::Create);
    if (status.state==Setting::Applied) {
        status=change(pipe,remote,id,hw,Update::Associate);
        if (status.state==Setting::Refused &&
            change(pipe,remote,id,hw,Update::Remove).state!=Setting::Applied)
            return {Setting::Fault};
    }
    if (status.state!=Setting::Applied) {
        if (status.state==Setting::Fault ||
            (!count && logicalSpec.primary && close().state!=Setting::Applied)) return {Setting::Fault};
        return status;
    }
    e.phy=hw;
    ++count;
    return status;
}

Setting DirectTable::aggregation(Pipe &pipe,WcidMap &map,const Agreement &a,bool enable) {
    if (!a.valid() || a.flow.path.interface!=Interface::Direct || !a.flow.path.peer ||
        a.flow.path.peer>Counters::peers) return Setting::Fault;
    auto &e=entries[a.flow.path.peer-1u];
    const auto id=uint8_t(15-a.flow.path.peer);
    if (!e.phy.channel || e.owner!=a.flow.owner || !map.matches(a.flow,id)) return Setting::Fault;
    auto &current=e.agreements[a.transmit][a.flow.path.tid];
    if (!enable) {
        // After suspension or a rebuild pending baReset, acknowledge repeated teardown of the same owner's
        // old agreement. Protect any newly established epoch.
        if (suspended() || (!current.epoch && e.baReset)) {
            if (current.epoch && a.transmit) map.permitAggregate(a.flow,false);
            current={};
            return Setting::Applied;
        }
        if (!programmedSpec.primary || !e.phy.active() || !(current==a)) return Setting::Fault;
    } else {
        if (e.baReset || !programmedSpec.primary || !e.phy.active() || current.epoch!=0)
            return Setting::Fault;
    }
    struct Wtbl { uint8_t hdr[20], data[28]; } wt{};
    struct Sta { uint8_t hdr[8], data[12]; } sta{};
    static_assert(sizeof wt==48 && sizeof sta==20);
    if (!encodeBa(a,enable,e.mac,wt.data,sta.data)) return Setting::Fault;
    wt.hdr[0]=sta.hdr[0]=1; // BSS 1
    wt.hdr[1]=sta.hdr[1]=id;
    put16(wt.hdr+2,1);
    put16(sta.hdr+2,1);
    wt.hdr[4]=sta.hdr[4]=1;
    wt.hdr[5]=sta.hdr[5]=1; // MUAR 1
    tlv(wt.hdr+8,13,40);
    wt.hdr[12]=id;
    wt.hdr[13]=2; // WTBL_SET preserves rates and state.
    put16(wt.hdr+14,1);
    if (a.transmit && !enable && !map.permitAggregate(a.flow,false)) return Setting::Fault;
    const auto result=pipe.directCommand(3,reinterpret_cast<const uint8_t *>(&wt),sizeof wt).state;
    if (result!=Setting::Applied) return enable ? result : Setting::Fault;
    if (pipe.directCommand(3,reinterpret_cast<const uint8_t *>(&sta),sizeof sta).state!=Setting::Applied) return Setting::Fault;
    current=enable ? a : Agreement{};
    if (a.transmit && enable && !map.permitAggregate(a.flow,true)) return Setting::Fault;
    return Setting::Applied;
}

bool DirectTable::ready(Flow f,ChannelSpec actual,const LinkPhy &phy,
                        const uint8_t *remote,const uint8_t *network) const {
    if (!programmedSpec.primary || logicalSpec!=actual || !f.valid() ||
        f.path.interface!=Interface::Direct || !f.path.peer || f.path.peer>Counters::peers)
        return false;
    const auto &e=entries[f.path.peer-1u];
    const auto hw=sanitize(phy.channel ? phy : LinkPhy::legacy(actual));
    return e.owner==f.owner && !e.baReset && samePhy(e.phy,hw) &&
           !__builtin_memcmp(remote,e.mac,6) && !__builtin_memcmp(network,e.bssid,6);
}

bool DirectTable::matches(Flow f,uint8_t ch,const uint8_t *p) const {
    if (!programmedSpec.primary || logicalSpec.primary!=ch || !f.valid() ||
        f.path.interface!=Interface::Direct || !f.path.peer || f.path.peer>Counters::peers)
        return false;
    const auto &e=entries[f.path.peer-1u];
    return e.phy.channel && e.owner==f.owner && !__builtin_memcmp(p+4,e.mac,6) && !__builtin_memcmp(p+16,e.bssid,6);
}
#endif
