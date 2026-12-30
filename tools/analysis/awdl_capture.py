"""Read-only AWDL capture analysis. Join by publication run and monotonic serial, preserving missing packets and announcements."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median

# Keep four independent denominators. Supplemental window and hardware token records cross-check the original operation totals.
FIELDS={"sequenceProbe":{"sequence":"count","cacheEdge":"cacheEdges"},
        "stepProbe":{"packet":"packets","decision":"decisions","guard":"guards","rxOpen":"rxOpens"},
        "mtStep":{"command":"commands","hwPacket":"frames","guard":"guards",
                  "scanPart":"scanParts","homeTx":"homeTxs","homeRx":"homeRxs"}}
BLOCKERS=("scanActive gap needsHome pending protected initialHome linkedSingleSlot txBlocked "
          "cachedOnly wireOnly homeGuardUnknown").split()
WIRE=("absent","global18","malformed","unsupported","embedded4","other18")


def projected(r):
    """Compare equal-length tables from the same frame, generation and sync reference with interpretable steps. Never repeat short tables."""
    f=r["flags"]
    for bit,why in ((1,"notWanted"),(2,"notAdmitted"),(16,"notAccepted"),(32,"changedPlan"),
                    (128,"unordered"),(8,"notSampled"),(512,"notPaired"),(64,"differentRoot")):
        if not f&bit:
            return dict(reason=why)
    if r["state"]!=1:
        return dict(reason=WIRE[r["state"]])
    if r["afterStatus"]!=3:
        return dict(reason="noSystemTable")
    if r["localCount"]>16 or not (r["step"]==r["localStep"] and r["period"]==r["localPeriod"] and
            r["presence"]==r["localPresence"] and r["localCount"]==r["count"]==r["afterCount"]):
        return dict(reason="incompatibleShape")
    here=wire=system=filtered=raw_diff=0
    for i,(local,air,peer) in enumerate(zip(r["local"],r["wire"],r["after"])):
        bit=1<<i
        if air!=peer:
            raw_diff|=bit
        if not local:
            continue
        if bit&r["filtered"]:
            filtered|=bit
            continue
        here|=bit
        if local==air:
            wire|=bit
        if local==peer:
            system|=bit
    if not here:
        return dict(reason="noComparableSlot",filtered=filtered)
    return dict(reason="compared",eligible=here,wireOnly=wire&~system,appleOnly=system&~wire,
                rawDifference=raw_diff,filtered=filtered,edge=bool(f&4),deferred=bool(f&1024),
                changed=r["before"]!=r["after"] if r["beforeStatus"]==3 else None,
                syncLagUs=r["syncUs"]-r["submitUs"],readLagUs=r["checkedUs"]-r["submitUs"])


def peer_slot_check(seq,packet,channel):
    """Recompute only the clock announcement cited by this packet. Check the Apple slot lookup separately and leave missing references empty."""
    if (not seq or not channel or not packet["flags"]&1024 or not seq["flags"]&128 or
        seq["lifetime"]!=packet["lifetime"] or seq["key"]!=packet["key"] or
        seq["source"] not in (2,3) or seq["state"]!=1 or not 0<seq["receivedUs"]<=seq["submitUs"]<=packet["submitUs"]):
        return "unknown"
    period,presence,count,step=seq["period"],seq["presence"],seq["count"],seq["step"]
    if not (8<=period<=64 and 1<=presence<=63 and 1<=count<=16 and len(seq["wire"])>=count and
            step and 0<seq["down"]<=period*presence and 0<=seq["counter"]<65536):
        return "unknown"
    elapsed=period*presence-seq["down"]
    age=packet["submitUs"]-seq["receivedUs"]
    if (seq["counter"]%presence!=elapsed//period or elapsed*1024>seq["receivedUs"] or
        age>=4*period*1024*step*count):
        return "unknown"
    steps=(age+elapsed*1024)//(period*presence*1024)
    number=((seq["counter"]//presence+steps)*presence)&0xffff
    index=number//step%count
    if index!=packet["peerIndex"]:
        return "otherSlot"
    return "match" if seq["wire"][index]==channel else "otherChannel"


def distribution(values):
    if not values:
        return dict(n=0)
    a=sorted(values)
    return dict(n=len(a),minimum=a[0],median=median(a),p95=a[(len(a)*95-1)//100],maximum=a[-1])


def entry_commands(commands):
    # Expired peer cleanup can retain the visit ID after return. Preserve original serials and sample entry separately.
    back=min((c["serial"] for c in commands if c["kind"] in ("pathBack","switchBack")),default=None)
    return (c for c in commands if back is None or c["serial"]<back)


def unique(rows,fields):
    """Leave conflicting keys unresolved. For repeated historical rows keep the latest publication."""
    index={}
    for v in rows:
        key=tuple(v[k] for k in fields)
        index[key]=None if key in index else v
    return index


class Capture:
    def __init__(self,first,boot=None):
        self.id=(first["candidate"],first["capture"])
        self.dynamicPowerDisabled=first.get("dynamicPowerDisabled")
        self.boot=boot
        self.base={(tab,k):first[tab][total] for tab,spec in FIELDS.items() if tab in first
                   for k,total in spec.items() if k not in ("rxOpen","guard","scanPart","homeTx","homeRx") or total in first[tab]}
        self.start=first["stampUs"]
        self.last=self.start
        self.rows=defaultdict(dict)
        self.gaps=Counter()
        self.holes=[]
        self.changes=Counter()
        self.reference={}
        self.handled=0
        self.initial=self.counts(first)
        self.previous=dict(self.base)
        self.consume(first,initial=True)

    @staticmethod
    def counts(entry):
        v=entry.get("mtStep",{})
        return Counter(postLost=entry["stepProbe"]["lostPost"],hardwareLost=v.get("lost",0),
                       tokenMismatch=v.get("mismatches",0),cacheOn=v.get("onHits",0),
                       cacheOff=v.get("offHits",0),cacheRts=v.get("rtsHits",0),
                       interrupted=v.get("interrupted",0),cacheRefused=entry["sequenceProbe"].get("cacheRefused",0),
                       coalesced=entry["stepProbe"]["suppressed"])

    def consume(self,e,initial=False):
        if (e["candidate"],e["capture"])!=self.id or e["stampUs"]<self.last:
            raise ValueError("Mixed capture sessions or timestamps out of order")
        if e.get("dynamicPowerDisabled")!=self.dynamicPowerDisabled:
            raise ValueError("Dynamic power-save build options changed within the capture")
        before=self.last
        gaps=self.gaps.copy()
        self.last=e["stampUs"]
        self.pending=e["stepProbe"].get("flight",[])
        self.final=self.counts(e)
        for tab,k in self.base:
            total=e[tab][FIELDS[tab][k]]
            old=self.previous[tab,k]
            if total<old:
                raise ValueError("Ring serial moved backwards. Start a new capture")
            self.previous[tab,k]=total
            if initial:
                continue
            seen=set()
            for r in e[k]:
                i=r["serial"]
                if i<1 or i>total or i in seen:
                    raise ValueError("Delta serial out of range or duplicated")
                seen.add(i)
                if i>self.base[tab,k] and (self.boot is None or r["boot"]==self.boot):
                    self.rows[k][i]=r
            missing=total-old-sum(i>old for i in seen)
            if missing or e["unobserved"].get(k):
                self.gaps[k]+=max(missing,e["unobserved"].get(k) or 0)
        # Raw changes include duplicate 229 requests, phase reselection and master changes. Establish a new reference after gaps.
        for r in e.get("change",[]):
            if r["serial"]<=self.handled:
                continue
            key=(e.get("boots"),r["session"])
            ref=(r["parent"],r["root"])
            prev=self.reference.get(key)
            if not initial:
                if not prev or self.handled+1!=r["serial"] or r["flags"]&2:
                    self.changes["newReference"]+=1
                elif prev!=ref:
                    self.changes["masterChanged"]+=1
                else:
                    self.changes["sameReference"]+=1
            self.handled=r["serial"]
            self.reference[key]=ref
        # Legacy visit rows lack some newer keys. Require their own serial and boot to match before using them as packet evidence.
        for k in ("tx","slot"):
            for r in e.get(k,[]):
                self.rows[k][r["serial"]]=r
        for r in e.get("mark",[]):
            if r["stage"] in ("begin","closed"):
                self.rows[r["stage"]][r["serial"]]=r
        if not initial:
            for k in ("change","mark","tx","rx","slot","sample","afPost","afRead"):
                if e["unobserved"].get(k):
                    self.gaps[k]+=e["unobserved"][k]
            if self.gaps!=gaps:
                self.holes.append((before,self.last,set(self.gaps-gaps)))

    def has_gap(self,start,stop,keys):
        return any(left<stop and start<=right and not missing.isdisjoint(keys)
                   for left,right,missing in self.holes)

    def compare(self,r):
        if self.has_gap(r["receivedUs"],r["checkedUs"] or r["submitUs"],
                        ("change","sequence","sample","cacheEdge","afPost","afRead")):
            return dict(reason="ringGap")
        return projected(r)

    def chains(self):
        hw=unique(self.rows["hwPacket"].values(),("boot","session","id"))
        wire=unique(self.rows["sequence"].values(),("boot","session","sample"))
        links=Counter((h["boot"],h["visitRow"]) for h in self.rows["hwPacket"].values() if h["visitRow"])
        ids=Counter((v["boot"],v["session"],v["id"]) for v in self.rows["packet"].values())
        for p in self.rows["packet"].values():
            f=p["flags"]
            record=dict(id=p["id"],boot=p["boot"],session=p["session"],operation=p["operation"],
                        pullSlot=p["pullSlot"],sendSlot=p["sendSlot"],sample=p["sample"],
                        pullSample=p["pullSample"],pullPlan=p["pullPlan"],pullKey=p["pullKey"],key=p["key"],
                        pullingDuring41=bool(p["pullFlags"]&32),pullCached=bool(p["pullFlags"]&2),
                        pullUncertain=bool(p["pullFlags"]&448),
                        pullWire=bool(p["pullFlags"]&8) if p["pullFlags"]&4 else None,
                        bootstrap=bool(f&16),reported=bool(f&512),logged=bool(f&256),
                        returned=bool(p["postUs"]),retries=p["retries"])
            if not p["submitUs"]:
                yield dict(record,state="unsubmitted",disposition="expired" if f&4096 else
                           "obsolete" if f&8192 else "other")
                continue
            state="matched"
            h=hw.pop((p["boot"],p["session"],p["id"]),None)
            if f&16384:
                state="reclaimedOnly"
            elif f&32768:
                state="sentWithoutAckInfo"
            elif ids[p["boot"],p["session"],p["id"]]!=1 or not h:
                state="noUniqueToken"
            elif h["operation"]!=p["operation"] or h["submitUs"]<p["submitUs"]:
                state="wrongOperation"
            elif not h["freeUs"] or not p["completeUs"]:
                state="incomplete"
            elif h["freeUs"]>p["completeUs"] or bool(f&1)!=(h["status"]==0):
                state="completionMismatch"
            elif h["operation"] and not h["visitRow"]:
                state="missingVisit"
            elif h["visitRow"]:
                t=self.rows["tx"].get(h["visitRow"])
                if not t or not t["completed"]:
                    state="missingVisit"
                elif links[h["boot"],h["visitRow"]]!=1 or t["kind"]!="data" or any(h[k]!=t[k] for k in (
                        "boot","operation","token","rawWord","freeUs","wcid","triesWritten",
                        "reportedWcid","hasPair","ring")):
                    state="visitMismatch"
            if state=="matched" and self.has_gap(p["pullUs"],p["postUs"] or p["deliverUs"],
                                                 ("slot","tx","packet","hwPacket")):
                state="ringGap"
            ack=bool(f&1) if p["completeUs"] and not f&(16384|32768) else None
            record.update(state=state,ack=ack,after41=bool(f&32),queueUs=p["submitUs"]-p["pullUs"],
                          crossed=(p["pullSlot"]!=p["sendSlot"]) if p["pullSlot"] and p["sendSlot"] else None,
                          cached=bool(f&2),wire=bool(f&8) if f&4 else None)
            if state=="matched":
                record.update(token=h["token"],status=h["status"],attempts=h["count"],
                              submitToFreeUs=h["freeUs"]-h["submitUs"])
                if "depth" in h:
                    record.update({k:h[k] for k in ("depth","frameBytes","reserveUs","alreadyPending",
                                                    "life64Tu","autoRate","aggregationAllowed")})
            seq=wire.get((p["boot"],p["session"],p["sample"]))
            slot=self.rows["slot"].get(p["sendSlot"])
            if "peerClock" in p:
                record.update(peerClock=p["peerClock"],peerIndex=p["peerIndex"])
            if (slot and slot["session"]==p["session"] and slot["operation"]==p["operation"]):
                record.update(channel=slot["channel"],index=slot["index"],widthMHz=slot.get("widthMHz"))
            if p.get("peerIndex") is not None and state=="matched":
                check=peer_slot_check(seq,p,record.get("channel"))
                if seq and self.has_gap(seq["receivedUs"],p["submitUs"],("sequence","cacheEdge")):
                    check="unknown"
                record["peerSlotCheck"]=check
            evidence="unknown"
            if (seq and slot and seq["lifetime"]==p["lifetime"] and seq["key"]==p["key"] and
                seq["submitUs"]<=p["submitUs"] and seq["session"]==slot["session"] and
                seq["plan"]==slot["plan"] and slot["operation"]==p["operation"] and
                f&3072==3072 and seq["state"]==1 and slot["index"]<len(seq["wire"])):
                index=slot["index"]
                record.update(channel=slot["channel"],index=index,wireAgeUs=p["submitUs"]-seq["receivedUs"])
                evidence=self.compare(seq)["reason"]
                if self.has_gap(seq["receivedUs"],p["submitUs"],("change","sample","sequence","cacheEdge")):
                    evidence="ringGap"
                if evidence=="compared":
                    if seq["checkedUs"]>p["submitUs"]:
                        evidence="lateRead"
                    elif seq["filtered"]&(1<<index) or seq["local"][index]!=slot["channel"]:
                        evidence="filteredOrChanged"
                    elif (seq["wire"][index]==slot["channel"])!=record["wire"]:
                        evidence="projectionMismatch"
                    else:
                        # The last comparable raw table before submission cannot establish the physical presence of the phone.
                        record["apple"]=seq["after"][index]==slot["channel"]
            record["evidence"]=evidence
            yield record

    def removal_order(self,begin,rows,closed):
        """From a 5 GHz connection to 2.4 GHz, order simultaneous events by command serial and check replies and prior programmed values separately."""
        if not ((begin.get("fromCh") or 0)>=36 and 1<=begin["toCh"]<=14 and
                (begin.get("detail") or 0)>=36):
            return None
        # New visits close on physical return. Legacy traces also use served to mark the start of the home interval.
        end=[v["atUs"] for v in rows["protection"] if v["event"]=="served"]
        if not end and closed:
            end=[closed["atUs"]]
        start=begin["atUs"]
        if start<self.start or len(end)!=1 or end[0]<start:
            return "incomplete"
        if self.has_gap(start,end[0],("command","mark","guard","hwPacket")):
            return "ringGap"
        steps=defaultdict(list)
        for c in entry_commands(rows["commands"]):
            if c["kind"] in ("pathOut","switchOut","bssRemove","staRemove"):
                if not c["ok"] or c["status"]:
                    return "commandFailed"
                if not start<=c["submitUs"]<=c["doneUs"]<=end[0]:
                    return "incomplete"
                steps[c["kind"]].append(c)
        if not steps["bssRemove"]:
            return "noRemoval"
        if len(steps["bssRemove"])!=1:
            return "multiple"
        drop,=steps["bssRemove"]
        if any(c["programmedCh"]!=begin["detail"] or c["toCh"]!=begin["toCh"]
               for c in [drop,*steps["staRemove"]]):
            return "mismatch"
        if not steps["pathOut"] and not steps["switchOut"]:
            return "noSwitch"
        if len(steps["pathOut"])!=1 or len(steps["switchOut"])!=1:
            return "incomplete"
        path,switch=steps["pathOut"][0],steps["switchOut"][0]
        def precedes(a,b):
            return a["serial"]<b["serial"] and a["doneUs"]<=b["submitUs"]
        sta=steps["staRemove"]
        if (not sta or path["toCh"]!=begin["toCh"] or switch["toCh"]!=begin["toCh"]
                or not precedes(path,switch) or any(not precedes(s,drop) for s in sta)):
            return "incomplete"
        if precedes(drop,path):
            return "beforePath"
        if all(precedes(switch,s) for s in sta):
            return "afterSwitch"
        return "mixed"

    def visits(self):
        """Keep the programmed channel independent of the logical target. Cache hits have no submission timestamp."""
        parts=defaultdict(lambda:dict(commands=[],protection=[],tx=[]))
        for kind,name in (("guard","protection"),("command","commands"),("hwPacket","tx")):
            for v in self.rows[kind].values():
                if v["operation"]:
                    parts[v["boot"],v["session"],v["operation"]][name].append(v)
        starts=unique(self.rows["begin"].values(),("boot","operation"))
        ends=unique(self.rows["closed"].values(),("boot","operation"))
        for (boot,session,op),rows in sorted(parts.items()):
            begin=starts.get((boot,op)) or {}
            yield dict(boot=boot,session=session,operation=op,home=begin.get("fromCh"),target=begin.get("toCh"),
                       removalOrder=self.removal_order(begin,rows,ends.get((boot,op))),
                       oldLogical=begin.get("value"),programmed=begin.get("detail"),**rows)

    def summary(self):
        breaks=self.gaps.copy()
        counts=self.final-self.initial
        for k in ("postLost","hardwareLost","tokenMismatch","interrupted"):
            if counts[k]:
                breaks[k]+=counts[k]
        sequences=Counter()
        errors=Counter()
        sync_lag=[]
        reads=[]
        lookup=defaultdict(list)
        encodings,edges,paths=Counter(),Counter(),Counter()
        observed=unique(self.rows["sequence"].values(),("boot","session","sample","peer"))
        for v in self.rows["cacheEdge"].values():
            edges[v["kind"]]+=1
            if v["priorSample"]:
                key=(v["boot"],v["session"],v["priorSample"],v["priorPeer"])
                prior=observed.get(key)
                if prior and prior["receivedUs"]<=v["atUs"]:
                    edges["priorAnnouncement"]+=1
                else:
                    edges["unmatchedPrior"]+=1
            if v["kind"]=="add" and v["previousLife"] and v["previousLife"]!=v["lifetime"]:
                edges["sameAddressRebuild"]+=1
            if v["flags"]&2:
                edges["superseded51"]+=1
            if not v["boot"]:
                edges["beforeBoot"]+=1
        for r in self.rows["sequence"].values():
            p=self.compare(r)
            f=r["flags"]
            encodings[WIRE[r["state"]]]+=1
            if f&8192:
                paths["seenBeforeCache"]+=1
            if f&16384:
                paths["referenceChanged"]+=1
            if f&8:
                lookup["before"].append(r["lookupBeforeUs"])
                if f&32:
                    lookup["after"].append(r["lookupAfterUs"])
            if f&1024:
                path="nextAnnouncement" if f&32768 else "periodic"
                lookup[path].append(r["lookupLateUs"])
                paths[path]+=1
            sequences[p["reason"]]+=1
            if p["reason"]=="compared":
                for k in ("eligible","wireOnly","appleOnly","rawDifference","filtered"):
                    errors[k]+=bin(p[k]).count("1")
                if p["edge"]:
                    sync_lag.append(p["syncLagUs"])
                    reads.append(p["readLagUs"])
        states,source,classes,returns,overlap=Counter(),Counter(),Counter(),Counter(),Counter()
        clocks,peer_slots=Counter(),Counter()
        descriptors=defaultdict(Counter)
        for r in self.chains():
            states[r["state"]]+=1
            returns["posted" if r["returned"] else "pending"]+=1
            if "disposition" in r:
                returns[r["disposition"]]+=1
            if "evidence" in r:
                source[r["evidence"]]+=1
            if r["state"]=="matched":
                if "peerClock" in r:
                    clocks[r["peerClock"]]+=1
                if "peerSlotCheck" in r:
                    peer_slots[r["peerSlotCheck"]]+=1
                # Group by the TXD settings of each packet. Permission to aggregate does not prove actual aggregation.
                if "autoRate" in r:
                    mode="auto" if r["autoRate"] else "fixed"
                    if r["aggregationAllowed"]:
                        mode+="+baAllowed"
                    counts_tx=descriptors[str(r.get("channel","unknown"))+"/"+mode]
                    counts_tx["frames"]+=1
                    counts_tx["miss"]+=int(not r["ack"])
                    counts_tx["over40ms"]+=int(r["submitToFreeUs"]>=40000)
                when="unknown" if r["crossed"] is None else "cross" if r["crossed"] else "same"
                classes[when+("Posted" if r["after41"] else "Before41")+("Ack" if r["ack"] else "Miss")]+=1
                if r["evidence"]=="compared":
                    pair=("both" if r["apple"] else "cachedOnly") if r["cached"] else (
                          "appleOnly" if r["apple"] else "neither")
                    overlap[when+"-"+pair]+=1
                if not r["returned"]:
                    states["pendingPost"]+=1
        # The repeats field can grow across snapshots. Use its last cumulative value and exclude rows already present at baseline.
        decisions,observations,blockers,arbitration=Counter(),Counter(),Counter(),Counter()
        gates=Counter()
        for v in self.rows["decision"].values():
            decisions[v["event"]]+=1
            observations[v["event"]]+=1+v["repeats"]
            if v["event"]=="arbitration":
                arbitration[v["action"]+"/"+v["reason"]]+=1
            if v["event"]=="awaitWindow":
                gates["opening" if v["opening"] else "unpublished"]+=1
            if v["event"]=="admission":
                # Count unique decisions and queued peers. Submissions separately describe the original packet results.
                ready=v["queuedPeers"]
                known=ready&v["comparable"]
                current,trial=v["eligible"],v["projected"]
                for key,bits in (("unknown",ready&~known),("both",known&current&trial),
                                 ("currentOnly",known&current&~trial),("projectionOnly",known&trial&~current),
                                 ("neither",known&~(current|trial))):
                    gates[key]+=bin(bits).count("1")
            for i,name in enumerate(BLOCKERS):
                if v["blockers"]&(1<<i):
                    blockers[name]+=1
        guards=defaultdict(dict)
        for v in self.rows["guard"].values():
            if v["operation"]:
                group=guards[v["boot"],v["session"],v["operation"]]
                # On retransmission, preserve the time spent waiting for the first failed wake.
                if v["event"]=="wake":
                    group["wake"]=min(group.get("wake",v["atUs"]),v["atUs"])
                else:
                    group[v["event"]]=v["atUs"]
        durations=defaultdict(list)
        for group in guards.values():
            for left,right in (("syncStart","syncEnd"),("draining","drained"),("drained","doze"),("wake","served")):
                if left in group and right in group and group[right]>=group[left]:
                    durations[left+"-"+right].append(group[right]-group[left])
        stats,association,failures=Counter(),Counter(),Counter()
        for v in self.rows["command"].values():
            name=v["kind"]
            if name in ("powerOn","powerOff","cachedOn","cachedOff","rts") and v["operation"]:
                g=guards.get((v["boot"],v["session"],v["operation"]),{})
                start=v["submitUs"] or v["doneUs"]
                in_sync=("syncStart" in g and "syncEnd" in g and
                         g["syncStart"]<=start<=v["doneUs"]<=g["syncEnd"])
                association[name+("InSync" if in_sync else "Unpaired")]+=1
            if name.startswith("cached"):
                stats[name]+=1
            elif not v["ok"] or v["status"]:
                stats[name+"Failed"]+=1
                failures[name+("-noSubmit" if not v["submitUs"] else "-noReply" if not v["replyUs"]
                               else f"-status-{v['status']:08x}")]+=1
            else:
                stats[name]+=1
                durations[name+"Submit-Reply"].append(v["replyUs"]-v["submitUs"])
                durations[name+"Submit-Dma"].append(v["dmaUs"]-v["submitUs"])
                durations[name+"Reply-Done"].append(v["doneUs"]-v["replyUs"])
                durations[name+"Sleep"].append(v["sleptUs"])
        crossband=defaultdict(Counter)
        for v in self.visits():
            order=v["removalOrder"]
            if order:
                key=f"{v['home']}/{v['programmed']}->{v['target']}/{order}"
                group=crossband[key]
                group["visits"]+=1
                group["withData"]+=bool(v["tx"])
                group["frames"]+=len(v["tx"])
                group["pending"]+=sum(t["status"] is None for t in v["tx"])
                group["miss"]+=sum(t["status"] not in (0,None) for t in v["tx"])
                group["over40ms"]+=sum(t["freeUs"]-t["submitUs"]>=40000 for t in v["tx"])
            if v["target"]!=6:
                continue
            for cmd in entry_commands(v["commands"]):
                if cmd["kind"]=="bssRemove" and cmd["ok"] and not cmd["status"]:
                    channel=cmd.get("programmedCh")
                    verified=channel and channel==v["programmed"] and cmd["toCh"]==6
                    name=f"bssRemove-{channel if verified else 'unverified'}-to-6"
                    durations[name].append(cmd["replyUs"]-cmd["submitUs"])
        if ("stepProbe","rxOpen") in self.base:
            opened=list(self.rows["rxOpen"].values())
            counts.update(rxBaOpened=len(opened),rxBaOverlap=sum(bool(r["adopted"]) for r in opened),
                          rxBaHeadSeen=sum(r["adopted"]&1 for r in opened),
                          rxBaAdopted=sum(bin(r["adopted"]).count("1") for r in opened))
        return dict(candidate=self.id[0],capture=self.id[1],boot=self.boot,startUs=self.start,endUs=self.last,
                    dynamicPowerDisabled=self.dynamicPowerDisabled,
                    firstExcluded=True,gaps=breaks,completeCoverage=not breaks,counters=counts,
                    cacheEdges=edges,references=self.changes,wireEncodings=encodings,sampling=paths,
                    lookupUs={k:distribution(a) for k,a in lookup.items()},
                    outstanding=len(self.pending),announcements=sequences,slotComparisons=errors,edgeSyncUs=distribution(sync_lag),
                    edgeReadUs=distribution(reads),packets=states,packetEvidence=source,submissions=classes,
                    returns=returns,comparableAdmissions=overlap,peerClocks=clocks,peerSlotCheck=peer_slots,
                    txDescriptors=descriptors,decisions=decisions,
                    decisionObservations=observations,context=blockers,arbitration=arbitration,gateRows=gates,
                    commands=stats,commandFailures=failures,protection=association,crossBand=crossband,
                    hardUpperBoundGuaranteed=False,durationsUs={k:distribution(a) for k,a in durations.items()})


def captures(entries,boot=None):
    part=None
    for e in entries:
        if "stepProbe" not in e or (boot is not None and e.get("boots")!=boot):
            continue
        if not part or part.id!=(e["candidate"],e["capture"]):
            if part:
                yield part
            part=Capture(e,boot)
        else:
            part.consume(e)
    if part:
        yield part


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path,help="timing.jsonl from the AWDL monitor")
    parser.add_argument("--packets",action="store_true",help="also output anonymized per-packet matches")
    parser.add_argument("--visits",action="store_true",help="also output protection and hardware records grouped by visit")
    args=parser.parse_args()
    count=0
    with args.path.open() as stream:
        for cap in captures(json.loads(line) for line in stream if line.strip()):
            if args.visits:
                for v in cap.visits():
                    print(json.dumps(dict(capture=cap.id[1],**v),separators=(",",":")))
            if args.packets:
                for v in cap.chains():
                    print(json.dumps(dict(capture=cap.id[1],**v),separators=(",",":")))
            print(json.dumps(cap.summary(),ensure_ascii=False,indent=2))
            count+=1
    if not count:
        parser.error("Archive lacks packet trace probes. Legacy records cannot reconstruct peer tables or individual packet matches")


if __name__=="__main__":
    main()
