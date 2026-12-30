"""Recompute AWDL home channel returns and marked echoes from read-only evidence. Monotonic times are in microseconds."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import json
from math import ceil
from pathlib import Path
from statistics import median


def rows(path):
    with path.open(encoding="utf-8") as src:
        for line in src:
            yield json.loads(line)


def distribution(samples):
    v=sorted(x for x in samples if x is not None)
    if not v:
        return {"n":0}
    return dict(n=len(v),min=v[0],median=median(v),p95=v[ceil(.95*len(v))-1],
                p99=v[ceil(.99*len(v))-1],max=v[-1])


def visit(op,request,commands,limits):
    """Compare connected visits with independent requests, a complete single window and physical return. Inter-slice scans may impose earlier deadlines."""
    if not request or len(op["windows"])!=1 or not (op["pm1"] and op["pm0"]):
        return None
    w=op["windows"][0]
    if not all((w["postedUs"],w["endedUs"],op["drainUs"],op["emptyUs"],op["restoredUs"],
                request["slotEndUs"])) or request["channel"]!=op["target"]:
        return None
    times=[w["postedUs"],w["endedUs"],op["drainUs"],op["emptyUs"],op["restoredUs"]]
    if times!=sorted(times):
        return None
    posted,end,drain,empty,restored=times
    scan=bool(request.get("scan") or request.get("deadlineUs"))
    # Legacy traces lack this marker. An inter-slice return deadline can precede the slot end.
    if scan and "returnByUs" not in limits:
        return None
    stop=limits.get("returnByUs",request["slotEndUs"])
    back=[c for c in commands if c["kind"] in ("pathBack","switchBack") and
          c["ok"] and empty<=c["submitUs"]<=c["doneUs"]<=restored]
    return dict(operation=op["operation"],target=op["target"],home=op["home"],
                requestedUs=request["atUs"],restoredUs=restored,
                deadlineUs=stop,scan=scan,deadlineSource="backend" if "returnByUs" in limits else "slot",
                plannedStopUs=limits.get("stopUs"),
                usableUs=end-posted,reservedUs=stop-end,wakeLagUs=drain-end,drainUs=empty-drain,
                afterDrainUs=restored-drain,returnUs=restored-end,overUs=restored-stop,
                pm0ElapsedUs=op.get("pm0ElapsedUs"),
                peakSleepUs=max((c["maxSleepUs"] for c in back if "maxSleepUs" in c),default=None),
                commands=[dict(kind=c["kind"],elapsedUs=c["doneUs"]-c["submitUs"],
                               waitUs=c["replyUs"]-c["dmaUs"],tailUs=c["doneUs"]-c["replyUs"],
                               sleeps=c["sleeps"],sleptUs=c["sleptUs"],peakSleepUs=c.get("maxSleepUs"))
                          for c in back])


def summarize_visits(visits):
    # Separate home channels and candidate builds. Count regular and inter-slice visits independently.
    groups=defaultdict(list)
    for row in visits:
        groups[row["candidate"],row["home"],row["target"],row["scan"]].append(row)
    for (candidate,home,target,scan),items in groups.items():
        late=[v for v in items if v["overUs"]>0]
        wakes=[e for v in items for e in v.get("wake",())]
        yield dict(candidate=candidate,home=home,target=target,scan=scan,count=len(items),
                   pm0Matched=len(wakes),pm0Service={k:distribution(e.get(k) for e in wakes) for k in
                     ("submitToLastEmptyUs","submitToEdgeUs","edgeToPollUs","pollToTakeUs","takeToHandledUs")},
                   late=len(late),overUs=distribution(v["overUs"] for v in late),
                   drainToRestoreOver=sum(v["afterDrainUs"]>v["reservedUs"] for v in late),
                   **{name:distribution(v[name] for v in items) for name in
                      ("reservedUs","usableUs","wakeLagUs","drainUs","returnUs","pm0ElapsedUs","peakSleepUs")},
                   worst=max(items,key=lambda v:v["overUs"]))


def host_path(row,start):
    """Use measured times from the same row. Another descriptor may trigger a coalesced IRQ, so it cannot timestamp frame arrival."""
    edge,poll,take=(row[k] for k in ("edgeUs","pollUs","takeUs"))
    empty=row.get("emptyPollUs")
    result=dict(ring=row["ring"],takeUs=take)
    if poll and poll<=take:
        result["pollToTakeUs"]=take-poll
        if edge and start<=edge<=poll:
            result.update(submitToEdgeUs=edge-start,edgeToPollUs=poll-edge)
        if empty and start<=empty<=poll:
            result["submitToLastEmptyUs"]=empty-start
    if "rx2" in row:
        result["rx2"]=row["rx2"]
    if "context" in row:
        ctx=row["context"]
        result["context"]=ctx
        check=ctx.get("emptyCheckUs")
        if row["ring"]==2 and check and start<=check<=take:
            result.update(submitToRx2EmptyUs=check-start,emptyToTakeUs=take-check)
        previous=ctx.get("previousDataUs")
        if previous and 0<=take-previous<1000000:
            result["sincePreviousDataUs"]=take-previous
            if row.get("hwTick") is not None and ctx.get("previousTick") is not None:
                ticks=(row["hwTick"]-ctx["previousTick"])&0xffffffff
                if ticks<1000000:
                    result["previousTickDelta"]=ticks
    if row.get("handledUs"):
        result.update(takeToHandledUs=row["handledUs"]-take,token=row["token"],count=row["count"],
                      status=row["status"],submitToTakeUs=take-start)
    return result


def wake_path(op,txs):
    """For software retries, match each transmission against its original operation, token and TX_FREE."""
    group=[x for x in txs if x["kind"]=="PM0"]
    if not group or len(group)!=len(op["pm0"]) or op.get("unobserved",{}).get("tx"):
        return
    result=[]
    for w in op["pm0"]:
        matches=[x for x in group if x["completed"] and w.get("completed") and
                 x["takeUs"]==w["freeUs"] and x["channel"]==op["home"] and
                 all(x[k]==w[k] for k in ("operation","boot","token","wcid","reportedWcid","rawWord","ring"))]
        if len(matches)!=1:
            return
        x=matches[0]
        group.remove(x)
        result.append(host_path(x,x["submitUs"]))
    return result


def scan_path(s,parts,txs):
    """Join by physical operation ID. The protection start must coincide with actual return from the original slice."""
    wakes=[x for x in txs if x["kind"]=="scanWake" and x["completed"]]
    if len(parts)!=1 or len(wakes)!=1:
        return
    p,w=parts[0],wakes[0]
    if (p["scanOp"]!=s["scanOp"] or p["scanOp"]!=w["operation"] or p["boot"]!=w["boot"] or
            p["home"]!=w["channel"] or w["status"] or p["returnedUs"]!=s["servedUs"] or
            p["issueUs"]<s["submittedUs"]+s["toDrainedUs"] or
            not p["readyUs"]<=w["submitUs"]<=w["handledUs"]<=s["servedUs"]):
        return
    stages=("issue","queued","take","matched","drained","path","channel","ready")
    times=[p[k+"Us"] for k in stages]+[w["submitUs"],w["takeUs"],w["handledUs"],s["servedUs"]]
    if not all(times) or times!=sorted(times):
        return
    intervals=("ce","waitForDone","dispatch","drain","path","switch","ready","toWake","wake","handle","return")
    return dict(channels=[p["first"],p["second"]][:p["count"]],active=p["active"],requestedMs=p["requestedMs"],
                dwell=p["dwell"],minimum=p["minimum"],timeout=p["timeout"],restMs=p["restMs"],
                beforeIssueUs=times[0]-s["submittedUs"],done=host_path(p,p["queuedUs"]),
                wake=host_path(w,w["submitUs"]),durationUs={k:b-a for k,a,b in zip(intervals,times,times[1:])})


def scan_slices(submissions,guards):
    """Use connected scan slices with full protection records. Return occurs at served. The system may see completion earlier."""
    times=[g["atUs"] for g in guards]
    if any(a>b for a,b in zip(times,times[1:])):
        return
    stages=("syncStart","syncEnd","draining","drained","wake","served")
    for n,r in enumerate(submissions):
        start=r["atUs"]
        i=bisect_left(times,start)
        path=guards[i:i+len(stages)]
        if tuple(g["event"] for g in path)!=stages:
            continue
        if any(g["operation"] or g["serial"]!=path[0]["serial"]+j or
               g["session"]!=r["session"] for j,g in enumerate(path)):
            continue
        # On the last slice, notify clears external. Allow zero only at the end of the same protection chain.
        ids=[g["scan"] for g in path]
        if (ids[:4]!=[r["scan"]]*4 or ids[4:] not in ([r["scan"]]*2,[0,0]) or
                not path[1]["state"] or not path[-1]["state"]):
            continue
        drained,wake,served=(g["atUs"] for g in path[-3:])
        if (not start<=drained<=wake<=served or
                (n+1<len(submissions) and served>submissions[n+1]["atUs"])):
            continue
        yield dict(scan=r["scan"],scanOp=r["scanOp"],submittedUs=start,servedUs=served,
                   awayTargetMs=r["awayMs"],toDrainedUs=drained-start,drainedToWakeUs=wake-drained,
                   wakeToServeUs=served-wake,holdUs=served-start)


def visit_rx(record,frames,departures):
    """For one generation, device, RX ring and hardware tick, require the reorder record to fall between dequeue and callback return."""
    if record.get("held") is None or record.get("rxToObserveUs") is None or not record.get("overlap"):
        return
    at=record["rxUs"]+record["rxToObserveUs"]
    candidates=[r for r in frames if r["operation"] in record["overlap"] and
                r["retry"]==record["retry"] and record["startUs"]<=r["takeUs"]<=at<=r["dispatchUs"]]
    if len(candidates)!=1:
        return
    rx=candidates[0]
    pm=departures.get(rx["operation"])
    if not pm or rx["wcid"]!=pm["wcid"] or rx["channel"]!=pm["home"]:
        return
    record["visitRx"]=dict(operation=rx["operation"],takeUs=rx["takeUs"],dispatchUs=rx["dispatchUs"],
                           pm1SubmitUs=pm["submitUs"],pm1FreeUs=pm["freeUs"])


def pair(p,events):
    """Match on measurement ID, sequence, device generation and connection. Report ambiguities and gaps separately."""
    record={name:p[name] for name in ("candidate","capture","boot","run","seq","burst","extra",
                                      "offsetUs","startUs")}
    record.update(kernelUs=p.get("kernelUs"),rttUs=p.get("rttUs"),timeout=bool(p.get("timeout")))
    stages={e["stage"]:e for e in events}
    if len(stages)!=len(events) or len({e["owner"] for e in events})>1:
        return dict(record,state="ambiguous")
    if events:
        record["owner"]=events[0]["owner"]
    if "complete" in stages:
        record["result"]=stages["complete"]["result"]
    missing=[s for s in ("offer","complete","deliver","input") if s not in stages]
    if missing:
        return dict(record,state="incomplete",missing=missing)
    a,c,d,i=(stages[k] for k in ("offer","complete","deliver","input"))
    r=stages.get("reorder")
    rx=r or d
    if not (a["firstUs"] and c["firstUs"] and i["firstUs"] and
            p["startUs"]<=a["firstUs"]<=a["atUs"]<=c["firstUs"]<=c["atUs"] and
            c["firstUs"]<=i["firstUs"]<=d["atUs"]<=i["atUs"] and
            (not r or (r["sn"]==d["sn"] and r["atUs"]<=i["firstUs"]))):
        return dict(record,state="clockOrSequence")
    if not r and (d["expired"] or not d["firstUs"]):
        return dict(record,state="incomplete",missing=["rxEvidence"])
    # TX_FREE can follow RX. RX has its own tick, so subtracting TX_FREE cannot measure peer latency.
    stamp=rx["firstUs"] if rx["source"]!="unknown" else None
    return dict(record,state="paired",
                txWaitUs=a["atUs"]-a["firstUs"],submitUs=c["firstUs"],rxUs=stamp,observedRxUs=rx["atUs"],
                txReturnUs=c["atUs"]-c["firstUs"],source=rx["source"],hwTick=rx["hwTick"],
                sn=rx["sn"],ring=rx["ring"],held=rx.get("held"),expired=d["expired"],
                retry=rx["retry"],moreData=d["moreData"],tid=rx.get("tid"),
                head=rx.get("head"),next=rx.get("next"),
                submitToRxUs=stamp-c["firstUs"] if stamp else None,
                rxToObserveUs=rx["atUs"]-stamp if stamp else None,
                reorderUs=i["firstUs"]-r["atUs"] if r else None,
                inputUs=i["atUs"]-i["firstUs"])


def annotate(record,p,extra,broadcasts,power,visits,scans,beacons,slices):
    """Timing proximity is only a clue. Announcement records show submission attempts. Command success cannot prove AP buffering."""
    if "kernelUs" not in p:
        return
    start,end=p["startUs"],p["kernelUs"]
    if start>end or end-start!=p["rttUs"]:
        raise ValueError("Echo times and durations disagree")
    record["overlap"]=[v["operation"] for v in visits if
                       v["requestedUs"]<end and start<v["restoredUs"]]
    # The scan request remains open. The device may already be serving the home link between slices.
    record["duringScan"]=[number for number,(a,b) in scans.items()
                          if a<end and (b is None or start<b)]
    # Measure occupancy from handoff to resumed infrastructure TX separately from physical time away.
    record["scanOps"]=[v["scanOp"] for v in slices if v["submittedUs"]<end and start<v["servedUs"]]
    if record["scanOps"] and "submitUs" in record:
        record["scanBeforeSubmitUs"]=sum(max(0,min(record["submitUs"],v["servedUs"])-
                                             max(start,v["submittedUs"])) for v in slices)
    # Filter beacons by dequeue time. Compare raw ticks only on the same device. Zero is a valid tick.
    record["beacons"]=[]
    for beacon in beacons:
        if start<=beacon["takeUs"]<=end:
            tick=record.get("hwTick")
            gap=None
            if tick is not None and beacon["hasTick"]:
                gap=(tick-beacon["hwTick"]+2**31)%2**32-2**31
            record["beacons"].append(dict(takeUs=beacon["takeUs"],timSet=beacon["timSet"],
                                           rxMinusBeaconTickUs=gap))
    if extra and not p["extra"]:
        record["extraUs"]=extra["startUs"]-start
        record["afterExtraUs"]=end-extra["startUs"]
        if "kernelUs" in extra:
            record["vsExtraReplyUs"]=end-extra["kernelUs"]
    b=bisect_right(broadcasts,(end,2**32))
    if b and broadcasts[b-1][0]>=start:
        at,ch=broadcasts[b-1]
        record.update(afterBroadcastUs=end-at,broadcastChannel=ch)
    i=bisect_right(power,(start,"z"))
    if i:
        record.update(lastPowerCommand=power[i-1][1],powerChanged=i<len(power) and power[i][0]<=end)


def analyze(directory,probes=()):
    requests={}
    commands=defaultdict(dict)
    limits=defaultdict(dict)
    events=defaultdict(list)
    broadcasts=defaultdict(list)
    beacons=defaultdict(list)
    ap_frames=defaultdict(list)
    power=defaultdict(list)
    scans=defaultdict(dict)
    submissions=defaultdict(list)
    guards=defaultdict(list)
    home={k:{} for k in ("scanPart","homeTx","homeRx")}
    baseline={}
    seen=set()
    gaps=Counter()
    runs=set()
    for line in rows(directory/"timing.jsonl"):
        capture=(line["candidate"],line["capture"])
        # Count new rows only. Later snapshots of the same serial may fill in completion and return times.
        base=baseline.setdefault(capture,line.get("mtStep",{}))
        for field,table in home.items():
            for r in line.get(field,()):
                if r["serial"]>base.get(field+"s",0):
                    table[capture+(r["boot"],r["serial"])]=r
        for k,n in line["unobserved"].items():
            if n and (k in home or k in ("echo","decision","guard","mark","command","slot","rx","tx")):
                gaps[k]+=n
        for g in line.get("guard",[]):
            guards[capture+(g["boot"],)].append(g)
        for rx in line.get("rx",[]):
            if "timSet" in rx:
                beacons[capture+(rx["boot"],)].append(rx)
            if (rx.get("kind")=="apData" and rx["operation"] and rx["hasTick"] and
                    rx["bss"]==0 and rx["addressType"]==1):
                ap_frames[capture+(rx["boot"],rx["ring"],rx["hwTick"])].append(rx)
        for e in line.get("echo",[]):
            events[capture+(line["boots"],e["run"],e["seq"])].append(e)
        for m in line.get("mark",[]):
            if m["stage"]=="broadcast" and not m["operation"] and m["point"]=="mark":
                broadcasts[capture+(m["boot"],)].append((m["atUs"],m["value"]))
            for key in ("stopUs","returnByUs"):
                if key in m:
                    limits[capture+(m["boot"],m["operation"])][key]=m[key]
        for c in line.get("command",[]):
            if c["ok"] and c["kind"] in ("powerOn","powerOff"):
                power[capture+(c["boot"],)].append((c["doneUs"],c["kind"]))
            if c["operation"] and c["kind"] in ("pathBack","switchBack"):
                commands[capture+(c["boot"],c["operation"])][c["serial"]]=c
        # Ignore preexisting visits at baseline. A scan crossing the capture start may still affect the first echo group.
        for e in line.get("decision",[]):
            if e.get("scan"):
                span=scans[capture+(e["boot"],)].setdefault(e["scan"],[0,None])
                if (capture in runs and e["event"]=="scanSubmitted" and
                        e.get("scanOp") and e.get("scanFlags",0)&2):
                    submissions[capture+(e["boot"],)].append(e)
                if e["event"]=="scanQueued":
                    span[0]=e["atUs"]
                if e["event"]=="scanEnd":
                    span[1]=e["atUs"]
            if capture in runs and e["event"]=="request":
                requests[capture+(e["boot"],e["operation"])]=e
        runs.add(capture)
    txs=defaultdict(list)
    parts=defaultdict(list)
    echoes=defaultdict(list)
    denied=defaultdict(list)
    wake_pages=defaultdict(list)
    wakes=[]
    sends=defaultdict(list)
    announcements=defaultdict(list)
    rejected=[]
    for k,r in home["homeTx"].items():
        if "rx2" in r:
            a=r["rx2"]
            wakes.append(dict(r,candidate=k[0],capture=k[1]))
            # RX2 reclamation pauses while PM0 awaits confirmation. Match consecutive page serials within a boot rather than nearby operation times.
            if r["completed"]:
                for offset in range(a["atReceipt"]):
                    page=(a["pagesBefore"]+offset)&0xffffffff
                    wake_pages[k[:3]+(page,)].append((r,offset))
        if r["kind"]=="announcement":
            announcements[k[:3]].append(r)
        elif r["kind"]=="echo":
            sends[k[:3]+(r["run"],r["seq"])].append(r)
        else:
            txs[k[:3]+(r["operation"],)].append(r)
    for k,r in home["scanPart"].items():
        parts[k[:3]+(r["scanOp"],)].append(r)
    for k,r in home["homeRx"].items():
        if r["ring"]==2 and "context" in r:
            matches=[(w,i) for w,i in wake_pages.get(k[:3]+(r["context"]["pagesBefore"],),())
                     if w["takeUs"]<=r["takeUs"] and w["channel"]==r["channel"] and w["wcid"]==r["wcid"]]
            if len(matches)==1:
                w,i=matches[0]
                r=dict(r,wakePage=dict(operation=w["operation"],token=w["token"],status=w["status"],
                                       offset=i,atSubmit=i<w["rx2"]["atSubmit"],
                                       beforeReceipt=i<w["rx2"]["peakBeforeReceipt"],
                                       samePoll=i<w["rx2"]["samePollPeak"],
                                       receiptToTakeUs=r["takeUs"]-w["takeUs"]))
        if r["reject"]:
            rejected.append(dict(r,candidate=k[0],capture=k[1]))
            if r.get("run"):
                denied[k[:3]+(r["run"],r["seq"])].append(r)
        elif r["run"]:
            echoes[k[:3]+(r["run"],r["seq"])].append(r)
    # Later publications may fill in event 43 and PM0 for an existing operation. Use the final revision.
    visits={}
    departures=defaultdict(dict)
    operations=directory/"operations.jsonl"
    for op in rows(operations) if operations.exists() else ():
        k=op["candidate"],op["capture"],op["boot"],op["operation"]
        if k in requests:
            visits[k]=visit(op,requests[k],commands[k].values(),limits[k])
            if visits[k] and k in txs:
                path=wake_path(op,txs[k])
                if path:
                    visits[k]["wake"]=path
            bucket=departures[k[:3]]
            bucket.pop(k[3],None)
            if (visits[k] and len(op["pm1"])==1 and
                    not any(op.get("unobserved",{}).get(s) for s in ("rx","tx"))):
                pm=op["pm1"][0]
                if (pm.get("completed") and pm["hasPair"] and pm["wcid"]==pm["reportedWcid"] and
                        (pm["boot"],pm["operation"])==k[2:] and pm["status"]==0 and
                        requests[k]["atUs"]<=pm["submitUs"]<=pm["freeUs"]<=op["windows"][0]["postedUs"]):
                    bucket[k[3]]=dict(home=op["home"],wcid=pm["wcid"],submitUs=pm["submitUs"],freeUs=pm["freeUs"])
    complete=[dict(v,candidate=k[0],capture=k[1],boot=k[2]) for k,v in visits.items() if v]
    by_boot=defaultdict(list)
    for v in complete:
        by_boot[v["candidate"],v["capture"],v["boot"]].append(v)
    for values in (*broadcasts.values(),*power.values()):
        values.sort()
    slices={k:list(scan_slices(v,guards[k])) for k,v in submissions.items()}
    for epoch,series in slices.items():
        for s in series:
            key=epoch+(s["scanOp"],)
            path=scan_path(s,parts.get(key,()),txs.get(key,()))
            if path:
                s["device"]=path
    packets=[]
    samples=list(probes)
    extras={}
    for p in samples:
        if p["extra"]:
            group=(p["candidate"],p["capture"],p["boot"],p["run"],p["burst"])
            if group in extras:
                raise ValueError("Only one extra echo is allowed per group")
            extras[group]=p
    for p in samples:
        k=tuple(p[name] for name in ("candidate","capture","boot","run","seq"))
        if k in seen:
            raise ValueError("Duplicate measurement ID and echo sequence")
        seen.add(k)
        record=pair(p,events[k])
        epoch=k[:3]
        # A reply may never arrive. On TX use only the unique completion and measured TX_FREE for this echo.
        if k in sends and record.get("result") in ("failed","confirmed"):
            c=next(e for e in events[k] if e["stage"]=="complete")
            matches=[x for x in sends[k] if x["submitUs"]==c["firstUs"] and x["handledUs"]==c["atUs"] and
                     (x["status"]==0)==(record["result"]=="confirmed")]
            if len(matches)==1:
                x=matches[0]
                record["txService"]=dict(host_path(x,x["submitUs"]),triesWritten=x["triesWritten"],
                                         channel=x["channel"],wcid=x["wcid"],reportedWcid=x["reportedWcid"])
                # An echo can be rejected and later succeed on retry. A rejection cannot fill a gap in the delivery chain.
                offered=[e for e in events[k] if e["stage"]=="offer" and
                         p["startUs"]<=e["firstUs"]<=e["atUs"]<=x["submitUs"]]
                if len(offered)==1:
                    lost=[r for r in denied.get(k,()) if x["submitUs"]<=r["takeUs"]
                          and r["channel"]==x["channel"] and r["wcid"]==x["wcid"]]
                    if lost:
                        record["rxRejected"]=lost
        annotate(record,p,extras.get(k[:4]+(p["burst"],)),broadcasts[epoch],power[epoch],
                 by_boot[epoch],scans[epoch],beacons[epoch],slices.get(epoch,()))
        if record.get("hwTick") is not None:
            visit_rx(record,ap_frames.get(epoch+(record["ring"],record["hwTick"]),()),departures[epoch])
        if record["state"]=="paired":
            matches=[r for r in echoes.get(k,()) if all(r[f]==record[f] for f in ("hwTick","sn","ring","retry"))
                     and record["submitUs"]<=r["takeUs"]<=record["observedRxUs"]]
            if len(matches)==1:
                record["rxService"]=host_path(matches[0],record["submitUs"])
                if "wakePage" in matches[0]:
                    record["rxService"]["wakePage"]=matches[0]["wakePage"]
        if "kernelUs" in p and epoch in announcements:
            sent=[x for x in announcements[epoch] if p["startUs"]<=x["submitUs"]<=p["kernelUs"]]
            if sent:
                row=max(sent,key=lambda v:v["submitUs"])
                record.update(afterAnnouncementUs=p["kernelUs"]-row["submitUs"],
                              announcementTakeUs=row["takeUs"] or None,announcementChannel=row["channel"])
        packets.append(record)
    return dict(gaps=gaps,requests=len(requests),complete=len(complete),rejected=rejected,wakeRx2=wakes,
                homeRows={k:len(v) for k,v in home.items()},
                scanSubmitted=sum(map(len,submissions.values())),
                scanSlices=[dict(s,candidate=k[0],capture=k[1],boot=k[2])
                            for k,group in slices.items() for s in group],
                visits=list(summarize_visits(complete)),echoStates=Counter(p["state"] for p in packets),
                timeouts=sum(p["timeout"] for p in packets),
                primaryRttUs=distribution(p["rttUs"] for p in packets if not p["extra"]),
                packets=packets)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path,help="raw directory from one AWDL monitoring session")
    parser.add_argument("--echo",type=Path,action="append",default=[],help="echo log, repeat for each capture batch")
    args=parser.parse_args()
    print(json.dumps(analyze(args.directory,(p for path in args.echo for p in rows(path))),
                     indent=2,ensure_ascii=False))


if __name__=="__main__":
    main()
