"""Replay off-channel visits, infrastructure accounting and announcement clocks on one timeline."""
import argparse
import json
from collections import Counter, OrderedDict
from pathlib import Path
from statistics import median
if __package__:
    from tools.analysis.awdl_clock import ActionTimeline
else:
    from awdl_clock import ActionTimeline


def delta(start,end):
    return end-start if start is not None and end is not None else None


def commands(events):
    # One outstanding MCU request. Sequence numbers wrap and cannot uniquely identify a request.
    rows=[]
    for e in events:
        point=e["point"]
        if point=="mark":
            continue
        if point=="submit" or not rows or (rows[-1]["stage"],rows[-1]["sequence"])!=(e["stage"],e["sequence"]):
            rows.append({k:e[k] for k in ("serial","stage","sequence","wcid","fromCh","toCh")})
        r=rows[-1]
        r[point+"Us"]=e["atUs"]
        if point=="reply":
            r.update(status=e["value"],ring=e["ring"],latencyUs=delta(r.get("submitUs"),e["atUs"]))
    return rows


def boundaries(rx,at):
    if at is None:
        return None
    before=next((v for v in reversed(rx) if v["takeUs"]<at),None)
    after=next((v for v in rx if v["takeUs"]>=at),None)
    return dict(before=before,after=after)


def reuse(events):
    # Only an explicit marker confirms reuse. Legacy records, skipped moves and missing commands are inconclusive.
    return [dict(atUs=e["atUs"],fromCh=e["fromCh"],toCh=e["toCh"],programmedCh=e["value"])
            for e in events if e["stage"]=="reuse" and e["point"]=="mark"]


def describe(key,events,prior,rate):
    boot,operation=key
    mark,tx,rx,slots=([v for _,v in sorted(events[k].items())] for k in ("mark","tx","rx","slot"))
    first=slots[0] if slots else {}
    stage={}
    for m in mark:
        if m["point"]=="mark":
            stage.setdefault(m["stage"],m)
    def when(name):
        return stage.get(name,{}).get("atUs")
    begin=stage.get("begin",{})
    home=begin.get("fromCh")
    target=begin.get("toCh",first.get("channel"))
    closed=when("closed")
    # Report whether RX2 had a ready descriptor when draining stopped after PM0 success. Legacy builds and visits without PM0 have no sample.
    wake_rx2={1:False,2:True}.get(stage.get("closed",{}).get("value"))
    start=first.get("postedUs")  # Keep the original posted..ended interval. Report the actual event 41 callback separately.
    end=slots[-1].get("endedUs") if slots else None
    restored=first.get("restoredUs")
    switch=next((m["atUs"] for m in reversed(mark) if m["stage"]=="switchBack" and m["point"]=="reply"),None)
    pm0=[x for x in tx if x["kind"]=="PM0"]
    pm1=[x for x in tx if x["kind"]=="PM1"]
    # A return may contain several PM0 attempts. Measure from first submission to last completion. Leave gaps unresolved.
    pm0_elapsed=None
    if pm0 and not events["gaps"].get("tx") and all(x["completed"] for x in pm0):
        pm0_elapsed=delta(pm0[0]["submitUs"],pm0[-1]["freeUs"])
    done=[x for x in tx if x["completed"] and x["kind"]=="data"]
    last=max((x for x in tx if x["completed"] and x["kind"] not in ("PM0","PM1")),
             key=lambda x:(x["freeUs"],x["serial"]),default=None)
    # Packet return and callback submission have distinct timestamps. Keep both boundaries because endedUs can precede actual recall.
    windows=[{k:s.get(k) for k in ("serial","index","channel","widthMHz","center","openedUs","gate41Us","call41Us","done41Us",
              "postedUs","endedUs","gate43Us","call43Us","done43Us")} for s in slots]
    rx_window=rx_target=None
    if home and start is not None and end is not None:
        local=Counter(v["channel"] for v in rx if start<=v["takeUs"]<end and v["kind"]=="local")
        rx_window,rx_target=local[home],local[target]
    anchor=stage.get("priorContext",{}).get("value")
    preparation=prior.get((boot,anchor),[])
    switches=[]
    for v in rx:
        # Keep channel tag changes and pre/post-command evidence. Raw frame records remain in timing.jsonl.
        if v["kind"] not in ("local","action","apData","apBeacon"):
            continue
        if not switches or switches[-1]["channel"]!=v["channel"]:
            switches.append({k:v[k] for k in ("serial","channel","takeUs","hwTick","hasTick","kind","stage","point")})
    return dict(boot=boot,operation=operation,home=home,target=target,index=first.get("index"),
                session=first.get("session"),windows=windows,oldCh=begin.get("value"),
                programmedCh=begin.get("detail") or None,priorReuse=reuse(preparation),reuse=reuse(mark),
                hold5AtUs=when("hold5"),hold5RemainingUs=stage.get("hold5",{}).get("value"),
                plan=first.get("plan"),parent=first.get("parent"),demand=first.get("demand"),
                visitUs=delta(first.get("submittedUs"),restored),
                dataFreeUs=[delta(v["submitUs"],v["freeUs"]) for v in done],
                homePrepareUs=first.get("homePrepareUs"),homePreparedUs=first.get("homePreparedUs"),
                priorContext=anchor,priorCommands=commands(preparation),
                beginUs=when("begin"),moveUs=when("move"),endMoveUs=when("endMove"),
                broadcastUs=when("broadcast"),pending=sum(m["stage"]=="pending" for m in mark),
                recallUs=when("recall"),drainUs=when("drain"),emptyUs=when("empty"),
                queueWaitUs=delta(when("drain"),when("empty")),beforeBackUs=when("beforeBack"),
                afterBackUs=when("afterBack"),restoredUs=restored,closedUs=closed,wakeRx2Pending=wake_rx2,
                returnUs=delta(end,restored),openToPostUs=delta(first.get("openedUs"),first.get("postedUs")),
                commands=commands(mark),lastTx=last,txKinds=dict(Counter(v["kind"] for v in tx)),
                miss=sum(x["status"]!=0 for x in done),ack=sum(x["status"]==0 for x in done),
                outstanding=sum(not x["completed"] for x in tx),pm1=pm1,pm0=pm0,
                switchToPm0Us=delta(switch,pm0[0]["submitUs"] if pm0 else None),pm0ElapsedUs=pm0_elapsed,
                rxHomeInWindow=rx_window,rxTargetInWindow=rx_target,rxChannels=switches,rxAtMove=boundaries(rx,when("move")),
                rxAtEndMove=boundaries(rx,when("endMove")),rxAtSwitchBack=boundaries(rx,switch),
                rxCounts=dict(Counter(v["kind"] for v in rx)),monitor=rate,unobserved=events["gaps"].copy())


def text(row):
    def us(value):
        return str(value) if value is not None else "?"
    def power(values):
        return "->".join(f"{us(v['status'])},{us(v['count'])}" for v in values) or "?"
    timings={c["stage"]:c.get("latencyUs") for c in row["commands"]}
    last=row["lastTx"]
    tail=f"{last['kind']} {last['freeUs']-last['submitUs']} us" if last else "?"
    return (f"Visit {row['boot']}/{row['operation']}  {us(row['home'])}->{us(row['target'])} "
            f"slot {us(row['index'])}  open to post {us(row['openToPostUs'])} us  "
            f"prior logical/programmed channel {us(row['oldCh'])}/{us(row['programmedCh'])} "
            f"reuse markers {len(row['priorReuse'])}/{len(row['reuse'])}  "
            f"table move {us(delta(row['moveUs'],row['endMoveUs']))} us  RLM/return reply "
            f"{us(timings.get('rlm'))}/{us(timings.get('switchBack'))} us  "
            f"close to resume {us(row['returnUs'])} us  queue drain {us(row['queueWaitUs'])} us  "
            f"unicast failures/successes {row['miss']}/{row['ack']}  outstanding {row['outstanding']}  last packet {tail}  "
            f"home tags in window {us(row['rxHomeInWindow'])}  PM1/PM0 status,count {power(row['pm1'])}/{power(row['pm0'])}  "
            f"switch reply to PM0 {us(row['switchToPm0Us'])} us  total PM0 wait {us(row.get('pm0ElapsedUs'))} us"
            + ("  overwrite gap" if row["unobserved"] else ""))


def infra_point(entry):
    """Announcement rings and publication generations advance independently. Infrastructure counters update only when the system samples them."""
    point={key:entry.get(key) for key in ("candidate","capture","boots","station","state")}
    m=entry["monitor"]
    point["monitor"]={key:m[key] for key in ("stampUs","available","samples","unavailable","packets",
                      "bytes","submitted","eligible","missing","errors","schedule129")}
    return point


def infra_interval(previous,entry):
    """Compare valid snapshots from one infrastructure connection and monitoring session. Reset the baseline on missed reads, network changes or counter rollback."""
    if not previous or entry.get("state")!="linked" or not entry.get("station"):
        return None
    if any(entry.get(k)!=previous.get(k) for k in ("candidate","capture","boots","station","state")):
        return None
    a,b=previous["monitor"],entry["monitor"]
    if not all(m.get("available") and "eligible" in m for m in (a,b)):
        return None
    if b["samples"]<=a["samples"] or b["stampUs"]<=a["stampUs"] or b["unavailable"]!=a["unavailable"]:
        return None
    result=dict(startUs=a["stampUs"],endUs=b["stampUs"],missing=b["missing"]-a["missing"],
                errors=b["errors"]-a["errors"])
    for key in ("accepted","refused","changes"):
        result[key+"129"]=b["schedule129"][key]-a["schedule129"][key]
    if min(result.values())<0:
        return None
    for source in ("eligible","submitted","system"):
        x,y=(a,b) if source=="system" else (a[source],b[source])
        counts={k:[n-m for m,n in zip(x[k],y[k])] for k in ("packets","bytes")}
        if any(min(v)<0 for v in counts.values()):
            return None
        result[source]=counts
    result["matched"]=(result["eligible"]==result["submitted"]==result["system"] and
                       not result["missing"] and not result["errors"])
    return result


def infra_text(entry,delta):
    m=entry["monitor"]
    if not delta:
        return "Infrastructure data missing or baseline reset, comparison pending" if not m["available"] else "Infrastructure baseline established"
    def totals(key):
        return "/".join(str(v) for v in delta["system"][key])
    note="acceptance, submission and readback agree" if delta["matched"] else (
        f"counter mismatch, accepted {delta['eligible']}, submitted {delta['submitted']}, "
        f"missing {delta['missing']}, errors {delta['errors']}")
    seq=m["schedule129"]
    change=f"  latest sequence {seq['channels']} step {seq['step']}" if delta["changes129"] else ""
    return (f"Infrastructure BE/BK/VI/VO/RX deltas {totals('packets')} packets, {totals('bytes')} bytes, {note}."
            f" SET 129 accepted {delta['accepted129']}, sequence changes {delta['changes129']}, "
            f"rejected {delta['refused129']}. {change}")


class Operations:
    """All three board rings survive shutdown. Replace an old snapshot with a late completion or event 43 for the same serial."""
    def __init__(self,directory=None):
        self.directory=directory
        self.active=OrderedDict()
        self.context=OrderedDict()
        self.rates=OrderedDict()
        self.last=None
        self.run=0
        self.shown_rates=None
        self.infra=None
        self.actions=ActionTimeline()

    def consume(self,entry):
        if "visit" not in entry:
            return []
        stamp=entry["stampUs"]
        marker=(entry["candidate"],entry.get("capture"),stamp,entry["visit"]["marks"],entry["generation"])
        new_capture=self.last is None or marker[:2]!=self.last[:2]
        if self.last and (new_capture or any(a<b for a,b in zip(marker[2:],self.last[2:]))):
            self.active.clear()
            self.context.clear()
            self.rates.clear()
            self.run+=1
        self.last=marker
        # Support legacy standalone check.py. Initial samples have no baseline, so exclude overwrites accumulated before monitoring.
        missing=entry["unobserved"]
        if new_capture and missing.get("slot") is None:
            missing={}
        gaps={k:v for k,v in missing.items() if v and k in ("tx","rx","slot","mark","rate")}
        touched=set()
        for v in entry["monitor"].get("rate",[]):
            self.rates[v["serial"]]=v
        for part in ("mark","tx","rx","slot"):
            for r in entry[part]:
                op=r["operation"]
                boot=r.get("boot",entry["boots"])
                if not op:
                    if part=="mark":
                        if r["stage"]=="context":
                            self.context[(boot,r["serial"])]=[r]
                        elif self.context:
                            prev=next(reversed(self.context.values()))
                            if prev[-1]["boot"]==boot and prev[-1]["stage"] not in ("pending","applied","declined"):
                                prev.append(r)
                    continue
                key=(boot,op)
                if part=="slot":
                    # After recovery an old window may be republished. Keep its original boot rather than attaching it to the current visit.
                    for prev in reversed(self.active):
                        if prev[1]!=op:
                            continue
                        seen=self.active[prev]["slot"].get(r["serial"])
                        if seen and seen.get("atUs")==r.get("atUs"):
                            key=prev
                            break
                if key not in self.active:
                    self.active[key]=dict(slot={},mark={},tx={},rx={},gaps=Counter())
                self.active[key][part][r["serial"]]=r
                touched.add(key)
        output=[]
        for key in sorted(touched):
            events=self.active[key]
            events["gaps"].update(gaps)
            # Use the last rate in the same session before visit end. Leave unknown rates unset.
            first=next(iter(events["slot"].values()),{})
            end=next((v["atUs"] for v in events["mark"].values() if v["stage"]=="closed"),stamp)
            rate=next((r for r in reversed(self.rates.values()) if r["session"]==first.get("session")
                       and r["atUs"]<=end),None)
            row=describe(key,events,self.context,rate)
            row.update(candidate=entry["candidate"],capture=entry.get("capture"),run=self.run,
                       generation=entry["generation"],stampUs=stamp)
            output.append(row)
        # Only 64 slots can change. Keep one extra cycle to merge hardware tails across samples.
        for collection in (self.active,self.context,self.rates):
            while len(collection)>128:
                collection.popitem(last=False)
        return output

    def watch(self,entry):
        rows=self.consume(entry)
        if "stepProbe" in entry:
            step=entry["stepProbe"]
            seq=entry["sequenceProbe"]
            gaps={k:n for k,n in entry["unobserved"].items() if n}
            print(f"Packet trace announcements {seq['count']}, edges {seq['edges']}, returns {step['packets']}, "
                  f"decisions {step['decisions']}, guards {step.get('guards',entry.get('mtStep',{}).get('guards',0))}, gaps this sample {gaps or 'none'}",flush=True)
        monitor=entry["monitor"]
        if "eligible" in monitor:
            point=infra_point(entry)
            if self.infra!=point:
                print(infra_text(point,infra_interval(self.infra,point)),flush=True)
                self.infra=point
        self.actions.consume(entry)
        if monitor.get("afPost") or monitor.get("afRead") or monitor.get("afMaster"):
            print(self.actions.summary(),flush=True)
        rates=tuple(monitor.get(k) for k in ("IfRate","IfTrRate","IfRatMax"))
        if rates!=self.shown_rates:
            self.shown_rates=rates
            label="/".join(str(v) if v is not None else "?" for v in rates)
            print(f"System raw IfRate / IfTrRate / IfRatMax  {label}",flush=True)
        if not rows:
            return
        with (self.directory/"operations.jsonl").open("a") as log:
            for row in rows:
                log.write(json.dumps(row,separators=(",",":"))+"\n")
                if row["home"] or row["pm1"] or row["pm0"]:
                    print(text(row),flush=True)


def slot_groups(rows,first_stamp):
    # Group by logical state before tuning. Require submission and recovery. A move, event 41 or successful unicast is optional.
    groups={}
    excluded=0
    for r in rows:
        if not r["home"] or r["beginUs"] is None or r["beginUs"]<first_stamp[r["run"]]:
            continue
        if (r["visitUs"] is None or r["closedUs"] is None or r["outstanding"] or
                any(r["unobserved"].get(k) for k in ("mark","slot","tx"))):
            excluded+=1
            continue
        key=(r["run"],r["boot"],r["home"],r["oldCh"],r["target"],r["index"])
        groups.setdefault(key,[]).append(r)
    return groups,excluded


def show_slots(rows,first_stamp):
    groups,excluded=slot_groups(rows,first_stamp)
    print(f"Connected visits after baseline {sum(map(len,groups.values()))}, incomplete or missing key rings {excluded}")
    for (run,boot,home,old,target,index),visits in sorted(groups.items()):
        frees=[us for r in visits for us in r["dataFreeUs"]]
        latency=f"{median(frees)/1000:.3f} ms" if frees else "?"
        no41=sum(not any(w["call41Us"] for w in r["windows"]) for r in visits)
        rlm=sum(any(c["stage"]=="rlm" and "submitUs" in c for c in r["commands"]) for r in visits)
        print(f"Run {run}/{boot} home {home} prior {old}->{target} slot {index}  visits {len(visits)} "
              f"reuse {sum(bool(r['reuse']) for r in visits)} RLM {rlm} no event 41 call {no41} "
              f"over 100 ms {sum(r['visitUs']>100000 for r in visits)}  "
              f"unicast {len(frees)} failures {sum(r['miss'] for r in visits)} "
              f"completions >=40 ms {sum(us>=40000 for us in frees)} median {latency}")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("timing",type=Path)
    parser.add_argument("--boot",type=int)
    parser.add_argument("--operation",type=int)
    view=parser.add_mutually_exclusive_group()
    view.add_argument("--by-slot",action="store_true",help="compare connected visits after baseline by prior logical channel, target and slot")
    view.add_argument("--infra",action="store_true",help="check traffic counters and SET 129 over infrastructure Wi-Fi accounting intervals")
    view.add_argument("--clock",action="store_true",help="check RX timestamps by session, peer and announcement fields")
    view.add_argument("--step0",action="store_true",help="summarize announcements, cache state, packet matches and hardware costs")
    parser.add_argument("--jsonl",action="store_true",help="emit final visit states, infrastructure intervals or announcement readbacks, one per line")
    args=parser.parse_args()
    if args.step0:
        if __package__:
            from tools.analysis.awdl_capture import captures
        else:
            from awdl_capture import captures
        if args.operation is not None:
            parser.error("--step0 counts capture runs. Use awdl_capture.py --visits for individual visits")
        seen=False
        with args.timing.open() as log:
            for segment in captures((json.loads(line) for line in log if line.strip()),args.boot):
                print(json.dumps(segment.summary(),ensure_ascii=False,indent=None if args.jsonl else 2))
                seen=True
        if not seen:
            parser.error("No matching packet trace capture")
        return
    if args.by_slot and args.jsonl:
        parser.error("--by-slot groups records and cannot be combined with --jsonl")
    ops=Operations()
    if args.clock:
        if args.operation is not None:
            parser.error("Announcement readback works without an off-channel visit and cannot be filtered by visit ID")
        with args.timing.open() as log:
            for line in log:
                entry=json.loads(line)
                if args.boot is not None and entry["boots"]!=args.boot:
                    continue
                for record in ops.actions.consume(entry):
                    if args.jsonl:
                        print(json.dumps(dict(record,capture=entry.get("capture"),boot=entry["boots"]),
                                         separators=(",",":")))
        if not args.jsonl:
            print(ops.actions.summary(detail=True))
        return
    if args.infra:
        prev=None
        seen=False
        with args.timing.open() as log:
            for line in log:
                entry=json.loads(line)
                if "eligible" not in entry["monitor"] or (args.boot is not None and entry["boots"]!=args.boot):
                    prev=None
                    continue
                seen=True
                point=infra_point(entry)
                if point==prev:
                    continue
                delta=infra_interval(prev,point)
                prev=point
                label=entry["observedMs"]
                print(json.dumps(dict(observedMs=label,station=entry["station"],delta=delta,
                                      schedule129=entry["monitor"]["schedule129"]),separators=(",",":"))
                      if args.jsonl else f"{label}  {infra_text(entry,delta)}")
        if not seen:
            parser.error("No infrastructure records found")
        return
    latest,first_stamp={},{}
    with args.timing.open() as log:
        for line in log:
            entry=json.loads(line)
            if "visit" not in entry:
                continue
            rows=ops.consume(entry)
            first_stamp.setdefault(ops.run,entry["stampUs"])
            for row in rows:
                if args.boot is not None and row["boot"]!=args.boot:
                    continue
                if args.operation is not None and row["operation"]!=args.operation:
                    continue
                latest[row["run"],row["boot"],row["operation"]]=row
    if not latest:
        parser.error("No matching visits")
    if args.by_slot:
        show_slots(latest.values(),first_stamp)
        return
    groups={}
    for key in sorted(latest):
        row=latest[key]
        print(json.dumps(row,separators=(",",":")) if args.jsonl else text(row))
        # Show missing rates and RX counts separately. Group independently by visit boundaries and TX completions.
        if (args.jsonl or not row["home"] or row["outstanding"] or row["closedUs"] is None or
                any(row["unobserved"].get(k) for k in ("mark","slot","tx"))):
            continue
        if row["returnUs"] is not None and row["beginUs"] is not None:
            groups.setdefault((row["home"],row["target"],row["miss"],row["ack"]),[]).append(row["returnUs"])
    for (home,target,miss,ack),durations in sorted(groups.items()):
        print(f"{home}->{target}  unicast failures/successes {miss}/{ack}  visits {len(durations)}  "
              f"median close to resume {median(durations)/1000:.3f} ms")


if __name__=="__main__":
    main()
