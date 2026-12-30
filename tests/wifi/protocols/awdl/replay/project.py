"""Extract shareable inputs from local captures. Compare by default without copying logs or device identifiers."""
import argparse
from collections import defaultdict
import csv
import io
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent / "field"
RANGES = {
    "b": (938, 1074),
    "prime": (718, 2373, 2190, 2191, 2193, 2273),
    "c3": (390, 531, 556, 1588, 1600, 2269),
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def records(path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


def table(names, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    columns = names.split()
    events = {"last41", "next41", "ScanStart", "ScanDone", "inactive", "quiet", "mode", "warning"}
    writer.writerow(columns)
    for row in rows:
        check(len(row) == len(columns), "Column count mismatch")
        for key, value in zip(columns, row):
            check(value in events if key == "event" else type(value) is int, "Only known events and integers can be exported")
        writer.writerow(row)
    return out.getvalue()


def timeline(root, expected=None):
    rows = list(records(root / "timing.jsonl"))
    candidates = {r["candidate"] for r in rows}
    check(len(candidates) == 1 and (expected is None or candidates == {expected}), "Capture candidate mismatch")
    check(len({(r["boots"], r.get("capture")) for r in rows}) == 1, "Mixed boots or capture generations")
    check(all(a["stampUs"] < b["stampUs"] for a,b in zip(rows, rows[1:])), "Sample time moved backwards")
    return rows


def series(rows, key, monitor=False):
    # Use the final slot or token update per generation and serial. Keep missing observations distinct from zeros.
    check(not any(r["unobserved"].get(key) for r in rows[1:]), "Record gap " + key)
    return list({e["serial"]:e for r in rows for e in (r["monitor"] if monitor else r)[key]}.values())


def unique(items):
    one, = items
    return one


def number(x):
    check(type(x) is int, "Expected integers only")
    return str(x)


def values(items):
    return "{" + ",".join(map(number, items)) + "}"


def plan(label, channels):
    check(len(channels) == 16 and set(channels) <= {0, 6, 149, 161}, "Schedule format changed")
    return "constexpr uint8_t " + label + "[16]=" + values(channels) + ";\n"


def flights(rows, run):
    """Export offsets for selected operations only. Leave the programmed channel missing where B did not record it."""
    ids = RANGES[run]
    by_op = {i:defaultdict(list) for i in ids}
    for key in ("slot", "mark", "tx", "rx"):
        for entry in series(rows, key):
            if entry["operation"] in by_op:
                by_op[entry["operation"]][key].append(entry)
    out = []
    for i, data in by_op.items():
        s = unique(data["slot"])
        zero = s["atUs"]
        check(zero > rows[0]["stampUs"], "Visit starts before the first sample")
        marks = {(m["stage"],m["point"]):m for m in data["mark"]}
        begin = marks["begin","mark"]
        check(s["channel"] == begin["toCh"], "Operation spans channels")
        tx = sorted((f for f in data["tx"] if f["kind"] == "data"), key=lambda f:f["submitUs"])
        check(tx and all(f["completed"] and f["hasPair"] for f in tx), "Missing token completion")
        def elapsed(stage):
            if (stage,"submit") not in marks:
                check((stage,"reply") not in marks, "Missing command submission")
                return 0
            return marks[stage,"reply"]["atUs"] - marks[stage,"submit"]["atUs"]
        local = [f["channel"] for f in data["rx"] if f["kind"] == "local" and
                 s["postedUs"] <= f["takeUs"] < s["endedUs"]]
        attrs = [s["index"], s["channel"], begin["value"], begin["detail"] if run != "b" else -1,
                 int(("reuse","mark") in marks), elapsed("rlm"), elapsed("bssRemove"),
                 s["submittedUs"]-zero, s["postedUs"]-zero, marks["drain","mark"]["atUs"]-zero,
                 marks["empty","mark"]["atUs"]-zero, s["restoredUs"]-zero,
                 local.count(s["channel"]), local.count(s["homeChannel"])]
        name = run + "_" + number(i)
        out.append("constexpr Receipt " + name + "Tx[]={\n")
        for f in tx:
            out.append("    " + values([f["submitUs"]-zero,f["freeUs"]-zero,f["status"],f["count"]]) + ",\n")
        out.append("};\nconstexpr auto " + name + "=visit(" + values(attrs) + "," + name + "Tx);\n")
    return "".join(out)


def peer(rows, operation):
    # Bracket TX with two same-generation samples. Never select the expected schedule using outcome fields.
    tx = [f for f in series(rows,"tx") if f["operation"] == operation and f["kind"] == "data"]
    samples = [p for r in rows for p in r["monitor"]["peer"] if p["status"] == 3]
    first, last = min(t["submitUs"] for t in tx), max(t["submitUs"] for t in tx)
    a = max((p for p in samples if p["atUs"] <= first), key=lambda p:p["atUs"])
    b = min((p for p in samples if p["atUs"] >= last), key=lambda p:p["atUs"])
    check(all(a[k] == b[k] for k in ("session","key","system","cached")), "No stable snapshots from the same generation bracket this interval")
    return a


def channels(rows, run):
    out = ""
    for op in {"prime":(2190,), "c3":(531,1600,2269)}.get(run, ()):
        p = peer(rows, op)
        if run == "prime":
            for other in (2191,2193):
                q = peer(rows, other)
                check(all(p[k] == q[k] for k in ("session","key","system","cached")),
                      "The three cross-window samples span multiple peers or a schedule update")
        out += plan(run + "_" + number(op) + "Live", p["system"])
        out += plan(run + "_" + number(op) + "Cached", p["cached"])
    if run == "c3":
        for name,gen in (("dataPlan",305),("scanPlan",306),("idlePlan",337)):
            entry = unique(t for t in rows if t["generation"] == gen)
            schedule = entry["monitor"]["schedule129"]
            check(schedule["step"] == 4, "Window multiplier changed")
            out += plan(name, schedule["channels"])
    return out


def vi_samples(rows):
    return [i for i in range(1,len(rows))
            if rows[i]["monitor"]["packets"][2] > rows[i-1]["monitor"]["packets"][2]]


def scan_trace(root, rows):
    """Use actual 41 events adjacent to the two kernel scan intervals in round one. SET 129 alone cannot establish attendance."""
    origin = rows[0]["stampUs"]
    # Filter cache and threshold logs by VI activity. Align priority and c3 to the first monitor sample.
    meter = rows[0]["monitor"]["stampUs"]
    active = vi_samples(rows)
    start, stop = (rows[i]["monitor"]["stampUs"] - origin for i in (active[0], active[-1]))
    events, checks, transfers = [], [], []
    for event in records(root / "system_log.ndjson"):
        if "finished" in event:
            continue
        at = event["machTimestamp"] // 1000 - origin
        msg = event["eventMessage"]
        # Keep both layers. Connection state, transfer completion and bytes carried are independent observations.
        size = re.search(r"bytes in/out:\s*(\d+)\s*/\s*(\d+)",msg)
        iface = re.search(r"interface: (awdl0|en0)\b",msg)
        if size and iface and max(map(int,size.groups())) >= 1000000:
            process = Path(event["processImagePath"]).name
            if process=="sharingd" or (process=="kernel" and "process: sharingd:" in msg):
                conn = re.search(r"\[C(\d+)",msg)
                transfers.append((at, int(iface[1]=="awdl0"), int(process=="kernel"),
                                  int(conn[1]) if conn else 0, *map(int,size.groups())))
        if 57000000 <= at < 80000000:
            if "setScheduleState[" in msg and "and force:" in msg:
                found = re.search(r"reason:(ScanStart|ScanDone|RptDataPathThres) sc:(Scan \+ Data|Idle|Data) ",msg)
                if found:
                    kind, mode = found.groups()
                    events.append((at, "mode" if kind == "RptDataPathThres" else kind, int(mode=="Data"), 0, 0))
            if "deletePeerFromFWCache" in msg and "reason:Due to Inactivity" in msg:
                events.append((at, "inactive", 0, 0, 0))
            warning = re.search(r"  monitorAWEvents WARNING: Did not get AW start event for \((\d+) ms\)",msg)
            if warning:
                events.append((at, "warning", int(warning[1]), 0, 0))
            low = re.search(r"In AW: Tx:0 Rx:0 Prev Tx:0 Rx:0 time since (\d+) indatamode 1 infraPriority (\d+) cpc (\d+)", msg)
            if low:
                events.append((at, "quiet", *map(int,low.groups())))
        if start <= at <= stop:
            sample_us = at + origin - meter
            allowed = re.search(r"isInfraRealtimePacketThresholdAllowed allowed:(\d+) option:(\d+) threshold:(\d+) noRegistrations:(\d+) cachedPeerCount:(\d+) fastDiscoveryInactive:(\d+)",msg)
            count = re.search(r"checking if realtime upgrade required with inputPackets:(\d+) outputPackets:(\d+) packetThreshold:(\d+)",msg)
            if allowed:
                checks.append([sample_us, *map(int,allowed.groups()), -1, -1])
            if count:
                check(checks and 0 <= sample_us-checks[-1][0] < 1000 and checks[-1][3] == int(count[3]) and
                      checks[-1][-1] == -1, "Cannot pair infrastructure samples")
                checks[-1][-2:] = map(int,count.groups()[:2])
    edges = [at for at,kind,*_ in events if kind in ("ScanStart","ScanDone")]
    check(len(edges) == 4, "Expected two complete scans")
    slots = series(rows,"slot")
    starts = [(v["call41Us"]-origin, v["serial"]) for v in slots if v.get("call41Us")]
    before, left = max(p for p in starts if p[0]<edges[0])
    after, right = min(p for p in starts if p[0]>edges[-1])
    middle = [s for s in slots if left < s["serial"] < right]
    check(len(middle)==right-left-1 and not any(s.get("call41Us") for s in middle), "Intervening slots have missing records or open windows")
    active = [s for s in middle if s["channel"]]
    events += [(before,"last41",0,0,0), (after,"next41",len(middle),len(active),
                                           sum("scan" in s["progress"] for s in active))]
    keys = "cacheAdds cacheDeletes starts rxPosted dataRx dataAck dataMiss".split()
    base = next(t["direct"] for t in rows if t["generation"] == 305)
    counters = [(t["stampUs"]-origin, *(t["direct"][k]-base[k] for k in keys)) for t in rows
                if 305 <= t["generation"] <= 337 or t["generation"] == 527]
    files = {"modes.csv":table("us event x y z",sorted(events)),
             "transport.csv":table("us direct kernel connection rx tx",transfers),
             "counters.csv":table("us " + " ".join(keys),counters),
             "priority.csv":table("us allowed option threshold noRegistrations cached fastInactive rx tx", checks)}
    # Pass only two intervals, the removal sample and end time to C++. The model decides independently whether to remove.
    removed = unique(at for at,kind,*_ in events if kind=="inactive")
    times = [at-before for at in [*edges, removed, after]]
    last_yes = max(x[0] for x in checks if x[1])
    blocked = min(x[0] for x in checks if x[0] > last_yes and not x[1])
    return files, "constexpr ScanTimes scan=" + values(times) + ";\n", blocked


def links(history_path, resume_path):
    """Extract early association state transitions. Retain only observed booleans for topology and address data."""
    leases = []
    for row in records(history_path):
        f, a = row["front"],row["addressProbe"]
        x = [row["board"]["links"],row["traffic"]["addressChanges"],f["dhcpTx"],f["dhcpRx"],
             int(row["twoWayIP"]),int(row["dhcpLease"]),int(row["leaseMatchesAddress"]),
             a["badSource"],a["badSha"],a["badChaddr"]]
        if not leases or leases[-1] != x:
            leases.append(x)
    edges = list(records(resume_path))
    resume = []
    for r in edges:
        f = r["front"]
        obs = [f["sleeps"],f["wakes"],r["board"]["boots"],f["readyPosts"],f["availabilityReceived"],
               f["joins"],f["connects"],f["dhcpRx"]]
        if not resume or resume[-1][1:] != obs:
            resume.append([round((r["stamp"]-edges[0]["stamp"])*1000), *obs])
    return {"address.csv":table("links changes tx rx twoWay lease matches badSource badSha badChaddr",leases),
            "resume.csv":table("ms sleeps wakes boots ready available joins connects rx",resume)}


def swap32(n):
    return int.from_bytes(n.to_bytes(4,"little"),"big")


def stamps(rows, external):
    """Pair by synchronization fields and processing order first. Shift RX values, 229 parameters and raw Apple words independently."""
    baseline = rows[0]["monitor"]
    origin = rows[0]["stampUs"]
    posts, reads, masters = ([v for v in series(rows,k,True) if v["serial"] > baseline[k+"s"]]
                             for k in ("afPost","afRead","afMaster"))
    index = defaultdict(list)
    for p in posts:
        index[p["session"],p["peer"],p["counter"],p["down"]].append(p)
    found = {}
    for r in reads:
        if not r["flags"] & 2:
            continue
        # After the first match, bind each announcement to one system sync. Later announcements may reuse the sequence number.
        matches = [p for p in index[r["session"],r["peer"],r["counter"],r["down"]]
                   if (p["serial"] not in found or found[p["serial"]]["syncUs"] == r["syncUs"]) and
                   p["serial"] <= r["after"] and p["beforeSyncUs"] < r["syncUs"] and
                   p["atUs"] <= r["syncUs"] <= r["atUs"]]
        if len(matches) == 1:
            found.setdefault(matches[0]["serial"], r)
    paired = [(p,found[p["serial"]]) for p in posts if p["serial"] in found]
    same = [(p,r) for p,r in paired if p["start"] and p["flags"] & 1 and
            p["start"] == r["start"] and p["number"] == r["number"]]
    check((len(posts),len(paired),len(same)) == ((7239,7020,5120) if external else (1449,1436,1103)),
          "Initial sample, pairing or same-window count changed")
    check(all(p["source"] == 2 and p["meta"] == p["receivedUs"] & 0xffffffff for p in posts),
          "Announcement clock source or write mismatch")
    check(all(p["meta"] == swap32(r["raw"]) != 0 for p,r in paired), "Raw announcement word mismatch")
    def shift(t):
        return (t-origin) & 0xffffffff
    def emit(p, r, tail):
        return [p["serial"],p["session"],p["peer"],p["channel"],p["atUs"]-origin,p["receivedUs"]-origin,
                p["beforeSyncUs"]-origin,shift(p["meta"]),p["number"],shift(p["start"]),p["flags"],
                (p["issued"]-p["transmitted"]) & 0xffffffff,p["counter"],p["presence"],p["period"],p["down"],
                r["atUs"]-origin,r["syncUs"]-origin,r["flags"],swap32(shift(swap32(r["raw"]))),
                r["diff"],r["number"],shift(r["start"]),r["after"],r["counter"],r["down"], *tail]
    names = ("serial session peer channel postUs receivedUs beforeSyncUs meta number start flags delay "
             "counter presence period down readUs syncUs readFlags raw diff readNumber readStart after "
             "readCounter readDown ")
    out = []
    if external:
        changes = series(rows,"change")
        for m in masters:
            p = unique(p for p in index[m["session"],m["peer"],m["number"],m["down"]]
                       if 0 <= m["atUs"]-p["atUs"] <= 1048576)
            change = unique(v for v in changes if v.get("requestAtUs") == m["atUs"])
            out.append(emit(p,found[p["serial"]],[
                m["serial"],m["atUs"]-origin,m["session"],m["peer"],m["number"],m["down"],
                shift(m["stamp"]),m["selected"],change["atUs"]-origin,change["requestAtUs"]-origin,
                change["requestNumber"],change["requestDown"],change["previous"],change["parent"]]))
        names += ("request requestUs requestSession target requestNumber requestDown stamp selected "
                  "confirmUs confirmedRequestUs confirmedNumber confirmedDown previous parent")
    else:
        openings = {w["openedUs"] & 0xffffffff:w for w in series(rows,"slot") if w.get("call41Us")}
        groups = defaultdict(list)
        for p,r in same:
            w = openings[p["start"]]
            groups[w["channel"]].append(emit(p,r,[w["channel"],w["atUs"]-origin,w["openedUs"]-origin]))
        for ch in (161,149,6):
            group = groups[ch]
            out += [group[0],group[len(group)//2],group[-1]]
        names += "awChannel planUs openUs"
    return table(names,out)


def traffic(rows, blocked=None):
    # For one infrastructure connection, preserve all three sets of counters across idle, uplink, downlink, bidirectional and VI loads.
    initial = rows[0]
    origin = initial["monitor"]["stampUs"]
    check(len({(t["station"],t["state"]) for t in rows}) == 1 and initial["state"]=="linked", "Network changed")
    def counts(source):
        return [n for key in ("packets","bytes") for n in source[key]]
    def snapshot(t):
        m = t["monitor"]
        return [m["stampUs"]-origin, m["samples"], m["available"],m["unavailable"],m["missing"],m["errors"],
                *(m["schedule129"][k] for k in ("accepted","changes","refused")),
                *counts(m["eligible"]),*counts(m["submitted"]),*counts(m)]
    samples = [snapshot(t) for t in rows]
    for a,b in zip(samples,samples[1:]):
        diff = [y-x for x,y in zip(a,b)]
        check(b[2] and a[2] and diff[0]>0 and diff[1]>0 and not any(diff[3:6]) and
              min(diff[9:]) >= 0 and diff[9:19] == diff[19:29] == diff[29:], "Invalid accounting interval")
    chosen = {0,1,len(rows)-1}
    if blocked is None:
        chosen.update((22,23,39,40,49,50))
    else:
        active = vi_samples(rows)
        for i in (active[0],active[-1],next(i for i,t in enumerate(samples) if t[0] >= blocked)):
            chosen.update((i-1,i,i+1))
    keys = "us samples available unavailable missing errors accepted changes refused "
    keys += " ".join(side + unit + ac for side in ("input","sent","apple")
                     for unit in ("Packets","Bytes") for ac in ("BE","BK","VI","VO","RX"))
    return table(keys,[samples[i] for i in sorted(chosen)])


def resolve_entry(base, spec):
    if isinstance(spec, str):
        return (base / spec).resolve(), None
    return (base / spec["path"]).resolve(), spec.get("candidate")


def project(manifest_path):
    base = manifest_path.resolve().parent
    spec = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = links((base / spec["history"]).resolve(), (base / spec["resume"]).resolve())
    inputs = "// Extracted by tests/wifi/protocols/awdl/replay/project.py. Times are in µs from each scheduled slot start.\n"
    for run in RANGES:
        root, candidate = resolve_entry(base, spec["runs"][run])
        rows = timeline(root, candidate)
        inputs += "\n" + channels(rows,run) + flights(rows,run)
        if run == "b":
            idle, idle_candidate = resolve_entry(base, spec["idle"])
            control = timeline(idle, idle_candidate if idle_candidate is not None else candidate)
            device = list(records(idle / "events.jsonl"))
            # Compare endpoints of independent captures over the entire interval. Per-packet alignment is unavailable.
            files["c0.csv"] = table("tx rx BE BK VI VO input rate transfer maximum", (
                (device[i]["board"]["send"], device[i]["board"]["receive"], *m["packets"],
                 m["IfRate"],m["IfTrRate"],m["IfRatMax"]) for i in (0,-1)
                for m in (control[i]["monitor"],)))
        if run == "c3":
            trace,edges,blocked = scan_trace(root,rows)
            files.update(trace)
            inputs += edges
            files["masters.csv"] = stamps(rows,True)
            files["c3.csv"] = traffic(rows,blocked)
    files["air.inc"] = inputs
    for key in ("c1", "c2"):
        root, candidate = resolve_entry(base, spec[key])
        rows = timeline(root, candidate)
        files[key+".csv"] = traffic(rows) if key=="c1" else stamps(rows,False)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest",type=Path,help="JSON manifest mapping local capture directories for fixture extraction")
    parser.add_argument("--write", action="store_true",help="Rebuild only the sanitized fixtures under tests in this tree")
    args = parser.parse_args()
    files = project(args.manifest)
    if args.write:
        HERE.mkdir(exist_ok=True)
    for name, content in files.items():
        path = HERE/name
        if args.write:
            path.write_text(content,encoding="utf-8")
        check(path.read_text(encoding="utf-8") == content, "Capture projection changed " + name)
    print("Sanitized fixtures match the local captures:",len(files),"files")


if __name__ == "__main__":
    main()
