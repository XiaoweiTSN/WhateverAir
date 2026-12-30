"""25G332 field samples. Historical values constrain only the captured evidence, leaving new scheduler behavior open."""
from collections import Counter
import csv
from pathlib import Path
import unittest

from tools.analysis.awdl_clock import ActionTimeline
from tools.analysis.awdl_timeline import infra_interval


DATA = Path(__file__).resolve().parents[1] / "wifi" / "protocols" / "awdl" / "replay" / "field"


def load(name):
    with (DATA / (name+".csv")).open(encoding="utf-8") as f:
        return [{k: v if k=="event" else int(v) for k,v in row.items()} for row in csv.DictReader(f)]


def subset(row, names):
    return {k:row[k] for k in names.split()}


def meter(row):
    def counters(side):
        return {unit.lower():[row[side+unit+ac] for ac in ("BE","BK","VI","VO","RX")]
                for unit in ("Packets","Bytes")}
    monitor = dict(subset(row,"available unavailable samples missing errors"), stampUs=row["us"],
                   schedule129=subset(row,"accepted changes refused"), eligible=counters("input"),
                   submitted=counters("sent"), **counters("apple"))
    return dict(state="linked",station=1,monitor=monitor)


def playback(rows):
    # Order by actual submission, readback and request time. Never pick an announcement using the value under test in request 229.
    events = []
    for r in rows:
        p = subset(r,"serial session peer channel receivedUs beforeSyncUs meta number start flags counter presence period down")
        p.update(atUs=r["postUs"],issued=r["delay"],transmitted=0,source=2,sample=0)
        read = subset(r,"session peer syncUs raw diff after")
        read.update(atUs=r["readUs"],flags=r["readFlags"],counter=r["readCounter"],down=r["readDown"],
                    number=r["readNumber"],start=r["readStart"])
        events.extend([(p["atUs"],"afPost",p),(read["atUs"],"afRead",read)])
        if "request" in r:
            m = subset(r,"stamp selected")
            m.update(atUs=r["requestUs"],session=r["requestSession"],peer=r["target"],number=r["requestNumber"],
                     down=r["requestDown"])
            events.append((m["atUs"],"afMaster",m))
    clock = ActionTimeline()
    for _,kind,value in sorted(events,key=lambda e:e[0]):
        m = dict(afPost=[],afRead=[],afMaster=[])
        m[kind].append(value)
        clock.consume(dict(boots=1,candidate="field",unobserved={},monitor=m))
    return clock.counts


def selected(row):
    return (row["selected"] and row["requestUs"] <= row["confirmUs"] and
            row["requestUs"] == row["confirmedRequestUs"] and row["target"] == row["parent"] and
            row["requestNumber"] == row["confirmedNumber"] and row["requestDown"] == row["confirmedDown"])


def scans(events):
    pending = None
    spans = []
    for e in events:
        if e["event"] == "ScanStart":
            if pending is not None:
                raise ValueError("overlapping scans")
            pending = e["us"]
        elif e["event"] == "ScanDone":
            if pending is None or e["us"] <= pending:
                raise ValueError("unmatched scan completion")
            spans.append((pending,e["us"]))
            pending = None
    if pending is not None:
        raise ValueError("missing scan completion")
    return spans


class FieldEvidence(unittest.TestCase):
    def test_link_and_wake(self):
        addr = load("address")
        # Earlier bidirectional activity and DHCP reception on a new link cannot establish that a new lease was published.
        second = [r for r in addr if r["links"]==2]
        self.assertTrue(all(r["twoWay"] for r in second))
        self.assertTrue(any(r["rx"] and not r["lease"] for r in second))
        self.assertTrue(any(r["matches"] and r["lease"] for r in second))
        self.assertFalse(any(r["badSource"] or r["badSha"] or r["badChaddr"] for r in addr))
        self.assertEqual((addr[-1]["changes"],addr[-1]["matches"]),(4,1))
        edges = load("resume")
        keys = ("sleeps","wakes","boots","ready","available","joins","connects","rx")
        increases = [tuple(k for k in keys if b[k]>a[k]) for a,b in zip(edges,edges[1:])]
        self.assertEqual(increases,[("sleeps","available"),("wakes","boots","ready","available"),
                                    ("joins",),("connects",),("rx",)])
        self.assertEqual(edges[-2]["rx"],0)
        self.assertTrue(all(a["ms"] < b["ms"] for a,b in zip(edges,edges[1:])))

    def test_accounting_and_priority(self):
        before,after = load("c0")
        self.assertTrue(after["tx"]>before["tx"] and after["rx"]>before["rx"])
        self.assertEqual([after[k] for k in "BE BK VI VO input".split()],[0]*5)
        self.assertEqual([after[k] for k in "rate transfer maximum".split()],[229,390,240])
        for run,packets in (("c1",[645178,8,8,23,569551]),("c3",[4821,3,4800,520,11482])):
            samples = list(map(meter,load(run)))
            deltas = [infra_interval(a,b) for a,b in zip(samples,samples[1:])]
            self.assertTrue(all(x and x["matched"] for x in deltas))
            total = infra_interval(samples[0],samples[-1])
            self.assertEqual(total["system"]["packets"],packets)
        self.assertEqual(total["system"]["bytes"],[5962854,222,5961600,318965,12583722])
        self.assertEqual([total[k+"129"] for k in ("accepted","changes","refused")],[121,44,0])
        r = load("priority")
        self.assertEqual(Counter((x["cached"],x["allowed"]) for x in r),{(0,1):47,(1,0):69})
        # Packet counts are unavailable with monitoring disabled. A value of -1 means unknown traffic.
        self.assertTrue(all(x["rx"]==x["tx"]==-1 for x in r if not x["allowed"]))
        self.assertEqual(sum(min(x["rx"],x["tx"])>x["threshold"] for x in r),46)
        self.assertTrue(all(not x["allowed"] for x in r[-66:]) and r[-67]["allowed"])
        # Use threshold timestamps to select complete samples inside the disabled interval and exclude samples crossing its boundaries.
        last_yes = max(x["us"] for x in r if x["allowed"])
        blocked = min(x["us"] for x in r if x["us"] > last_yes)
        during = [d for d in deltas if blocked <= d["startUs"] < d["endUs"] <= r[-1]["us"]]
        self.assertTrue(during and all(d["system"]["packets"][2] > 0 for d in during))

    def test_accounting_rejects_missing_double_and_wrong_ac(self):
        a,b = load("c3")[3:5]
        for key in ("sentPacketsVI","appleBytesBE"):
            for n in (a[key],b[key]+b[key]-a[key]):
                self.assertNotEqual(n,b[key])
                self.assertFalse(infra_interval(meter(a),meter({**b,key:n}))["matched"])
        bad = dict(b,applePacketsVI=b["applePacketsVI"]-1,applePacketsBE=b["applePacketsBE"]+1)
        self.assertFalse(infra_interval(meter(a),meter(bad))["matched"])
        self.assertIsNone(infra_interval(meter(a),dict(meter(b),station=2)))

    def test_last_open_and_actual_channel(self):
        rows = load("c2")
        c = playback(rows)
        self.assertEqual([c[k] for k in ("paired","ok","diffs","diffOk")],[9]*4)
        self.assertTrue(all(r["openUs"]==r["start"] and r["openUs"]>r["planUs"] for r in rows))
        self.assertEqual(sum(r["channel"]!=r["awChannel"] for r in rows),5)
        # Replacing observed openings with scheduled times at both ends must still disagree with the Apple offset.
        early = [dict(r,start=r["planUs"],readStart=r["planUs"]) for r in rows]
        self.assertEqual(playback(early)["diffOk"],0)

    def test_getter_229_and_134(self):
        rows = load("masters")
        counts = playback(rows)
        self.assertEqual([r["request"] for r in rows],list(range(3,45)))
        self.assertEqual(Counter(r["channel"] for r in rows),{149:33,161:7,6:2})
        self.assertEqual([counts[k] for k in ("mapped","paired","ok","masters","masterOk")],[42]*5)
        self.assertEqual((counts["diffs"],counts["diffOk"]),(38,38))
        self.assertTrue(all(selected(r) for r in rows))
        self.assertEqual(sum(r["previous"]!=r["parent"] for r in rows),3)

    def test_clocks_fail_independently(self):
        row = load("masters")[0]
        for key,wrong,metric in (("raw",row["meta"],"ok"),("stamp",row["raw"],"masterOk"),
                                 ("meta",0,"ok"),("receivedUs",row["receivedUs"]+1,"masterOk"),
                                 ("target",row["target"]+1,"masters"),("readDown",row["down"]+1,"paired")):
            self.assertEqual(playback([{**row,key:wrong}])[metric],0,key)
        self.assertEqual(playback([row,dict(row,serial=row["serial"]+1)])["masterAmbiguous"],2)
        self.assertFalse(selected(dict(row,confirmedRequestUs=row["requestUs"]-1)))
        self.assertFalse(selected(dict(row,confirmUs=row["requestUs"]-1)))

    def test_scan_recovery_then_low_activity(self):
        events = load("modes")
        (a,b),(c,d) = scans(events)
        last41, = [e["us"] for e in events if e["event"]=="last41"]
        resumed, = [e for e in events if e["event"]=="next41"]
        self.assertEqual((resumed["us"]-last41,resumed["x"],resumed["y"],resumed["z"]),(6016269,93,59,55))
        removed, = [e["us"] for e in events if e["event"]=="inactive"]
        self.assertTrue(last41<a<b<c<removed<d<resumed["us"])
        self.assertEqual(c-b,3633)
        self.assertEqual([e["x"] for e in events if e["event"]=="warning"],[1558,2557,3557,4558,5557])
        low = [e for e in events if e["event"]=="quiet" and not e["y"] and e["z"]==1]
        self.assertEqual([e["x"] for e in low],[1553,1573])
        self.assertEqual([e["x"] for e in events if e["us"]>low[0]["us"] and e["event"]=="mode"],[0,1,0])
        counts = load("counters")
        recovered = [r for r in counts if r["us"]>resumed["us"] and r["cacheAdds"]==1]
        start = recovered[0]
        last_data = max(e["us"] for e in events
                        if e["event"]=="mode" and e["x"] and e["us"]<low[0]["us"])
        active = next(r for r in recovered if r["us"]>=last_data)
        self.assertEqual((active["dataRx"]-start["dataRx"],active["dataAck"]-start["dataAck"]),(650,315))
        self.assertLess(active["us"],low[0]["us"])
        self.assertEqual([recovered[-1][k]-recovered[-2][k] for k in ("cacheDeletes","starts","rxPosted","dataRx","dataAck")],
                         [0,721,1913,140,91])
        for i,e in enumerate(events):
            if e["event"] in ("ScanDone","ScanStart"):
                with self.assertRaises(ValueError):
                    scans(events[:i]+events[i+1:])

    def test_layers_are_not_transfers(self):
        connections = load("transport")
        app = {x["connection"]:(x["rx"],x["tx"]) for x in connections if not x["kernel"]}
        kernel = [(x["rx"],x["tx"]) for x in connections if x["kernel"]]
        self.assertTrue(all(r["direct"] for r in connections))
        self.assertEqual([app[i] for i in (4,5)],[(5445937,98458)]*2)
        self.assertEqual([app[i] for i in (6,8,9)],[(85040,4785985)]*3)
        self.assertEqual(app[13],(10231923,136712))
        self.assertEqual((app[4][0],app[7][0]),(kernel[0][0],kernel[1][0]))
        self.assertEqual([kernel[0][1]-app[4][1],kernel[1][1]-app[7][1]],[29,27559])
