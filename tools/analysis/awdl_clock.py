"""Cross-check announcement clocks on the host. Pair using synchronization fields and Apple processing time, independently of the RX timestamp under test."""
from collections import Counter, OrderedDict

MASK=0xffffffff


def peer_diff(p):
    """25G332 calculatePeerTimeDiff compares low words in microseconds. Fold the unsigned absolute difference around wrap."""
    end=(p["counter"]+p["presence"]-p["counter"]%p["presence"]) & 65535
    local=(p["start"]-3500+(end-p["number"])*p["period"]*1024) & MASK
    remote=(p["meta"]-p["issued"]+p["transmitted"]+p["down"]*1024) & MASK
    values=abs(local-remote) & 0xfffff
    return values if values<=0x80000 else values-0x100000


def restored(word):
    return int.from_bytes(word.to_bytes(4,"big"),"little")


def agreement(post,value):
    return bool(post["meta"] and post["meta"]==value==(post["receivedUs"] & MASK))


def ratio(a,b):
    return f"{a}/{b}" if b else "missing"


class ActionTimeline:
    """Independent of off-channel visits. Keep recent submissions for asynchronous readback and delayed elections."""
    def __init__(self):
        self.run=None
        self.counts=Counter()
        self.posts=OrderedDict()
        self.errors=Counter()
        self.late={}
        self.last=None

    def candidates(self,r,master):
        for p in reversed(self.posts.values()):
            if (p["session"],p["peer"],p["counter"],p["down"])!=(
                    r["session"],r["peer"],r["number" if master else "counter"],r["down"]):
                continue
            if master:
                if 0<=r["atUs"]-p["atUs"]<=1048576:
                    yield p
            elif (p.get("seen",r["syncUs"])==r["syncUs"] and
                  p["serial"]<=r["after"] and p["beforeSyncUs"]<r["syncUs"] and
                  p["atUs"]<=r["syncUs"]<=r["atUs"]):
                yield p

    def read(self,r):
        c=self.counts
        if not r["flags"]&2:
            c["unavailable"]+=1
            return
        matches=list(self.candidates(r,False))
        if len(matches)!=1:
            c["ambiguous" if matches else "stale"]+=1
            return
        p=matches[0]
        if p.get("seen"):
            c["repeat"]+=1
            return
        p["seen"]=r["syncUs"]
        c["paired"]+=1
        host=restored(r["raw"])
        ok=agreement(p,host)
        c["ok"]+=int(ok)
        c["zero"]+=int(not host)
        expected=None
        if (p["flags"]&1 and p["start"] and p["start"]==r["start"] and p["number"]==r["number"]):
            expected=peer_diff(p)
            c["diffs"]+=1
            c["diffOk"]+=int(expected==r["diff"])
            if ok and expected==r["diff"]:
                # Measure observed offsets only. Crossing a threshold does not establish loss of contact.
                error=abs(r["diff"])
                self.errors[error]+=1
                key=(p["session"],p["peer"])
                if error>=6554:
                    c["over"]+=1
                    self.late.setdefault(key,r["syncUs"])
                elif key in self.late:
                    c["recovered"]+=1
                    c["latestRecoveryUs"]=r["syncUs"]-self.late.pop(key)
        self.last=(p["meta"],r["raw"],host,r["diff"],expected)
        return dict(kind="read",submitted=p,read=r,restored=host,ok=ok,expectedDiff=expected)

    def master(self,r):
        if not r["selected"]:
            return
        c=self.counts
        c["selected"]+=1
        matches=list(self.candidates(r,True))
        if len(matches)!=1:
            c["masterAmbiguous" if matches else "masterMissing"]+=1
            return dict(kind="master",request=r,matches=len(matches))
        p=matches[0]
        c["masters"]+=1
        ok=agreement(p,r["stamp"])
        c["masterOk"]+=int(ok)
        return dict(kind="master",request=r,submitted=p,ok=ok)

    def consume(self,entry):
        m=entry["monitor"]
        if "afPost" not in m:
            return []
        marker=entry["candidate"],entry.get("capture"),entry["boots"]
        if self.run!=marker:
            self.posts.clear()
            self.late.clear()
            self.run=marker
        c=self.counts
        c["snapshots"]+=1
        c["gaps"]+=sum(entry["unobserved"].get(k) or 0 for k in ("afPost","afRead","afMaster"))
        samples={(s["session"],s["peer"],s["serial"]):s for s in entry.get("sample",())}
        for post in m["afPost"]:
            p=dict(post)
            sample=samples.get((p["session"],p["peer"],p["sample"]))
            if sample and sample["atUs"]==p["arrivedUs"] and sample["hasTick"]:
                p["tick"]=sample["tick"]
            self.posts[p["serial"]]=p
            c["posts"]+=1
            c["arrival" if p["source"]==1 else "mapped"]+=1
            c["badWrite"]+=int(p["meta"]!=(p["receivedUs"] & MASK))
            c["zeroWrite"]+=int(not p["meta"])
        rows=[]
        for read in m["afRead"]:
            result=self.read(read)
            if result:
                rows.append(result)
        for request in m["afMaster"]:
            result=self.master(request)
            if result:
                rows.append(result)
        while len(self.posts)>256:
            self.posts.popitem(last=False)
        return rows

    def summary(self,detail=False):
        c=self.counts
        if not c["snapshots"]:
            return "No announcement readback probe. Legacy traces cannot establish the getter value."
        latest=""
        if self.last:
            written,raw,host,diff,expected=self.last
            latest=(f"  Latest write/raw word/decoded {written:#010x}/{raw:#010x}/{host:#010x}"
                    f"  Offset/recomputed {diff}/{expected if expected is not None else '?'} us")
        text=(f"Announcement posts {c['posts']} (calibrated or same clock {c['mapped']}, arrival {c['arrival']})"
              f"  Readback coverage {ratio(c['paired'],c['posts'])}  nonzero matches {ratio(c['ok'],c['paired'])}"
              f"  Offset matches {ratio(c['diffOk'],c['diffs'])}  229 matches {ratio(c['masters'],c['selected'])}"
              f"  229 nonzero matches {ratio(c['masterOk'],c['masters'])}{latest}")
        if detail:
            text+=(f"\nWrites differing from RX low word {c['badWrite']}, zero writes {c['zeroWrite']}, zero readbacks {c['zero']}, "
                   f"unpaired posts {c['posts']-c['paired']}. Missing objects {c['unavailable']}, stale or unmatched {c['stale']}, "
                   f"ambiguous {c['ambiguous']}, ambiguous 229 {c['masterAmbiguous']}, ring overwrites while monitoring {c['gaps']}.")
            total=sum(self.errors.values())
            if total:
                ranks=[(total*n+99)//100 for n in (50,95,99)]
                values=[]
                acc=0
                for number,count in sorted(self.errors.items()):
                    acc+=count
                    while ranks and ranks[0]<=acc:
                        values.append(str(number))
                        ranks.pop(0)
                text+=(f"\nAbsolute offsets in confirmed samples P50/P95/P99 {'/'.join(values)} us, "
                       f"at least 6554 us {c['over']}/{total}, recoveries observed {c['recovered']}.")
                if c["recovered"]:
                    text+=f" Latest recovery interval {c['latestRecoveryUs']} us."
        return text
