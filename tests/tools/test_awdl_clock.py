"""Check the 25G332 RX clock using independently encoded wire offsets."""
import struct
import unittest

from tools.analysis import diagnostics as status
from tools.analysis.awdl_clock import ActionTimeline, peer_diff


def wire():
    # The low word of the event 41 start time is about to wrap when the announcement arrives. The peer clock origin is unknown.
    data=bytearray(13760)
    struct.pack_into("<II",data,0,4,55)
    struct.pack_into("<4I",data,1712,1,2,1,0)
    received=0x100000915
    struct.pack_into("<4Q16I",data,1728,received+600,received,received+500,100,
                     2,7,33,2,149,0x915,64,0xfffffb2d,3,0xaabbccdd,117,16,64,4,16,60)
    start=1728+64*96
    struct.pack_into("<2Q4Ii5I",data,start,received+601,100,2,7,3,0xaabbccdd,89,64,0xfffffb2d,1,64,60)
    # The local start precedes reception by 3560. Offset |65536-3500-3560-61440+101|=2863.
    struct.pack_into("<2Q4Ii5I",data,start+56,received+705,received+680,2,7,3,0x15090000,
                     2863,64,0xfffffb2d,1,64,60)
    struct.pack_into("<Q6I",data,start+96*56,received+780,2,7,0x915,64,60,1)
    return bytes(data)


def entry():
    return dict(candidate="c2",capture=10,boots=1,stampUs=0x100001000,unobserved={},
                monitor=status.monitor_probe(wire()),sample=[])


class TestActionTime(unittest.TestCase):
    def test_wire(self):
        monitor=entry()["monitor"]
        self.assertEqual(monitor["afPost"][0]["receivedUs"],0x100000915)
        self.assertEqual(monitor["afRead"][1]["diff"],2863)
        self.assertEqual(monitor["afMaster"][0]["down"],60)
        for bad in (wire()[:-1],b"\x02"+wire()[1:],bytes(13760)):
            with self.assertRaises(ValueError):
                status.monitor_probe(bad)

    def test_asynchronous(self):
        a=entry()
        t=ActionTimeline()
        m=a["monitor"]
        later=m["afRead"].pop()
        change=m["afMaster"].pop()
        t.consume(a)
        self.assertEqual(t.counts["paired"],0)
        self.assertEqual(t.counts["stale"],1)
        m.update(afPost=[],afRead=[later],afMaster=[change])
        detail=t.consume(a)
        self.assertEqual(detail[0]["restored"],0x915)
        self.assertEqual(detail[0]["expectedDiff"],2863)
        self.assertEqual(t.counts["paired"],1)
        self.assertEqual(t.counts["diffOk"],1)
        self.assertEqual(t.counts["masterOk"],1)
        self.assertEqual(t.counts["ok"],1)

    def test_wrong_endian_and_zero(self):
        for value in (0,0x915):
            a=entry()
            a["monitor"]["afRead"][1]["raw"]=value
            t=ActionTimeline()
            t.consume(a)
            # Match independently of the timestamp under test. Include incorrect readings in the mismatch denominator.
            self.assertEqual((t.counts["paired"],t.counts["ok"]),(1,0))
        a=entry()
        a["monitor"]["afPost"][0]["meta"]=0
        a["monitor"]["afRead"][1]["raw"]=0
        a["monitor"]["afMaster"][0]["stamp"]=0
        t=ActionTimeline()
        t.consume(a)
        self.assertEqual((t.counts["ok"],t.counts["masterOk"]),(0,0))

    def test_ambiguous_or_moved(self):
        a=entry()
        m=a["monitor"]
        m["afPost"].append(dict(m["afPost"][0],serial=2))
        m["afRead"][-1]["after"]=2
        t=ActionTimeline()
        t.consume(a)
        self.assertEqual((t.counts["ambiguous"],t.counts["paired"]),(1,0))
        self.assertEqual(t.counts["masterOk"],0)
        a=entry()
        a["monitor"]["afRead"][-1]["number"]+=4
        a["monitor"]["afMaster"][0]["selected"]=0
        t=ActionTimeline()
        t.consume(a)
        self.assertEqual((t.counts["ok"],t.counts["diffs"],t.counts["selected"]),(1,0,0))

    def test_separate_runs(self):
        a=entry()
        a["monitor"]["afRead"]=[]
        t=ActionTimeline()
        t.consume(a)
        b=entry()
        b["capture"]+=1
        b["monitor"]["afPost"]=[]
        t.consume(b)
        self.assertEqual(t.counts["paired"],0)

    def test_fold(self):
        p=entry()["monitor"]["afPost"][0]
        self.assertEqual(peer_diff(p),2863)
        # Round 65535 up to the next extended window, truncate to 16 bits, then compute the unsigned 32-bit difference.
        for d,expected in ((524288,524288),(524289,-524287)):
            q=dict(p,counter=65535,number=0,start=3500+d,issued=0,transmitted=0,down=0,meta=0)
            self.assertEqual(peer_diff(q),expected)
