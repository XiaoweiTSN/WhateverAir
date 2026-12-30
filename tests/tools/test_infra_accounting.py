"""25G332 samples trace infrastructure traffic from driver acceptance through primary interface submission to monitor readback."""
import struct
import unittest

from tools.analysis import diagnostics as status
from tools.analysis.awdl_timeline import infra_interval


def snapshot(n, *, lost=False):
    # Use fixed wire offsets and retain all 16 rate slots in the visit layout.
    data=bytearray(2000)
    struct.pack_into("<8I",data,0,3,n,100*n,1,1,n,0,0)
    struct.pack_into("<4QII",data,1072+40*(n-1),2**32+100*n,0,0,0,1,2)
    packets=[2**32+9*n,2*n,n,0,4*n]
    sizes=[v*1000 for v in packets]
    struct.pack_into("<5Q",data,32,*packets)
    struct.pack_into("<5Q",data,1712,*sizes)
    struct.pack_into("<10Q",data,1752,*packets,*sizes)
    struct.pack_into("<10Q",data,1832,*packets,*sizes)
    if lost:
        struct.pack_into("<Q",data,1712+8,sizes[1]-60)
    struct.pack_into("<4QII",data,1928,2**32+98*n,3*n,n,1,4,4)
    data[1968:1972]=bytes((149,161,0,6))
    return data


def entry(n,**opts):
    return dict(candidate="x",capture=9,boots=1,station=22,state="linked",
                monitor=status.monitor_probe(bytes(snapshot(n,**opts))))


class Accounting(unittest.TestCase):
    def test_read(self):
        m=entry(2)["monitor"]
        self.assertEqual(m["packets"][0],2**32+18)
        self.assertEqual(m["bytes"][0],1000*(2**32+18))
        self.assertEqual(m["schedule129"]["channels"],[149,161,0,6])
        self.assertEqual(m["schedule129"]["accepted"],6)
        for loc,value in ((0,2),(16,0),(1960,33),(1999,6),(1964,0)):
            invalid=snapshot(1)
            invalid[loc]=value
            with self.assertRaises(ValueError):
                status.monitor_probe(bytes(invalid))

    def test_delta(self):
        before=entry(1)
        self.assertIsNone(infra_interval(None,before))
        after=entry(2)
        d=infra_interval(before,after)
        self.assertTrue(d["matched"])
        self.assertEqual(d["system"]["packets"],[9,2,1,0,4])
        self.assertEqual(d["submitted"]["bytes"],[9000,2000,1000,0,4000])
        self.assertEqual((d["accepted129"],d["changes129"]),(3,0))
        self.assertFalse(infra_interval(before,entry(2,lost=True))["matched"])
        for group in ("eligible","submitted"):
            bad=entry(2)
            bad["monitor"][group]["packets"][2]+=1
            self.assertFalse(infra_interval(before,bad)["matched"])

    def test_reset(self):
        a=entry(1)
        for key,value in (("station",23),("boots",2),("capture",7),("state","idle")):
            self.assertIsNone(infra_interval(a,dict(entry(2),**{key:value})))
        for key,value in (("available",0),("unavailable",1),("stampUs",0),("samples",1),
                          ("packets",[1]*5)):
            b=entry(2)
            b["monitor"][key]=value
            self.assertIsNone(infra_interval(a,b))
