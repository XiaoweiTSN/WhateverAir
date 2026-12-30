"""Combine independently recorded infrastructure and clock layouts and check that both consumers work together."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from tools.analysis import diagnostics, awdl_timeline
from tools.analysis.awdl_clock import ActionTimeline
from tools.analysis.awdl_timeline import infra_interval, infra_point
if __package__:
    from .test_awdl_visits import observation, reuse_sample
    from .test_infra_accounting import snapshot
    from .test_awdl_clock import wire
else:
    from test_awdl_visits import observation, reuse_sample
    from test_infra_accounting import snapshot
    from test_awdl_clock import wire


def joint(n, *, lost=False, wrong_clock=False):
    data=snapshot(n,lost=lost)
    data[0]=5
    data.extend(wire()[1712:])
    if wrong_clock:
        struct.pack_into("<I",data,2016+64*96+56+28,0x915)
    return data


class Combined(unittest.TestCase):
    def test_independent(self):
        def row(data):
            return dict(candidate="c3",capture=12,boots=1,state="linked",station=8,
                        monitor=diagnostics.monitor_probe(bytes(data)),unobserved={})
        for lost,wrong in ((False,False),(True,False),(False,True)):
            entry=row(joint(2,lost=lost,wrong_clock=wrong))
            t=ActionTimeline()
            t.consume(entry)
            self.assertEqual((t.counts["paired"],t.counts["ok"],t.counts["masterOk"]),(1,int(not wrong),1))
            delta=infra_interval(row(joint(1)),entry)
            self.assertEqual(delta["matched"],not lost)
            self.assertEqual(delta["accepted129"],3)
            self.assertEqual(entry["monitor"]["schedule129"]["channels"],[149,161,0,6])

    def test_separate_cadence(self):
        m=diagnostics.monitor_probe(bytes(joint(1)))
        point=infra_point(dict(monitor=m,station=8))
        t=ActionTimeline()
        entry=dict(candidate="c3",boots=1,monitor=m,station=8,unobserved={})
        late=m["afRead"].pop()
        t.consume(entry)
        m.update(afPost=[],afRead=[late],afMaster=[],generation=2)
        t.consume(entry)
        self.assertEqual(t.counts["ok"],1)
        self.assertEqual(point,infra_point(dict(monitor=m,station=8)))
        self.assertNotEqual(point,infra_point(dict(monitor=m,station=9)))

    def test_both_boundaries(self):
        for pos,value in ((0,3),(0,4),(1999,1),(2016+32+4*4,0)):
            data=joint(1)
            data[pos]=value
            with self.assertRaises(ValueError):
                diagnostics.monitor_probe(bytes(data))
        for data in (joint(1)[:2000],joint(1)[:-1],joint(1)+bytes(4)):
            with self.assertRaises(ValueError):
                diagnostics.monitor_probe(bytes(data))

    def test_combined_replay(self):
        # Pass two independently encoded properties through one sampler. The first sample sets the baseline and the second includes reuse, accounting and a master change.
        journal=diagnostics.TimingJournal()
        visits=reuse_sample()
        blank=bytearray(len(visits))
        struct.pack_into("<2I",blank,0,1,1)
        before=observation(blank,1)
        before["clockProbe"].update(slots=0,slot=[],stampUs=2**32-100)
        struct.pack_into("<I",visits,8,11)
        struct.pack_into("<QQII8B",visits,32+10*32,2**32+80,1598,2,0,10,0,161,149,0,0,0,0)
        after=observation(visits)
        after["clockProbe"]["stampUs"]=2**32+5000
        initial=joint(1)
        initial[2000:]=bytes(len(initial)-2000)
        struct.pack_into("<Q",initial,8,2**32-150)
        struct.pack_into("<Q",initial,1072,2**32-150)
        struct.pack_into("<Q",initial,1928,2**32-155)
        entries=[]
        for state,monitor in ((before,initial),(after,joint(2))):
            state.update(front=dict(session=8),monitorProbe=diagnostics.monitor_probe(bytes(monitor)))
            entries.append(journal.sample(state))

        with TemporaryDirectory() as folder:
            path=Path(folder)/"timing.jsonl"
            path.write_text("".join(json.dumps(e)+"\n" for e in entries))
            def replay(*args):
                with patch.object(sys,"argv",["awdl_timeline.py",str(path),*args]),redirect_stdout(StringIO()) as out:
                    awdl_timeline.main()
                    return out.getvalue()
            self.assertIn("reuse 1 RLM 0",replay("--by-slot"))
            visit=json.loads(replay("--jsonl"))
            self.assertEqual((visit["oldCh"],visit["programmedCh"],len(visit["reuse"])),(161,149,1))
            first,last=map(json.loads,replay("--infra","--jsonl").splitlines())
            self.assertIsNone(first["delta"])
            self.assertTrue(last["delta"]["matched"])
            self.assertEqual(last["delta"]["accepted129"],3)
            read,master=map(json.loads,replay("--clock","--jsonl").splitlines())
            self.assertEqual((read["kind"],read["ok"],read["expectedDiff"]),("read",True,2863))
            self.assertEqual((master["kind"],master["ok"]),("master",True))
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as stop:
                replay("--by-slot","--jsonl")
            self.assertEqual(stop.exception.code,2)
