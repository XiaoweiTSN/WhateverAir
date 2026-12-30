"""Replay timelines independently. Progress, scans, elections, hardware visits and cache notifications have distinct timebases and meanings."""
import csv
from collections import Counter
from pathlib import Path
from statistics import median
import unittest


DATA = Path(__file__).resolve().parents[1] / "wifi" / "protocols" / 'awdl' / 'replay'


def rows(name):
    with (DATA / (name + '.csv')).open() as src:
        for row in csv.DictReader(src):
            yield {k: v if k == 'event' else int(v) for k, v in row.items()}


class Timeline:
    def __init__(self, events):
        self.progress, self.programs, self.parents, self.roots = [], [], [], []
        self.scans, self.removals, self.warnings, self.cached = [], [], [], []
        self.plans, self.sequences = {}, Counter()
        scan = previous = parent = root = None
        pending = {}
        for r in events:
            t, kind, a, b = (r[k] for k in ('us', 'event', 'a', 'b'))
            if previous is not None and t < previous:
                raise ValueError('clock moved backwards')
            previous = t
            if kind == 'progress':
                self.progress.append(t)
            elif kind == 'program':
                self.programs.append(t)
                if parent is not None and a != parent:
                    self.parents.append(t)
                if root is not None and b != root:
                    self.roots.append(t)
                parent, root = a, b
            elif kind == 'inactive':
                if a in pending:
                    raise ValueError('duplicate peer removal')
                pending[a] = t
            elif kind == 'removed':
                if a not in pending:
                    raise ValueError('unsolicited peer removal')
                self.removals.append((pending.pop(a), t))
            elif kind == 'noAF':
                self.warnings.append((t, b))
            elif kind == 'cached':
                self.cached.append((t, a, b))
            elif kind == 'scan':
                if a not in (0, 1) or bool(a) == (scan is not None):
                    raise ValueError('unmatched scan state')
                if a:
                    scan = t
                else:
                    self.scans.append((scan, t))
                    scan = None
            elif kind == 'plan':
                if a in self.plans or a % 16 or not 0 <= b < 64:
                    raise ValueError('incorrect scheduled slot')
                self.plans[a] = b
            elif kind == 'sequence':
                self.sequences[a, b] += 1
            else:
                raise ValueError(kind)
        if scan is not None or pending:
            raise ValueError('incomplete observation')

    def gaps(self, minimum):
        for left, right in zip(self.progress, self.progress[1:]):
            if right - left >= minimum:
                yield (right-left, [t for t, _ in self.removals if left <= t < right],
                       [t for t, end in self.scans if t < right and end > left],
                       [(q, ok) for t, q, ok in self.cached if left <= t < right])


class HistoricalReplay(unittest.TestCase):
    def test_freeze(self):
        line = Timeline(rows('76949855194c'))
        self.assertEqual((len(line.progress), len(line.removals), len(line.warnings)), (19, 4, 5))
        self.assertTrue(all(0 < end-start < 8000 for start, end in line.removals))
        self.assertEqual([end-start for start, end in line.scans], [822608, 775734])
        # A parent change can retain the root. Repeated writes to the same object also appear in the log.
        self.assertEqual((len(line.programs), len(line.parents), len(line.roots)), (25, 8, 7))
        gaps = list(line.gaps(10_000_000))
        self.assertEqual([(g, len(d), len(s)) for g, d, s, _ in gaps],
                         [(10528372, 1, 0), (14288535, 1, 1), (11992886, 0, 0)])
        self.assertEqual(gaps[1][2][0]-gaps[1][1][0], 4555364)
        self.assertEqual(gaps[2][3], [(47, 46), (5, 1)])

    def test_slow(self):
        line = Timeline(rows('45a73e46d3b5'))
        self.assertEqual((len(line.progress), len(line.programs), line.parents), (129, 33, []))
        self.assertEqual(max(g for g, *_ in line.gaps(0)), 5235271)
        self.assertEqual(sum(line.sequences.values()), 94)
        # Bit i indicates channel 149. Count live updates separately from the latest cache snapshot for this peer.
        ((live, cached), count), = line.sequences.most_common(1)
        self.assertEqual((count, bin(live).count('1'), bin(cached).count('1')), (53, 11, 7))
        self.assertEqual(live ^ cached, sum(1 << i for i in (4, 5, 12, 13)))
        visits = list(rows('45a73e46d3b5-visits'))
        served = {v['slot'] for v in visits if v['channel'] == 149}
        self.assertEqual((len(visits), len(served)), (337, 238))
        self.assertEqual([sum((mask >> i) & 1 for mask in line.plans.values()) for i in range(6)],
                         [99, 99, 99, 85, 85, 85])
        self.assertEqual([sum(s+i in served for s in line.plans) for i in range(6)],
                         [99, 0, 28, 5, 0, 3])
        for left, right in zip(visits, visits[1:]):
            self.assertLess(left['slot'], right['slot'])
            self.assertLess(left['atUs']+left['restored'], right['atUs']+right['submit'])
            self.assertEqual(left['missAfter'], right['missBefore'])
        self.assertEqual(sum(v['restored']-v['end'] > 100_000 for v in visits), 74)
        tails, delayed = ([], []), Counter()
        for v in visits:
            self.assertTrue(0 <= v['submit'] <= v['post'] <= v['end'] <= v['restored'])
            s = v['slot']
            # Use the original grouping from this report. No per-token evidence is available.
            slow = v['restored']-v['submit'] > 100_000
            missed = v['missAfter']-v['missBefore']
            self.assertEqual(slow, missed > 0)
            if v['channel'] == 149:
                tails[bool(s % 16)].append(v['restored']-v['end'])
                if s % 16 < 6:
                    self.assertTrue(line.plans[s-s%16] & (1 << (s%16)))
                if s % 16 == 0:
                    delayed[slow, s+2 in served] += 1
        self.assertEqual(sum(v['missAfter'] > v['missBefore'] for v in visits), 77)
        self.assertEqual([median(t) for t in tails], [222258, 11497])
        sample = next(v for v in visits if v['slot'] == 1392)
        self.assertEqual(sample['restored'] - sample['end'], 222258)
        self.assertEqual(delayed, {(True, False): 70, (False, True): 28, (False, False): 1})

    def test_missing_events_are_not_success(self):
        events = list(rows('76949855194c'))
        for kind in ('removed', 'scan', 'inactive'):
            broken = events.copy()
            del broken[next(i for i, e in enumerate(events) if e['event'] == kind)]
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                Timeline(broken)
        with self.assertRaisesRegex(ValueError, 'clock moved backwards'):
            Timeline(reversed(events))
