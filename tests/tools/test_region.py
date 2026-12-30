import unittest
from tools.analysis.region import rules, wide_rules


class TestRegion(unittest.TestCase):
    def test_conservative_intersection(self):
        text = """country AA:
    (2402 - 2482 @ 40), (100 mW)
    (5150 - 5250 @ 80), (23), NO-OUTDOOR, AUTO-BW
    (5250 - 5350 @ 80), (20), DFS
    (5725 - 5850 @ 80), (33), NO-IR
country BB:
    (2402 - 2472 @ 40), (17)
    (2412 - 2432 @ 20), (14), NO-IR
    (5170 - 5230 @ 80), (20), UNKNOWN
"""
        def select(cc, inside):
            return {c: (power, active) for c, power, active, _, _ in rules(text, cc, inside)}
        self.assertEqual(select("AA", True)[36], (34, True))
        self.assertEqual(select("AA", False)[36], (34, False))
        self.assertFalse(select("AA", True)[52][1])
        self.assertFalse(select("AA", True)[161][1])
        self.assertEqual(select("AA", False)[13], (34, True))
        self.assertEqual(select("BB", True)[3], (22, False))
        self.assertEqual(select("BB", True)[1], (28, True))
        self.assertNotIn(12, select("BB", False))
        self.assertNotIn(36, select("BB", False))
        for invalid in ("XX", "..", "", "A1", "us", "AAA"):
            with self.assertRaises(ValueError):
                select(invalid, True)

    def test_wide_indoor_and_exclusions(self):
        text = """country ZZ:
    (2402 - 2482 @ 40), (20)
    (5170 - 5250 @ 80), (23), NO-OUTDOOR, AUTO-BW
    (5250 - 5330 @ 80), (23), DFS, AUTO-BW
    (5735 - 5835 @ 80), (33)
"""
        self.assertEqual(wide_rules(text, "ZZ", True, 20), [])
        wide = wide_rules(text, "ZZ", True, 80)
        self.assertEqual(len(wide), 34)
        self.assertIn((2, 1, 3, 40), wide)
        self.assertIn((2, 13, 11, 40), wide)
        self.assertIn((5, 36, 42, 80), wide)
        self.assertIn((5, 161, 155, 80), wide)
        self.assertIn((5, 161, 159, 40), wide)
        # Exclude DFS channels and standalone channel 165 from wide-channel permissions.
        self.assertFalse(any(p in (52, 56, 60, 64, 165) for _, p, _, _ in wide))
        outdoor = wide_rules(text, "ZZ", False, 80)
        self.assertFalse(any(p in (36, 40, 44, 48) for _, p, _, _ in outdoor))
        self.assertIn((5, 161, 155, 80), outdoor)


class Database(unittest.TestCase):
    def test_all_regions(self):
        import re
        import tempfile
        from pathlib import Path
        from tools.core import common
        from tools.analysis import region
        text = region.upstream.read("regdb", "db.txt").decode()
        codes = sorted(re.findall("^country (..):", text, re.M))
        self.assertEqual(len(codes), 183)
        self.assertEqual(codes[0], "00")
        with tempfile.TemporaryDirectory(dir=common.BUILD) as tmp:
            work = Path(tmp)
            region.database(work)
            common.run("clang++", "-std=c++17", "-Iwifi", "-I.", "-I", work, *common.WARN,
                       "tests/wifi/contract/regdb.cpp", "-o", work / "regdb")
            lines = common.output(work / "regdb", *codes).splitlines()
            self.assertEqual(len(lines), len(codes))
            for code, row in zip(codes, lines):
                fields = row.split()
                expected = [code]
                for values in (*rules(text, code, True), *wide_rules(text, code, True)):
                    expected.extend(str(int(x)) for x in values)
                self.assertEqual(fields, expected, code)
