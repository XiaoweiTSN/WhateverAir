"""Check completion markers, upstream inputs and privacy boundaries for captured samples."""
import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.core import upstream, common, reproduce, verify
from tools.analysis import corpus


class Verification(unittest.TestCase):
    def test_clean_export_rejects_changes_outside_build(self):
        with tempfile.TemporaryDirectory(dir=common.BUILD) as temp:
            root = Path(temp)
            src = root / "core/session.rs"
            src.parent.mkdir()
            src.write_bytes(b"test")
            files = {"core/session.rs": reproduce.digest(src)}
            (root / "build").mkdir()
            (root / "build/output").write_bytes(b"ok")
            reproduce.unchanged(root, files)
            extra = root / "extra"
            extra.write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                reproduce.unchanged(root, files)
            extra.unlink()
            src.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                reproduce.unchanged(root, files)
            src.unlink()
            with self.assertRaises(ValueError):
                reproduce.unchanged(root, files)

    def test_reproduction_rejects_missing_or_changed_outputs(self):
        with tempfile.TemporaryDirectory(dir=common.BUILD) as temp:
            first, other = Path(temp) / "first", Path(temp) / "other"
            for root in (first, other):
                for name in reproduce.outputs():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_bytes(name.encode())
            reproduce.compare(first, other, reproduce.outputs())
            target = other / reproduce.outputs()[-1]
            target.write_bytes(b"mismatch")
            with self.assertRaises(ValueError):
                reproduce.compare(first, other, reproduce.outputs())
            target.unlink()
            with self.assertRaises(ValueError):
                reproduce.compare(first, other, reproduce.outputs())

    def test_interrupted_stage_never_reuses_old_success(self):
        steps = {k: (k, lambda: None) for k in verify.checks()}

        def fail():
            raise KeyboardInterrupt()

        with tempfile.TemporaryDirectory(dir=common.BUILD) as root, \
                patch.object(verify, "output", return_value="test"), \
                contextlib.redirect_stdout(io.StringIO()):
            path = Path(root) / "report.json"
            verify.verify(steps, path)
            report = json.loads(path.read_text())
            self.assertEqual(report["result"], "offline_checks_passed")
            self.assertEqual(report["kernel_execution"], "not_attempted")
            self.assertEqual(report["hardware_execution"], "not_attempted")
            steps["corpus"] = ("corpus", fail)
            with self.assertRaises(KeyboardInterrupt):
                verify.verify(steps, path)
            report = json.loads(path.read_text())
            self.assertEqual(report["result"], "failed")
            self.assertEqual(report["stages"]["corpus"]["status"], "failed")
            self.assertNotIn("mediatek/mt76", report["stages"])

    def test_reject_unknown_upstream_or_tampered_cache(self):
        with tempfile.TemporaryDirectory(dir=common.BUILD) as root, \
                patch.object(upstream, "CACHE", Path(root)), \
                patch.object(upstream, "download", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                upstream.read("regdb", "../db.txt")
            bad = upstream.target("regdb", "db.txt")
            bad.parent.mkdir(parents=True)
            bad.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "digest"):
                upstream.read("regdb", "db.txt")

    def test_capture_redaction(self):
        header = bytes.fromhex("d4c3b2a1") + bytes(16) + struct.pack("<I", 127)
        action = b"\xd0" + bytes(23) + bytes.fromhex("7f0017f208") + bytes(11)
        frame = b"\0\0\x04\0" + action + b"\2\7\0" + bytes(7)
        record = header + struct.pack("<4I", 0, 0, len(frame), len(frame)) + frame
        self.assertEqual(list(corpus.capture_lengths(record)), [7])
        samples = bytearray()
        self.assertEqual(list(corpus.capture_lengths(record, samples)), [7])
        self.assertEqual(samples, struct.pack("<H", len(frame)-4) + frame[4:])
        samples.clear()
        with self.assertRaises(ValueError):
            list(corpus.capture_lengths(record[:-1] + b"x", samples))
        self.assertFalse(samples)
        for bad in (record[:-1] + b"x", record[:30], record[:-2], record + b"junk"):
            with self.assertRaises(ValueError):
                list(corpus.capture_lengths(bad))

    def test_fingerprint_covers_manifest_and_reserved_vendor_directories(self):
        with tempfile.TemporaryDirectory(dir=common.BUILD) as temp:
            root = Path(temp)
            initial = verify.fingerprint(root)
            for name in ("upstream/common.json", "upstream/vendors/mediatek/sources.json",
                         "wifi/vendors/intel/.gitkeep", "wifi/targets/realtek/.gitkeep",
                         "bt/vendors/intel/.gitkeep", "tests/wifi/vendors/realtek/.gitkeep",
                         "tools/vendors/realtek/.gitkeep", "upstream/vendors/intel/.gitkeep"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                self.assertNotEqual(initial, verify.fingerprint(root), name)
                path.unlink()
                self.assertEqual(initial, verify.fingerprint(root))
