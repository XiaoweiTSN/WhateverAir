import json
import unittest

from tools.analysis import awdl_transport


class TransferEvidence(unittest.TestCase):
    def event(self, message, process="kernel", sub="com.apple.xnu.net"):
        return awdl_transport.event(dict(processImagePath="/sbin/" + process, subsystem=sub,
                                       timestamp="2026-12-20 20:47:05.819300+0800", eventMessage=message))

    def test_keep_wired_fallback_separate(self):
        def kernel(kind, iface, sock, counts):
            return self.event(f"udp{kind} [private] interface: {iface} (skipped: 0)\n"
                              f"so_gencnt: {sock} so_state: 0x0102 process: sharingd:596 "
                              f"bytes in/out: {counts} pkts in/out: 1/2 so_error: 0")
        first = kernel(" connect:", "awdl0", 101, "0/0")
        wired = kernel("_connection_summary", "en0", 104, "405182/9193")
        stalled = kernel("_connection_summary", "awdl0", 101, "3600/18336")
        self.assertEqual((first["socket"], first["phase"]), (101, "connect"))
        self.assertEqual((wired["socket"], wired["interface"], wired["rx"]), (104, "en0", 405182))
        self.assertEqual((stalled["socket"], stalled["interface"], stalled["rx"]), (101, "awdl0", 3600))
        self.assertNotIn("private", json.dumps([first, wired, stalled]))
        self.assertIsNone(kernel("_connection_summary", "en0", 104, "truncated"))

    def test_connection_ids_are_not_sockets(self):
        note = self.event("[C17.1.1 private] connect_stall interface: awdl0", "sharingd", "com.apple.network")
        self.assertEqual(note["connection"], "C17.1.1")
        self.assertNotIn("socket", note)
        self.assertEqual(note["interface"], "awdl0")
        self.assertIn("connect_stall", note["signals"])
        self.assertNotIn("private", str(note))
        other = self.event("[C19] quic connected /private/photo.txt", "sharingd", "com.apple.network")
        self.assertNotIn("interface", other)
        self.assertNotIn("private", str(other))
        self.assertIsNone(self.event("udp connect: interface: awdl0 so_gencnt: 9 process: other:45"))
        self.assertIsNone(self.event("[C19] awdl0", "other"))
        self.assertIsNone(self.event("[C19] awdl0", "sharingd", "com.apple.unrelated"))
        self.assertIsNone(awdl_transport.event({}))
