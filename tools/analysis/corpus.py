"""Replay pinned sanitized announcements in memory. Keep only service record lengths and types."""
import json
import struct
from collections import Counter

from tools.core import upstream
from tools.core.common import BUILD, SAN, WARN, output, require, run

def capture_lengths(data, frames=None, packets=None):
    """Read only pinned little-endian radiotap PCAPs. Never write nonzero service contents to fixtures."""
    require(data[:4] == b"\xd4\xc3\xb2\xa1" and data[20:24] == struct.pack("<I", 127),
            "Capture format differs from baseline")
    pos = 24
    while pos < len(data):
        require(pos + 16 <= len(data), "Truncated capture record header")
        size, original = struct.unpack_from("<II", data, pos + 8)
        pos += 16
        require(4 <= size == original and pos + size <= len(data), "Truncated capture")
        radio, = struct.unpack_from("<H", data, pos + 2)
        require(4 <= radio <= size, "Incomplete radiotap header")
        frame = data[pos + radio:pos + size]
        pos += size
        if (packets is not None and frame[:1] in (b"\x08", b"\x88") and
                frame[16:22] == bytes.fromhex("002500ff9473")):
            require(80 <= len(frame) <= 1550, "Invalid direct data length")
            packets.extend(struct.pack("<H", len(frame)))
            packets.extend(frame)
        if frame[:1] != b"\xd0" or frame[24:29] != bytes.fromhex("7f0017f208"):
            continue
        require(len(frame) >= 40, "Incomplete fixed AWDL header")
        i = 40
        while i + 3 <= len(frame):
            tag, n = struct.unpack_from("<BH", frame, i)
            i += 3
            require(i + n <= len(frame), "Incomplete TLV")
            if tag == 2:
                require(not any(frame[i:i+n]) and 7 <= n < 512, "Unexpected service sample")
                yield n
            i += n
        require(not any(frame[i:]), "Nonzero TLV tail")
        if frames is not None:
            require(len(frame) <= 2304, "Announcement exceeds length limit")
            frames.extend(struct.pack("<H", len(frame)))
            frames.extend(frame)


def fixtures(directory, receivers):
    from tools.analysis.replay import compile_runner

    fixtures = []
    for kind, tag in (("ptr", 12), ("srv", 33), ("txt", 16)):
        original = upstream.read("parser", f"test_bins/service_response_tlv_{kind}.bin")
        require(len(original) >= 5, f"Truncated {kind} record")
        typ, length, owner = struct.unpack_from("<BHH", original)
        body = original[3:]
        require(typ == 2 and length == len(body) and 1 <= owner <= length - 6 and
                body[owner + 1] == tag, f"{kind} record format changed")
        redacted = bytearray(length)
        redacted[:2] = body[:2]
        redacted[owner + 1:owner + 4] = body[owner + 1:owner + 4]
        path = directory / f"valid-{kind}.bin"
        path.write_bytes(redacted)
        fixtures.append(path)

    counts = Counter()
    frames = bytearray()
    packets = bytearray()
    for label, expected in (("discovery", 606), ("receive", 1140), ("send", 3903)):
        capture = upstream.read("owly", f"tests/captures/{label}-ios26.x-mt7925e-ch44-1.pcap")
        lengths = list(capture_lengths(capture, frames, packets))
        require(len(lengths) == expected, f"{label} record count changed")
        counts.update(lengths)
    require(len(counts) == 9, "Zeroed sample length distribution changed")
    run(compile_runner(directory, "peer_corpus"), input=frames)
    run(compile_runner(directory, "data_corpus"), input=packets)
    for check in receivers:
        check(directory, packets)
    for length in sorted(counts):
        path = directory / f"invalid-{length}.bin"
        path.write_bytes(bytes(length))
        fixtures.append(path)
    print(f"Three positive external samples. {sum(counts.values())} zeroed records span {len(counts)} distinct lengths")
    return fixtures


def check(receivers=()):
    directory = BUILD / "awdl"
    directory.mkdir(parents=True, exist_ok=True)
    inputs = fixtures(directory, receivers)
    run("rustc", "--edition=2024", "-Dwarnings", "--test", "wifi/bridge/awdl.rs",
        "-o", directory / "unit")
    run(directory / "unit")
    run("rustc", "--edition=2024", "-Dwarnings", "--crate-type=lib", "-Cpanic=abort",
        "-Copt-level=2", "--emit=obj", "wifi/bridge/awdl.rs", "-o", directory / "awdl.o")
    return compare(directory, directory / "awdl.o", inputs=inputs)


def compare(directory, obj, extra=(), inputs=()):
    run("clang++", "-Iwifi", "-I.", "-std=c++17", *WARN, *extra, "-O1", *SAN,
        "tests/wifi/protocols/awdl/record.cpp", obj, "-o", directory / "record-check")
    counts = json.loads(output(directory / "record-check", *inputs))
    print("AWDL outer records: {checks} cases, {accepted} accepted, {splits} split and truncation comparisons".format(**counts))
    require(counts["checks"] >= 274829 and counts["splits"] >= 177 and counts["accepted"] > 0,
            "Parser test coverage decreased")
    if inputs:
        require(counts["checks"] >= 276569 and counts["splits"] >= 41593, "External comparison coverage decreased")
    return counts
