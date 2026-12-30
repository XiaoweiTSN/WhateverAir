"""Check bt/vendors/mediatek/patch/mt7922_tahoe.hpp against local macOS Tahoe (Darwin 25) binaries.

Read all rule bytes and masks directly from mt7922_tahoe.hpp.
With WhateverBT loaded, pages in the UBC may already be modified while untouched pages retain their original bytes.
Verify that each find/replacement pair identifies one location wholly within a single 4 KB page.
"""
import platform
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HEADER = ROOT / "bt/vendors/mediatek/patch/mt7922_tahoe.hpp"


def parse_header_arrays(text):
    arrays = {}
    for m in re.finditer(
            r"constexpr uint8_t (\w+)\[(\d+)\]\s*=\s*\{([^}]+)\};", text, re.S):
        name, size, body = m.group(1), int(m.group(2)), m.group(3)
        vals = []
        for tok in body.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok.startswith("'") and tok.endswith("'"):
                inner = tok[1:-1]
                vals.append(0 if inner == r"\0" else ord(inner))
            else:
                vals.append(int(tok, 0))
        assert len(vals) == size, f"{name}: expected {size}, got {len(vals)}"
        arrays[name] = bytes(vals)
    return arrays


def parse_rules(text, arrays):
    table = re.search(r"constexpr Rule kTahoeRules\[\]\s*=\s*\{(.*?)\};", text, re.S)
    assert table, "kTahoeRules not found"
    rules = []
    for m in re.finditer(
            r'\{bit::\w+,\s*Binary::(\w+),\s*"([^"]+)",\s*'
            r'detail::(\w+),\s*(nullptr|detail::\w+),\s*'
            r'detail::(\w+),\s*(nullptr|detail::\w+),\s*sizeof\(detail::\w+\)'
            r'(?:,\s*(0x[\da-f]+),\s*detail::(\w+),\s*sizeof\(detail::\w+\))?\}',
            table.group(1)):
        target, name, f_n, fm_n, r_n, rm_n, offset, witness = m.groups()
        f = arrays[f_n]
        fm = bytes([0xff] * len(f)) if fm_n == "nullptr" else arrays[fm_n.split("::")[1]]
        r = arrays[r_n]
        rm = bytes([0xff] * len(r)) if rm_n == "nullptr" else arrays[rm_n.split("::")[1]]
        assert len(f) == len(fm) == len(r) == len(rm), f"{name}: array length mismatch"
        rules.append((target, name, f, fm, r, rm, int(offset or "0", 0), arrays.get(witness, b"")))
    assert len(rules) == 15, f"expected 15 Tahoe rules, got {len(rules)}"
    return rules


def x86_64_slice(path):
    raw = Path(path).read_bytes()
    if struct.unpack(">I", raw[:4])[0] == 0xcafebabe:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20:28 + i * 20])
            if cputype == 0x01000007:
                assert off % 4096 == 0, f"{path}: x86_64 fat slice offset 0x{off:x} not 4KB aligned"
                return raw[off:off + size]
    return raw


def make_regex(data, mask):
    return b"".join(re.escape(bytes([b])) if m == 0xff else b"." for b, m in zip(data, mask))


def verify_host():
    major = int(platform.release().split(".")[0]) if sys.platform == "darwin" else 0
    if major != 25:
        print(f"Skipping host binary checks on Darwin {major} (requires Tahoe 25)")
        return
    bt_path = Path("/usr/sbin/bluetoothd")
    bl_path = Path("/usr/sbin/BlueTool")
    if not (bt_path.is_file() and bl_path.is_file()):
        raise RuntimeError("Tahoe host lacks /usr/sbin/bluetoothd or /usr/sbin/BlueTool")

    text = HEADER.read_text()
    arrays = parse_header_arrays(text)
    rules = parse_rules(text, arrays)

    bins = {
        "BlueTool": x86_64_slice(bl_path),
        "Bluetoothd": x86_64_slice(bt_path),
    }

    # Four legacy scan and connection rules yield identical bytes (xor eax,eax and four NOPs). Check their four locations together.
    vcall_names = {
        "DisableExtScans", "DisableScanEnhancements",
        "DisableEnhancedConnections", "DisableEnhancedConnectionsV2",
    }
    vcall_find_offs = set()
    vcall_repl_offs = set()
    page_spans = {}  # (target, page) -> list[(start, end, name)]

    for target, name, f, fm, r, rm, offset, witness in rules:
        buf = bins[target]
        rd = bytes(rb if rmb == 0xff else fb for fb, rb, rmb in zip(f, r, rm))
        rmk = bytes(0xff if rmb == 0xff else fmb for fmb, rmb in zip(fm, rm))
        # Check idempotence even on a patched host. Replacement bytes must never match the original pattern.
        assert not re.fullmatch(make_regex(f, fm), rd, re.DOTALL), f"{name} still matches after replacement"
        fhits = [m.start() for m in re.finditer(make_regex(f, fm), buf, re.DOTALL)]
        rhits = [m.start() for m in re.finditer(make_regex(rd, rmk), buf, re.DOTALL)]
        if name in vcall_names:
            vcall_find_offs.update(fhits)
            vcall_repl_offs.update(rhits)
            for o in fhits + rhits:
                assert (o // 4096) == ((o + len(f) - 1) // 4096), f"{name} crosses a page at 0x{o:x}"
            continue
        uniq = sorted(set(fhits + rhits))
        assert len(uniq) == 1, f"{name} unexpected match count: find={len(fhits)} repl={len(rhits)} offs={uniq}"
        o = uniq[0]
        assert (o // 4096) == ((o + len(f) - 1) // 4096), f"{name} crosses a 4 KB page boundary at 0x{o:x}"
        if witness:
            assert buf[o + offset:o + offset + len(witness)] == witness, name
            assert o // 4096 == (o + offset + len(witness) - 1) // 4096, name
            # Decode the original boot argument instructions independently to verify branch and data addresses.
            def relative(code, end):
                return end + struct.unpack_from("<i", code, end - 4)[0]

            if name == "EarlySrsProfile":
                assert o == 0x39452d and rd[8] == 0xe9
                assert buf[0x394643:0x394649] == bytes.fromhex("48 83 f8 01 0f 84")
                assert o + relative(rd, 13) == relative(buf, 0x39464d) == o + offset
                assert buf[0x394a43:0x394a48] == bytes.fromhex("be 88 13 00 00")
                assert relative(buf, 0x394a4d) == 0x33a39e
                assert relative(buf, 0x394a59) == o + 21
            elif name == "EarlyUsbTransport":
                assert o == 0x14c873 and rd[8:12] == bytes.fromhex("31 c0 89 05")
                assert o + relative(rd, 16) == relative(buf, 0x14c970) == relative(buf, 0x14c7ff)
                assert rd[16] == 0xe9 and o + relative(rd, 21) == relative(buf, 0x14c8a4) == 0x14c986
            else:
                raise AssertionError(name)
        page_spans.setdefault((target, o // 4096), []).append((o, o + len(f), name))
        print(f"  OK {target:10s} {name:28s} off=0x{o:x} page={o // 4096} "
              f"({'unpatched' if fhits else 'live-patched'})")

    for (target, pg), spans in page_spans.items():
        spans.sort()
        for (s0, e0, n0), (s1, e1, n1) in zip(spans, spans[1:]):
            assert e0 <= s1, f"{target} page {pg} has overlapping rules: {n0}[0x{s0:x}..0x{e0:x}) and {n1}[0x{s1:x}..0x{e1:x})"

    vcall_all = sorted(vcall_find_offs | vcall_repl_offs)
    assert len(vcall_all) == 4, f"Expected four LE scan/connection locations, got {len(vcall_all)}: {vcall_all}"
    print(f"  OK Bluetoothd 4x LE scan/conn rules      offs={[hex(x) for x in vcall_all]} "
          f"pages={[x // 4096 for x in vcall_all]}")
    print("All 15 Tahoe 25 bluetoothd and BlueTool rules matched unique locations within page boundaries")


if __name__ == "__main__":
    verify_host()
