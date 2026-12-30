"""Offline firmware plan, embedded images and comparisons with native Linux command headers."""
import subprocess

from tools.vendors.mediatek import firmware, mt76
from tools.apple import probe, probe_audit
from tools.core.common import SAN, WARN, output, require, run


def prepare(files, directory):
    # For host simulation only. Raw RXDs and firmware key commands use distinct enums.
    (directory / "mt76-ciphers.h").write_bytes(
        firmware.excerpt(files, "mt76.h", [(164, 178)]) +
        firmware.excerpt(files, "mt76_connac_mcu.h", [(1170, 1189)]))
    (directory / "mcu-header.h").write_bytes(firmware.excerpt(files, "mt76_connac_mcu.h", [
        (50, 121), (1116, 1128), (1210, 1230), (1240, 1242), (1261, 1312), (1367, 1382),
        (1384, 1411), (1464, 1486)]))
    (directory / "mcu-header.inc").write_bytes(
        firmware.excerpt(files, "mt76_connac_mcu.c", [(3482, 3555)]))
    (directory / "radio.inc").write_bytes(
        firmware.excerpt(files, "mt76_connac_mcu.h", [(1152, 1161), (1191, 1200), (1867, 1874)]) +
        firmware.excerpt(files, "mt76_connac_mcu.c", [
            (123, 213), (216, 230), (2044, 2054), (2057, 2064)]) +
        firmware.excerpt(files, "mt7921/mcu.c", [(893, 965)]))


def regions(traces, sizes):
    """Reconstruct hardware regions from both Rust-verified traces. Reject gaps, out-of-range data and invalid chunks."""
    full = traces["full"]
    require(len(full) == 234 and full[0] == (16, 1, 0, 0) and
            full[36:38] == [(7, 0, 0, 0), (16, 0, 0, 0)] and
            traces["skip"] == full[:1] + full[38:] and full[-1] == (2, 1, full[38][1], 0),
            "Cannot verify download order for pinned firmware")
    out = []
    for image, section in enumerate((full[1:36], full[38:-1])):
        pos = 0
        while pos < len(section):
            cid, address, size, mode = section[pos]
            require(cid == (1 if image else 5) and size > 0 and pos + 1 < len(section),
                    "Missing download command for firmware region")
            pos += 1
            start = section[pos][2]
            require(start >= 0 and start + size <= sizes[image], "Firmware chunk out of bounds")
            for offset in range(start, start + size, 4096):
                require(pos < len(section) and section[pos] ==
                        (238, image, offset, min(start + size - offset, 4096)), "Noncontiguous firmware chunks")
                pos += 1
            out.append((address, start, size, mode))
    require(len(out) == 6, "Region count changed")
    return full[-1][2], out


def data_object(work, files, traces, *, kernel=False):
    sizes = [path.stat().st_size for path in files]
    entry, table = regions(traces, sizes)
    lines = [f"{sizes[0]}, {sizes[1]}, {entry}u, {{"]
    for row in table:
        lines.append("    {" + ", ".join(f"{n}u" for n in row) + "},")
    (work / "regions.inc").write_text("\n".join(lines + ["}"]) + "\n")
    assembly = [".section __TEXT,__const"]
    for name, path in zip(("wa_patch", "wa_ram"), files):
        assembly += [".p2align 4", f".private_extern _{name}", f"_{name}:", f'.incbin "{path.name}"']
    (work / "images.s").write_text("\n".join(assembly) + "\n")
    run("xcrun", "clang", *(["-arch", "x86_64"] if kernel else []), "-c", "images.s", "-o", "images.o", cwd=work)
    return work / "images.o"


def audit_images(binary, files):
    data = binary.read_bytes()
    for path, spec in zip(files, mt76.PLAN["firmware"]["files"]):
        image = path.read_bytes()
        require(len(image) == spec["size"] and mt76.sha256(image) == spec["sha256"] and
                data.count(image) == 1, "Embedded firmware differs from pinned originals")


def compile_host(directory, work, sources, name, extra=(), sanitizers=SAN):
    test = directory / name
    run("xcrun", "clang++", "-std=c++17", "-O1", *sanitizers, *WARN, "-DWA_HOST_TEST",
        "-Iwifi", "-I.", "-I", directory, "-I", work, *extra, *sources, "-o", test)
    return test


def compare_wire(directory, work):
    reference = directory / "reference-txd"
    run("xcrun", "clang", "-std=gnu11", "-DWA_HOST_TEST", "-O1", *SAN, *WARN,
        "-I", directory, "tests/wifi/vendors/mediatek/mt76/header.c", "-o", reference)
    test = compile_host(directory, work, ["wifi/vendors/mediatek/mt792x/boot_wire.cpp",
                        "wifi/vendors/mediatek/mt792x/runtime_wire.cpp", work / "mt7922.o",
                        "tests/wifi/vendors/mediatek/mt76/header.cpp"], "wire-test")
    raw = run(reference, stdout=subprocess.PIPE, timeout=15).stdout
    domain = run(test, input=raw, stdout=subprocess.PIPE, timeout=15).stdout
    require(len(domain) == 100, "Incomplete 11-channel domain table")
    return domain


SOURCES = ["wifi/vendors/mediatek/mt792x/" + name + ".cpp"
           for name in ("attach", "boot_wire", "boot_rings", "runtime_wire", "passive", "boot")]


def check_capability_abi(ir, exports):
    functions = {"wa_mt7922_caps", "wa_mt7922_observe", "wa_scan_step"}
    # wa_scan_step uses the shared session. Allow only these two local helpers and ignore Rust build hashes.
    helpers = r"_R\w+16whateverair_core\w*7Session(?:11finish_scan|19serving_reservation)"
    probe_audit.check_ir(ir, functions, internal=helpers)
    expected = {"_" + name for name in functions} | {"_wa_mt7922_domain", "_wa_mt7922_listen"}
    require(sorted(exports) == sorted(expected), "MT7922 capability object exports differ from declarations")


def capabilities(work):
    probe.rust_object(work, "wifi/vendors/mediatek/mt792x/abi/mt7922.rs", core=True)
    exports = output("nm", "-gUj", work / "mt7922.o").splitlines()
    check_capability_abi((work / "mt7922.ll").read_text(), exports)
    require(not output("nm", "-u", work / "mt7922.o"), "Unexpected dependencies in capability and scan parser object")


def host_capabilities(work):
    for name in ("capability", "passive"):
        test = work / (name + "-test")
        run("rustc", "--edition=2024", "-Dwarnings", "--test", f"tests/wifi/vendors/mediatek/mt76/{name}.rs", "-o", test)
        run(test, "--test-threads=1")


def check_rings(directory, work, traces):
    test = compile_host(directory, work, [*SOURCES, "wifi/targets/mediatek/images.cpp",
                        work / "images.o", work / "mt7922.o", "tests/wifi/vendors/mediatek/mt76/boot.cpp"], "boot-test")
    raw = run(test, stdout=subprocess.PIPE, timeout=60).stdout
    actual = [tuple(map(int, line.split())) for line in raw.splitlines()]
    query = [(0x8a, 0, 0, 0)]
    require(actual == traces["full"] + query + traces["skip"] + query,
            "Commands consumed from the device queue differ from upstream")


def direct_rx(directory, packets):
    # Independent vendor tests reuse the on-air bytes. Protocol tests and the software backend need no hardware descriptors.
    run("rustc", "--edition=2024", "-Dwarnings", "-O", "-Coverflow-checks=yes",
        "tests/wifi/vendors/mediatek/mt76/direct_rx.rs", "-o", directory / "direct_rx")
    run(directory / "direct_rx", input=packets)
