"""Run pinned Linux download functions only on the host. Temporary inputs expire with the build directory."""
import subprocess

from tools.vendors.mediatek import mt76
from tools.core import upstream
from tools.core.common import SAN, WARN, require, run
from tools.analysis.replay import RUST


def excerpt(files, source, spans):
    data = files[source]
    require(mt76.spdx(data) == "BSD-3-Clause-Clear", f"Check license for {source}")
    lines = data.splitlines(keepends=True)
    out = lines[:4 if source in ("mcu.c", "mt76.h") else 2]
    require(b"Copyright" in b"".join(out), f"Missing attribution for {source}")
    for first, last in spans:
        require(4 < first <= last <= len(lines), "Pinned range out of bounds")
        out.append(f'#line {first} "{mt76.PLAN["path"]}/{source}"\n'.encode())
        out.extend(lines[first-1:last])
    return b"".join(out)


def prepare(files, directory):
    (directory / "firmware-wire.h").write_bytes(excerpt(files, "mt76_connac_mcu.h", [
        (9, 36), (145, 200), (1130, 1135), (1218, 1218), (1226, 1227), (1367, 1382),
        (1413, 1416), (1920, 1936)]))
    (directory / "firmware.inc").write_bytes(
        excerpt(files, "mcu.c", [(142, 164)]) +
        excerpt(files, "mt76_connac_mcu.c", [(9, 78), (3045, 3094), (3247, 3357)]))


def compile_plan(work):
    fw = mt76.PLAN["firmware"]
    files = []
    for item in fw["files"]:
        data = upstream.read("mediatek/wifi", item["path"])
        require(len(data) == item["size"] and mt76.sha256(data) == item["sha256"],
                "Firmware bytes differ. Host comparison cannot proceed.")
        file = work / item["path"].split("/")[-1]
        file.write_bytes(data)
        files.append(file)
    lib = work / "libfirmware.rlib"
    test = work / "firmware-test"
    run(*RUST, "--crate-type=rlib", "-O", "-Coverflow-checks=yes",
        "wifi/vendors/mediatek/mt792x/firmware.rs", "-o", lib)
    run(*RUST, "tests/wifi/vendors/mediatek/mt76/firmware.rs", "--extern", f"firmware={lib}", "-o", test)
    return test, files


def compare(directory, plan):
    test, files = plan
    reference = directory / "firmware"
    run("xcrun", "clang", "-std=gnu11", "-DWA_HOST_TEST", "-O1", *SAN, *WARN,
        "-I", directory, "tests/wifi/vendors/mediatek/mt76/firmware.c", "-o", reference)
    traces = {}
    for mode in ("full", "skip"):
        trace = run(reference, *files, mode, stdout=subprocess.PIPE, timeout=15).stdout
        run(test, *files, mode, input=trace, timeout=15)
        traces[mode] = [tuple(map(int, line.split())) for line in trace.splitlines()]
    return traces
