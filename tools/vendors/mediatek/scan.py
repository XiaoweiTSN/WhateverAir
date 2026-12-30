"""Compare the adapter scan plan with the pinned upstream commands."""
import subprocess

from tools.analysis import scan
from tools.analysis.replay import RUST
from tools.core.common import BUILD, SAN, WARN, require, run
from tools.vendors.mediatek import mt76


def compile_tests(directory):
    flags = scan.compile_tests(directory)
    library = directory / "libmt_scan.rlib"
    run(*RUST, "-O", "-Coverflow-checks=yes", "--crate-name", "mt_scan", "--crate-type=rlib",
        "wifi/vendors/mediatek/mt792x/scan.rs", "--extern",
        f"whateverair_core={directory}/libwhateverair_core.rlib", "-o", library)
    flags.extend(["--extern", f"mt_scan={library}"])
    test = directory / "scan-hardware-test"
    run(*RUST, *flags, "--test", "tests/wifi/vendors/mediatek/scan_flow.rs", "-o", test)
    run(test, "--test-threads=1")
    commands = directory / "scan-commands"
    run(*RUST, *flags, "tests/wifi/vendors/mediatek/mt76/commands.rs", "-o", commands)
    return commands


def check():
    directory = BUILD / "scan"
    directory.mkdir(parents=True, exist_ok=True)
    rev = mt76.PLAN["revision"]
    mt76.prepare_scan(mt76.inventory(rev)[1], directory, rev)
    compare(directory, compile_tests(directory))


def reference_traces(directory):
    # The early scanner lacks extra IEs and a separate probe address. Supply two real input sets to the same upstream function.
    reference = directory / "scan-reference"
    run("xcrun", "clang", "-std=gnu11", "-DWA_HOST_TEST", "-O1", *SAN, *WARN,
        "-I", directory, "tests/wifi/vendors/mediatek/mt76/commands.c", "-o", reference)
    menu, station = (run(reference, mode, stdout=subprocess.PIPE, timeout=15).stdout
                     for mode in ("menu", "station"))
    size = 150 * (1186 + 4)
    require(len(menu) == len(station) == size + 5 * 1186, "Unexpected upstream scan payload count")
    require(menu[:size] != station[:size] and menu[size:] == station[size:],
            "Active requests must differ and the last five passive requests must match")
    return menu[:size], station[:size], menu[size:]


def compare(directory, commands):
    menu, _, passive = reference_traces(directory)
    trace = menu + passive
    run(commands, input=trace, timeout=15)
    return passive
