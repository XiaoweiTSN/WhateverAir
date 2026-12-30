"""Build scan core and frontend for host tests without external drivers."""

from tools.core.common import SAN, WARN, run
from tools.analysis.replay import RUST


def projection(directory):
    obj = directory / "tahoe.o"
    run(*RUST, "--crate-type=lib", "--emit=obj", "-O", "-Cpanic=abort", "--extern",
        f"whateverair_core={directory}/libwhateverair_core.rlib", "wifi/frontends/apple/tahoe/abi/tahoe.rs", "-o", obj)
    program = directory / "projection"
    run("clang++", "-std=c++17", "-O1", *WARN, *SAN, "-Iwifi", "-I.", "tests/wifi/protocols/scan/projection.cpp",
        obj, "-o", program)
    run(program)
    program = directory / "menu-test"
    run("clang++", "-std=c++17", "-O1", *WARN, *SAN, "-Iwifi", "-I.", "tests/wifi/protocols/scan/menu.cpp",
        obj, "-o", program)
    run(program)
    print("Tahoe scan encoding, deduplication, name suppression, capacity and cancellation ownership checks passed")


def compile_tests(directory):
    compile_flags = ["-O", "-Coverflow-checks=yes"]
    flags = [*compile_flags, "-L", f"dependency={directory}"]
    core = "whateverair_core"
    for name, path in [(core, "wifi/core/lib.rs"), ("tahoe_scan", "wifi/frontends/apple/tahoe/scan.rs")]:
        # Both sides depend only on the shared interface.
        library = directory / f"lib{name}.rlib"
        deps = [] if name == core else ["--extern", f"{core}={directory}/lib{core}.rlib"]
        run(*RUST, *compile_flags, "--crate-name", name, "--crate-type=rlib", path,
            *deps, "-o", library)
        flags.extend(["--extern", f"{name}={library}"])
    test = directory / "scan-test"
    run(*RUST, *flags, "--test", "tests/wifi/protocols/scan/flow.rs", "-o", test)
    run(test, "--test-threads=1")
    projection(directory)
    return flags
