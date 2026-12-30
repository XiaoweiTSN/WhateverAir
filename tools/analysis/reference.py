"""Host tests using pinned hostap for WPA2 without hardware driver sources, firmware or private SDK."""
import re
import subprocess
from pathlib import Path

from tools.analysis import region
from tools.core.common import BUILD, SAN, WARN, output, require, run

BRIDGES = ("wifi/bridge/control.rs", "wifi/bridge/wifi.rs", "wifi/frontends/apple/tahoe/abi/scan_plan.rs",
           "wifi/frontends/apple/tahoe/abi/join.rs", "wifi/frontends/apple/tahoe/abi/tahoe.rs")
SOURCES = ("wifi/bridge/client.cpp", "wifi/bridge/aggregation.cpp", "wifi/bridge/coordinator.cpp", "wifi/bridge/visit.cpp",
           "wifi/frontends/apple/tahoe/console.cpp", "wifi/frontends/apple/tahoe/engine.cpp")


def discovery(flags):
    return ("wifi/bridge/discovery.rs",) if "-DWA_AWDL" in flags else ()


def stubs(work):
    mocks = work / "platform-stubs"
    for header in ("IOKit/IOWorkLoop.h", "IOKit/IOMessage.h", "IOKit/pwr_mgt/RootDomain.h",
                   "IOKit/IOLocks.h", "kern/thread_call.h", "sys/kpi_mbuf.h", "net/if.h",
                   "kern/clock.h", "mach/mach_time.h"):
        dest = mocks / header
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("")
    region.database(mocks)
    return mocks


def compile_test(work, mocks, extra=(), auth=(), *, thread=False):
    name = "reference-secure" if auth else "reference"
    cpp = [*SOURCES, "tests/wifi/contract/" + name + ".cpp"]
    if discovery(extra):
        cpp += ["wifi/bridge/discovery_work.cpp", "wifi/bridge/direct_aggregation.cpp",
                "wifi/frontends/apple/tahoe/discovery.cpp"]
    flags = ["clang++", "-std=c++17", "-DWA_HOST_TEST", "-Iwifi", "-I.", "-I", mocks, *extra]
    if not auth:
        # Check the minimal station entry in isolation so simulator headers cannot hide forbidden dependencies.
        basic = run(*flags, "-M", "-x", "c++", "-", input='#include "bridge/backend.hpp"\n',
                    stdout=subprocess.PIPE, text=True).stdout
        coupled = re.search(r"(?:^|[\s/])(?:(?:frontends|vendors|targets)/\S+|"
                            r"bridge/(?:coordinator|reorder|visit|direct\w*|discovery\w*)\.hpp)", basic)
        require(not coupled, "Station entry depends on optional path: " + (coupled.group().strip() if coupled else ""))
    # Include system and relative headers. Generate dependencies with the same macros as the actual compilation.
    deps = run(*flags, "-M", *cpp, stdout=subprocess.PIPE, text=True).stdout
    vendor = re.search(r"(?:^|[\s/])(?:vendors|targets)/\S+", deps)
    require(not vendor, "Software scenario indirectly includes a vendor or target header: " +
            (vendor.group(0).strip() if vendor else ""))
    print(f"{name} has no vendor or target header dependencies")
    objects = [work / (Path(src).stem + ".o") for src in (*BRIDGES, *discovery(extra))]
    binary = work / (name + "-thread" if thread else name)
    strip = ["-Wl,-dead_strip"] if auth else []
    sanitizers = ["-fsanitize=thread", "-fno-omit-frame-pointer"] if thread else SAN
    run(*flags, "-O1", *sanitizers, *WARN, *cpp, *objects, *auth, *strip, "-o", binary)
    check_offline(binary)
    return binary


def check_offline(*binaries):
    for binary in binaries:
        imports = output("nm", "-uj", binary).splitlines()
        require(not any(re.fullmatch(r"_(socket|connect|bind|send|sendto|sendmsg|recv|recvfrom|recvmsg)(\$.*)?",
                                     x.strip()) for x in imports), "Offline reference must not include network I/O entry points")
