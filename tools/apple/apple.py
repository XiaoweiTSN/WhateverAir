"""Check Tahoe vtables, loaded component identities and SDK declarations for this build without loading the driver."""
import hashlib
import json
import mmap
import platform
import re
from pathlib import Path

from tools.apple import apple_layout, kernel_collection
from tools.core.common import BUILD, ROOT, WARN, output, require

PROFILE = ROOT / "wifi/frontends/apple/tahoe/25G332.json"
KC = Path("/System/Library/KernelCollections/BootKernelExtensions.kc")


def kernel_flags(*, system_headers=True, include_wifi=True):
    sdk = Path(output("xcrun", "--show-sdk-path"))
    version = output("xcrun", "--show-sdk-version")
    require(version.split(".")[0] == "26", "macOS 26 SDK required")
    sysheaders = sdk / "System/Library/Frameworks/Kernel.framework/Headers"
    resource = Path(output("xcrun", "clang", "-print-resource-dir")) / "include"
    flags = ["-target", "x86_64-apple-macos" + version, "-DKERNEL", "-mkernel", "-ffreestanding",
             "-fno-builtin", "-fno-common", "-mno-red-zone", "-fno-unwind-tables",
             # Keep jump tables out of code so disassembly checks for SIMD and floating point cover the entire module.
             "-fno-asynchronous-unwind-tables", "-fno-jump-tables", "-nostdinc", "-O2",
             *(["-Iwifi"] if include_wifi else []), "-I.",
             *(["-isystem", sysheaders] if system_headers else []),
             "-isystem", resource, *WARN, "-Wframe-larger-than=768"]
    cxx = ["-std=c++17", "-fapple-kext", "-fno-rtti", "-fno-exceptions", "-fno-use-cxa-atexit"]
    return sdk, version, flags, cxx


def verify_table(name, spec, table):
    require(len(table) == spec["slots"], f"{name} table length changed")
    for key, symbol in spec["anchors"].items():
        index = int(key, 16)
        require(index % 8 == 0 and 0 <= index < len(table) * 8 and symbol in table[index // 8],
                f"{name} slot {key} differs from baseline")
    stream = json.dumps(table, separators=(",", ":")).encode()
    require(hashlib.sha256(stream).hexdigest() == spec["sha256"],
            f"{name} has additional slot changes requiring individual review")


def check_target(profile, arch, build, kernel):
    require(arch == profile["arch"] and build == profile["build"],
            "This audit requires Tahoe 25G332 x86_64. Recheck other builds separately.")
    require(kernel.upper() == profile["uuids"]["com.apple.kernel"], "Loaded kernel UUID mismatch")


def loaded_components(profile, listing):
    missing = []
    for bundle, identity in profile["uuids"].items():
        if bundle in ("com.apple.kernel", "com.apple.driver.AppleBCMWLANCoreMac"):
            continue  # Check the former with sysctl and use the latter only for static comparison.
        lines = [line for line in listing.splitlines() if bundle in line.split()]
        if not lines:
            missing.append(bundle)
            continue
        match = re.search(re.escape(bundle) + r"\s+\([^)]+\)\s+([\da-fA-F-]{36})\b", lines[0])
        require(len(lines) == 1 and match and match.group(1).upper() == identity,
                f"Loaded {bundle} differs from the on-disk baseline")
    return missing


def local_kc():
    profile = json.loads(PROFILE.read_text())
    return (platform.machine() == profile["arch"] and
            output("sw_vers", "-buildVersion") == profile["build"])


def check_branches(relocations, data=None):
    # Derived vtables need relocations. Check direct calls and jumps only, excluding data references.
    calls = set(re.findall(r"\bBRANCH\s+False\s+(__ZN\w+)", relocations))
    require(calls, "No external C++ branch relocations found")
    if data is None:
        hits = calls.intersection(symbol for _, symbol in apple_layout.BORROWED.values())
    else:
        hits = kernel_collection.virtual_targets(data, calls)
    require(not hits, f"Direct calls to KC virtual methods bypass instance dispatch: {sorted(hits)}")


def check_borrowed(data, components):
    # Objects returned by these system factories fall outside the six driver-owned derived vtables.
    specs = {}
    entries = []
    for offset, symbol in apple_layout.BORROWED.values():
        tag = re.fullmatch(r"__ZNK?(\d+)(.*)", symbol)
        name = tag[2][:int(tag[1])]
        bundle = ("com.apple.driver.corecapture" if name == "CCPipe" else
                  "com.apple.iokit.IOSkywalkFamily" if name.startswith("IOSkywalk") else
                  "com.apple.iokit.IO80211Family")
        specs[name] = {"component": bundle}
        entries.append((name, offset, symbol))
    native = kernel_collection.inspect(data, components, specs)
    for name, offset, symbol in entries:
        require(offset % 8 == 0 and offset < 8 * len(native[name]) and
                symbol in native[name][offset//8], f"Borrowed object KC slot mismatch: {symbol}")


def check(flags=()):
    from tools.apple import tahoe
    directory = BUILD / "abi"
    directory.mkdir(parents=True, exist_ok=True)
    profile = json.loads(PROFILE.read_text())
    check_target(profile, platform.machine(), output("sw_vers", "-buildVersion"),
                 output("sysctl", "-n", "kern.uuid"))
    specs = {**profile["tables"], "IOEthernetInterface": tahoe.BSD, **tahoe.PACKET_TABLES}
    with KC.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        tables = kernel_collection.inspect(data, profile["uuids"], specs)
        for name, table in tables.items():
            verify_table(name, specs[name], table)
        check_borrowed(data, profile["uuids"])
        sizes = apple_layout.object_sizes(data, profile["uuids"])
    slots = apple_layout.compile_headers(directory, specs, tables, sizes, flags)
    report = {"build": profile["build"], "slots": slots, "compiled_slots": sum(slots.values()),
              "borrowed_calls": len(apple_layout.BORROWED), "sizes": sizes, "driver_loaded_by_test": False}
    (directory / "check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Tahoe static checks passed for {len(slots)} vtables, {sum(slots.values())} slots, {len(sizes)} objects and "
          f"{len(apple_layout.BORROWED)} borrowed calls")
    return report
