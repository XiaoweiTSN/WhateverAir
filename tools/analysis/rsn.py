"""Compare authentication engines on the host. Compile only pinned sources without executing upstream build scripts."""
import json
import re
import tempfile
from pathlib import Path

from tools.analysis import replay
from tools.core import upstream
from tools.core.common import BUILD, ROOT, SAN, WARN, output, require, run


def materialize(plan, directory):
    selected = [f"{base}/{name}.c" for base, names in plan["sources"].items() for name in names]
    wanted = set(selected + [plan["license_path"]])
    require(plan["revision"] == upstream.revision("hostap"), "hostap revision mismatch")
    paths = [x for x in upstream.SOURCES["hostap"]["files"] if x in wanted or
             (x.startswith("src/") and x.endswith(".h"))]
    hashes = upstream.materialize("hostap", directory, paths)
    require(wanted <= hashes.keys(), "Incomplete upstream files")
    return [directory / name for name in selected], hashes


def client_dependencies(sources, flags, work):
    # Inspect the three client translation units separately to exclude test, AP and sanitizer dependencies.
    objects = []
    for source in sources:
        if source.parent.name == "rsn_supp":
            obj = work / source.with_suffix(".o").name
            run("clang", *flags, "-O2", "-c", source, "-o", obj)
            objects.append(obj)
    require(len(objects) == 3, "Client reference scope changed. Recheck dependencies.")
    needed = set(output("nm", "-uj", *objects).splitlines())
    provided = set(output("nm", "-gjU", *objects).splitlines())
    return sorted(needed - provided)


def check():
    plan = json.loads((ROOT / "upstream/hostap.json").read_text())
    directory = BUILD / "rsn"
    directory.mkdir(parents=True, exist_ok=True)
    exe = directory / "loopback"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp)
        sources, hashes = materialize(plan, work)
        flags = ["-std=gnu11", "-I", work / "src", "-I", work / "src/utils",
                 *["-D" + define for define in plan["defines"]]]
        dependencies = client_dependencies(sources, flags, work)
        flags.extend(["-O1", *SAN])
        run("clang", *flags, *WARN, "-Wno-unused-parameter", "-DWA_HOST_TEST", "-c",
            "tests/wifi/protocols/rsn/loopback.c", "-o", work / "loopback.o")
        run("clang", *flags, *sources, work / "loopback.o", "-Wl,-dead_strip", "-o", exe)
    imports = output("nm", "-uj", exe).splitlines()
    require(not any(re.fullmatch(r"_(socket|connect|bind|send|sendto|sendmsg|recv|recvfrom|recvmsg)(\$.*)?",
                                 x.strip()) for x in imports), "Unexpected network I/O entry point in offline test")
    replay.observe(exe, replay.compile_runner(directory, "observed"))
    summary = {"revision": plan["revision"], "staged_files": hashes, "host_imports": imports,
               "client_external_symbols": dependencies}
    (directory / "sources.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"hostap reference: {len(sources)} C files and {len(dependencies)} external symbols across three client objects")
    return {"revision": plan["revision"], "compiled_sources": len(sources),
            "client_external_symbols": len(dependencies)}
