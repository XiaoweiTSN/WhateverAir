"""Record each offline check separately. Never reuse a previous pass after failure or interruption."""
import hashlib
import json
import sys

from tools import vendors
from tools.core.common import BUILD, ROOT, output, require, run


def fingerprint(root=ROOT):
    # Hash only build inputs by relative path so clean exports work without .git.
    files = [root / name for name in ("build.py", "LICENSE") if (root / name).is_file()]
    for name in ("wifi", "bt", "sdk", "tests", "tools", "upstream", ".github/workflows"):
        for path in (root / name).rglob("*"):
            if path.is_file() and "__pycache__" not in path.relative_to(root).parts and path.name != ".DS_Store":
                files.append(path)
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def save(path, report):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    temp.replace(path)


def verify(commands, path=BUILD / "test.json"):
    report = {"result": "running", "stages": {}, "kernel_execution": "not_attempted",
              "hardware_execution": "not_attempted"}
    save(path, report)
    try:
        report["inputs_sha256"] = fingerprint()
        report["tools"] = {"python": sys.version.split()[0], "rustc": output("rustc", "-V"),
                           "clang": output("xcrun", "clang", "--version").splitlines()[0],
                           "sdk": output("xcrun", "--show-sdk-version")}
        for index, (stage, (title, check)) in enumerate(commands.items(), 1):
            print(f"\n[{index}/{len(commands)}] {title}", flush=True)
            entry = report["stages"][stage] = {"status": "running"}
            save(path, report)
            try:
                summary = check()
            except BaseException:
                entry["status"] = "failed"
                raise
            entry["status"] = "passed"
            if summary is not None:
                entry["details"] = summary
        require(fingerprint() == report["inputs_sha256"], "Build inputs changed during verification. Run it again.")
        report["result"] = "offline_checks_passed"
    except BaseException:
        report["result"] = "failed"
        raise
    finally:
        save(path, report)
    print("\nAll offline checks passed. No modules loaded or hardware tested. See build/test.json")


def checks(vendor=vendors.DEFAULT):
    from tools.analysis import corpus, replay, rsn
    from tools.core import layers

    suites = {key: vendors.module(key, "checks") for key in vendors.selected(vendor)}

    def tools():
        run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests/tools")

    def boundaries():
        layers.check()
        layers.check(software=True)

    commands = {
        "tools": ("Build tools, boot switches and regulatory database", tools),
        "layers": ("Dependency boundaries", boundaries),
        "core": ("Rust core and reordering", replay.check),
        "corpus": ("AWDL announcement and data samples",
                   lambda: corpus.check([suite.direct_rx for suite in suites.values()])),
        "rsn": ("hostap authentication interoperability", rsn.check),
    }
    for key, suite in suites.items():
        for stage, step in suite.checks().items():
            commands[f"{key}/{stage}"] = step
    return commands


def test(vendor=vendors.DEFAULT):
    verify(checks(vendor))
