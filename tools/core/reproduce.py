"""Export a clean tree from the current commit to isolate verification from stale builds and uncommitted files."""
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

from tools import vendors
from tools.core.common import BUILD, ROOT, VERSION, materialize_git, output, require, run
from tools.core.verify import save


def outputs(vendor=vendors.DEFAULT):
    return tuple(vendors.archive_name(key, VERSION, config)
                 for key in vendors.selected(vendor) for config in ("release", "debug")) + ("SHA256SUMS.txt",)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unchanged(root, before):
    after = {}
    for entry in root.iterdir():
        require(not entry.is_symlink(), "Unexpected symlink at the source root")
        if entry.name == "build":
            continue
        for p in ([entry] if entry.is_file() else entry.rglob("*")):
            require(not p.is_symlink(), "Unexpected symlink in source tree")
            if p.is_file():
                after[str(p.relative_to(root))] = digest(p)
    require(before == after, "Clean export changed or generated files outside build")


def compare(before, after, files):
    for item in files:
        require((before / item).is_file() and (after / item).is_file() and
                digest(before / item) == digest(after / item), f"Missing or different artifact: {item}")


def check(vendor=vendors.DEFAULT):
    files = outputs(vendor)
    commit = output("git", "rev-parse", "--verify", "HEAD")
    require(not output("git", "status", "--porcelain"), "Reproduction requires a clean commit")
    baseline = BUILD / "release"
    for name in files:
        require((baseline / name).is_file(), "Run release first")
    result = BUILD / "reproduction.json"
    save(result, dict(result="running"))
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        staged = materialize_git(ROOT, commit, root, ["."])
        # Reuse only the public input cache. The exported tools verify all digests again.
        if (BUILD / "upstream").exists():
            shutil.copytree(BUILD / "upstream", root / "build/upstream", symlinks=True)
        run(sys.executable, "-I", "-B", "build.py", "release", "--version", VERSION, "--vendor", vendor, cwd=root)
        unchanged(root, staged)
        compare(baseline, root / "build/release", files)
    require(output("git", "rev-parse", "HEAD") == commit and
            not output("git", "status", "--porcelain"), "Working tree changed during reproduction")
    save(result, dict(result="identical", files={n: digest(baseline / n) for n in files}))
    print("Release archives and the checksum manifest match the HEAD export byte for byte")
