"""Local build environment shared by all stages."""
import hashlib
import io
import os
import re
import subprocess
import tarfile
from pathlib import Path

VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build"
WARN = ["-Wall", "-Wextra", "-Werror"]
SAN = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]


def prepare():
    os.chdir(ROOT)
    (BUILD / "tmp").mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(BUILD / "tmp"), PYTHONPATH=str(ROOT),
                      CLANG_MODULE_CACHE_PATH=str(BUILD / "module-cache"),
                      PYTHONDONTWRITEBYTECODE="1", GIT_OPTIONAL_LOCKS="0",
                      GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, **kwargs):
    kwargs.setdefault("check", True)
    return subprocess.run(args, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def materialize_git(repo, rev, directory, paths, select=None):
    """Extract only regular files from a pinned commit into a fresh directory under build. Reject links and overwrites."""
    require(repo == ROOT and (repo / ".git").exists() and re.fullmatch("[0-9a-f]{40}", rev),
            f"A complete local Git commit is required for {repo}")
    require(BUILD.resolve() in directory.resolve().parents, "Temporary sources must stay under the project build directory")
    data = subprocess.check_output(["git", "--no-replace-objects", "-C", repo, "archive",
                                    "--format=tar", rev, "--", *paths])
    hashes = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for entry in tar:
            path = Path(entry.name)
            if entry.isdir() or (select and not select(path)):
                continue
            require(entry.isfile() and not path.is_absolute() and ".." not in path.parts,
                    "Links, special files and paths outside the destination are unsupported")
            dest = directory / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            require(directory.resolve() in dest.resolve().parents, "Extraction path escapes destination")
            contents = tar.extractfile(entry).read()
            with dest.open("xb") as out:
                out.write(contents)
            if entry.mode & 0o111:
                dest.chmod(0o755)
            hashes[entry.name] = hashlib.sha256(contents).hexdigest()
    return hashes


def provider_matches(libraries, name, version):
    # Info.plist specifies the minimum Tahoe KPI. kmutil reports the version supplied by the running kernel.
    if name.startswith("com.apple.kpi.") and name in libraries:
        return version.split(".", 1)[0] == libraries[name].split(".", 1)[0]
    return libraries.get(name) == version
