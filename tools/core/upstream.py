"""Fetch pinned public inputs over HTTPS. Cache verified files only under build/upstream."""
import base64
import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from tools import vendors
from tools.core.common import BUILD, ROOT, require

CACHE = BUILD / "upstream"
MANIFESTS = ROOT / "upstream"
SOURCES = json.loads((MANIFESTS / "common.json").read_text())
for vendor in vendors.NAMES:
    manifest = json.loads((MANIFESTS / "vendors" / vendor / "sources.json").read_text())
    SOURCES.update({f"{vendor}/{name}": spec for name, spec in manifest.items()})


def sources(vendor):
    selected = vendors.selected(vendor)
    for key in SOURCES:
        if "/" not in key or key.partition("/")[0] in selected:
            yield key


def revision(key):
    rev = SOURCES[key]["revision"]
    require(re.fullmatch("[0-9a-f]{40}", rev), f"{key} requires a pinned revision")
    return rev


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target(key, name):
    folder = CACHE / key / revision(key)
    path = folder / name
    require(not Path(name).is_absolute() and ".." not in Path(name).parts and
            folder in path.parents and path.resolve() == path, f"Upstream path out of bounds: {name}")
    return path


def store(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    Path(stream.name).replace(path)


def download(url, retry=2):
    require(url.startswith("https://"), "Upstream sources require HTTPS")
    data = subprocess.check_output([
        "curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "12", "--max-time", "100", "--retry", str(retry),
        "--retry-all-errors", url], stderr=subprocess.PIPE)
    if url.endswith("?format=TEXT"):
        return base64.b64decode(data, validate=True)
    return data


def fetch(key, name, urls, expected):
    path = target(key, name)
    if path.is_file():
        data = path.read_bytes()
        require(digest(data) == expected, f"{key} cached digest mismatch for {name}")
        return data
    for template in urls:
        try:
            data = download(template.format(rev=revision(key), path=name))
        except (subprocess.CalledProcessError, ValueError):
            continue
        if digest(data) == expected:
            store(path, data)
            return data
    raise ValueError(f"{key} download failed or SHA-256 mismatch for {name}")


def headers(key):
    """Verify the entire archive before extracting only the requested headers. Read HDE targets as regular files and check existing files before compilation."""
    spec = SOURCES[key]
    sub = spec["headers"]
    data = fetch(key, "source.tar.gz", [spec["snapshot"]], spec["sha256"])
    root = target(key, sub)
    expected = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            name = member.name.partition("/")[2]
            if not name.startswith(sub + "/"):
                continue
            # Both Lilu HDE headers are relative links within the snapshot. Read only their regular file targets without creating symlinks.
            if key == "Lilu" and member.issym() and name in ("Lilu/Headers/hde64.h", "Lilu/Headers/hde32.h"):
                base = Path(name).name
                require(member.linkname == "../../hde/" + base, "HDE header target changed")
                member = tar.getmember(member.name.partition("/")[0] + "/hde/" + base)
            if not member.isfile():
                continue
            file = target(key, name)
            payload = tar.extractfile(member).read()
            if file.exists():
                require(file.read_bytes() == payload, f"{key} header contents changed: {name}")
            else:
                store(file, payload)
            expected.add(file)
    require(expected and expected == {p for p in root.rglob("*") if p.is_file() or p.is_symlink()},
            f"{key} header directory mismatch")
    return root


@lru_cache(None)
def snapshot(key):
    """Use per-file digests for hostap so repackaging by mirrors does not affect verification."""
    spec = SOURCES[key]
    for url in spec["snapshots"]:
        try:
            data = download(url.format(rev=revision(key)), retry=1)
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                files = {}
                for member in tar:
                    name = member.name.partition("/")[2]
                    if member.isfile() and name in spec["files"]:
                        files[name] = tar.extractfile(member).read()
        except (subprocess.CalledProcessError, tarfile.TarError, EOFError):
            continue
        if {n: digest(b) for n, b in files.items()} == spec["files"]:
            for name, payload in files.items():
                store(target(key, name), payload)
            return
    # If both snapshots fail, read() retrieves individual files from cgit.


def read(key, name):
    spec = SOURCES[key]
    require(name in spec["files"], f"{key} manifest omits {name}")
    if "snapshots" in spec and not target(key, name).exists():
        snapshot(key)
    return fetch(key, name, spec["raw"], spec["files"][name])


def materialize(key, directory, paths):
    """Copy selected inputs into an isolated build directory and return relative paths and digests."""
    hashes = {}
    for name in paths:
        data = read(key, name)
        out = directory / name
        require(BUILD in directory.resolve().parents and directory.resolve() in out.resolve().parents,
                f"Temporary input path out of bounds: {name}")
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("xb") as stream:
            stream.write(data)
        hashes[name] = digest(data)
    return hashes


def prepare(key):
    spec = SOURCES[key]
    if "headers" in spec:
        return sum(p.is_file() for p in headers(key).rglob("*"))
    # Fetch one snapshot first, then retrieve remaining missing files concurrently.
    if "snapshots" in spec and any(not target(key, n).exists() for n in spec["files"]):
        snapshot(key)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda name: read(key, name), spec["files"]))
    return len(spec["files"])


if __name__ == "__main__":
    from tools.core.common import prepare as environment
    environment()
    for source in SOURCES:
        print(source, revision(source), prepare(source), flush=True)
