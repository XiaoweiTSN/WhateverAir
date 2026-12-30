"""MT7922 PCIe source inventory, digest checks and host-only scan command tests."""
import hashlib
import json
import posixpath
import re

from tools.analysis import replay
from tools.core import upstream
from tools.core.common import BUILD, ROOT, SAN, WARN, require, run

OUT = BUILD / "mt76"
PLAN = json.loads((ROOT / "upstream/vendors/mediatek/mt7922.json").read_text())
MODULES = {"": ("mt76", "mt76-connac-lib", "mt792x-lib"),
           "mt7921/": ("mt7921-common", "mt7921e")}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def objects(text, modules, enabled):
    """Accept only the Kbuild subset used by this manifest. Never execute targets for other modules."""
    groups = {m: [] for m in modules}
    active = [True]
    for raw in text.replace("\\\n", " ").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("ifdef CONFIG_"):
            active.append(active[-1] and line[13:] in enabled)
            continue
        if line == "endif":
            require(len(active) > 1, "Unmatched Kbuild endif")
            active.pop()
            continue
        require(not line.startswith(("if", "else")), f"Unsupported Kbuild condition: {line}")
        if not active[-1]:
            continue
        for module in modules:
            if not line.startswith(module + "-"):
                continue
            match = re.fullmatch(re.escape(module) + r"-(y|\$\(CONFIG_(\w+)\))\s*(:=|\+=)\s*(.+)", line)
            if not match:
                # For example, mt76-usb-y and mt76-y are independent targets.
                require(not line.startswith((module + "-y", module + "-$")),
                        f"Unknown Kbuild syntax: {line}")
                continue
            switch, config, assign, files = match.groups()
            if switch != "y" and config not in enabled:
                continue
            if assign == ":=":
                groups[module].clear()
            for token in files.split():
                require(re.fullmatch(r"[\w-]+\.o", token), f"Unexpected target: {token}")
                groups[module].append(token[:-1] + "c")
    require(len(active) == 1 and all(groups.values()), "Unclosed Kbuild conditional or missing module")
    return groups


def inventory(rev):
    require(re.fullmatch("[0-9a-f]{40}", rev), "Full commit hash required")
    require(rev == upstream.revision("mediatek/linux"), "Linux commit differs from digest manifest")
    upstream.prepare("mediatek/linux")
    files, groups, external = {}, {}, set()

    def read(name):
        require(re.fullmatch(r"(?:[\w-]+/)*[\w.-]+", name) and ".." not in name, "Invalid source path")
        if name not in files:
            files[name] = upstream.read("mediatek/linux", PLAN["path"] + "/" + name)
        return files[name].decode()

    for prefix, modules in MODULES.items():
        read(prefix + "Kconfig")
        selected = objects(read(prefix + "Makefile"), modules, PLAN["config_on"])
        groups.update({key: [prefix + name for name in names] for key, names in selected.items()})
    sources = [name for names in groups.values() for name in names]
    require(len(set(sources)) == len(sources), "Duplicate Kbuild source")
    queue = set(sources)
    while queue:
        name = queue.pop()
        text = read(name)
        for style, header in re.findall(r'^\s*#\s*include\s*([<"])([^">]+)[">]', text, re.M):
            if style == "<":
                external.add(header)
            else:
                path = posixpath.normpath(posixpath.join(posixpath.dirname(name), header))
                if path not in files:
                    queue.add(path)
    # Count call patterns in .c text across all conditional branches. This does not establish link dependencies.
    c_text = "\n".join(read(f) for f in sorted(sources))
    c_text = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"', ' ', c_text, flags=re.S)
    calls = set(re.findall(r"\b([a-zA-Z_]\w*)\s*\(", c_text))
    patterns = {
        "wireless": r"(?:ieee80211|cfg80211|wiphy)_",
        "buffers": r"_*(?:skb_|dev_kfree_skb|napi_|page_pool_|dma_)",
        "async": r"_*(?:rcu_|spin_|mutex_|wait_|wake_up|.*workqueue|.*delayed_work|.*_work$|tasklet_)",
        "pci": r"(?:pci_|pcim_|devm_|readl|writel)",
    }
    report = {
        "revision": rev, "modules": groups, "direct_external_includes": sorted(external),
        "calls": {key: sorted(s for s in calls if re.match(pattern, s)) for key, pattern in patterns.items()},
        "files": {name: {"lines": len(data.splitlines()), "sha256": sha256(data),
                         "license": spdx(data)} for name, data in sorted(files.items())},
    }
    return report, files


def spdx(data):
    match = re.search(rb"SPDX-License-Identifier:\s*(.+?)(?:\s*\*/)?$", data[:512], re.M)
    return match[1].decode().strip() if match else None


def difference(old, new):
    a, b = old["files"], new["files"]
    return {
        "from": old["revision"], "to": new["revision"],
        "added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()),
        "modified": sorted(p for p in a.keys() & b.keys() if a[p]["sha256"] != b[p]["sha256"]),
        "license_changes": sorted(p for p in a.keys() & b.keys() if a[p]["license"] != b[p]["license"]),
        "changed_modules": old["modules"] != new["modules"],
        "new_headers": sorted(set(new["direct_external_includes"]) - set(old["direct_external_includes"])),
        "new_calls": {k: sorted(set(v) - set(old["calls"][k])) for k, v in new["calls"].items()},
        "removed_calls": {k: sorted(set(v) - set(new["calls"][k])) for k, v in old["calls"].items()},
    }


def prepare_scan(files, directory, revision):
    """Extract headers and functions byte for byte using the manifest. Preserve declarations and line numbers."""
    require(revision == upstream.revision("mediatek/linux"), "Source excerpt revision differs from manifest")
    directory.mkdir(parents=True, exist_ok=True)
    generated = {"mt76_connac_mcu.c": "scan.inc", "mt76_connac.h": "limit.h",
                 "mt76_connac_mcu.h": "wire.h"}
    for name in PLAN["headers"] + list(PLAN["slices"]):
        data = files[name]
        require(spdx(data) == "BSD-3-Clause-Clear", f"Review license for {name}")
        path = directory / generated.get(name, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        if name in PLAN["slices"]:
            lines = data.splitlines(keepends=True)
            out = lines[:2]
            require(b"Copyright" in out[1], "Original attribution moved")
            for first, last in PLAN["slices"][name]:
                require(2 < first <= last <= len(lines), "Upstream line range changed")
                out.append(f'#line {first} "{PLAN["path"]}/{name}"\n'.encode())
                out.extend(lines[first - 1:last])
            data = b"".join(out)
        path.write_bytes(data)
    (directory / "BSD-3-Clause-Clear").write_bytes(
        upstream.read("mediatek/linux", "LICENSES/preferred/BSD-3-Clause-Clear"))


def firmware():
    fw = PLAN["firmware"]
    require(fw["revision"] == upstream.revision("mediatek/wifi"), "Wi-Fi firmware revision mismatch")
    license_text = upstream.read("mediatek/wifi", fw["license_path"])
    for item in fw["files"]:
        raw = upstream.read("mediatek/wifi", item["path"])
        require(len(raw) == item["size"] and sha256(raw) == item["sha256"],
                "MT7922 firmware differs from manifest")
    return sha256(license_text)


def save(name, item):
    (OUT / name).write_text(json.dumps(item, indent=2, ensure_ascii=False) + "\n")


def check():
    OUT.mkdir(parents=True, exist_ok=True)
    current, files = inventory(PLAN["revision"])
    save("inventory.json", current)
    listed = [name for names in PLAN["groups"].values() for name in names]
    current_c = {n for n in files if n.endswith(".c")}
    require(len(listed) == len(set(listed)) and set(listed) == current_c,
            "Kbuild groups differ from the reuse inventory. See build/mt76/inventory.json")
    print(f"MT7922 PCIe: {len(listed)} C files, {len(current['direct_external_includes'])} external headers. "
          f"Calls outside the scan samples still need review")
    observer = replay.compile_runner(OUT, "observed")
    headers = OUT / "current"
    prepare_scan(files, headers, PLAN["revision"])
    run("clang", "-std=gnu11", "-DWA_HOST_TEST", "-O1", *WARN, *SAN, "-I", headers,
        "tests/wifi/vendors/mediatek/mt76/scan.c", "-o", headers / "scan")
    replay.observe(headers / "scan", observer)
    save("firmware.json", {"firmware_license_sha256": firmware()})
    return {"current": current["revision"], "c_files": len(listed),
            "headers": len(current["direct_external_includes"])}
