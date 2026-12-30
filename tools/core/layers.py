"""Check explicit production dependencies including inactive branches. Compilation also checks transitive includes."""
import re
from pathlib import Path

from tools.core.common import ROOT, require


SHARED = ("core", "protocols", "bridge")
LAYERS = {
    "protocols": ("protocols",),
    "core": ("protocols", "core"),
    "bridge": SHARED,
    "platform": (*SHARED, "platform"),
    "frontends": (*SHARED, "platform", "frontends"),
    "vendors": (*SHARED, "platform", "vendors"),
    "targets": (*SHARED, "platform", "frontends", "vendors", "targets"),
}
# Targets combine frontends and vendors. Flag reverse dependencies even in diagnostic builds.
SOURCES = {".h", ".hpp", ".c", ".cpp", ".inc", ".rs"}
HEADER = re.compile(r'^[ \t]*#\s*(?:include|import)\s*["<]([^">]+)[">]', re.M)
# These flags select specific builds. Shared code must use capabilities supplied by the target.
BUILD_CHOICE = re.compile(
    r'//[^\n]*|/\*.*?\*/|\b(WA_(?:HT20|VHT80|HE80|TX_BA|RX_BA|RUNTIME_MSI|SCAN_SLICES))\b',
    re.S | re.I)
MODULE = re.compile(
    r'//[^\n]*|/\*.*?\*/|'
    r'(?:#\s*\[\s*(?:cfg_attr\s*\([^\]]*?,\s*)?path\s*=\s*|'
    r'\binclude(?:_str|_bytes)?\s*!\s*[(\[{]\s*)(?:r#*)?"([^"\n]+)"', re.S)


def violations(root, source, text):
    family = source.relative_to(root).parts[0]
    origin = source.relative_to(root / family).parts
    rust = source.suffix == ".rs"
    if origin[0] in SHARED:
        for flag in BUILD_CHOICE.finditer(text):
            if flag[1]:
                line = text.count("\n", 0, flag.start()) + 1
                yield f"{source.relative_to(root)}:{line} references a target build flag {flag[1]}"
    for edge in (MODULE if rust else HEADER).finditer(text):
        if not edge[1]:  # Path examples in Rust comments
            continue
        target = Path(edge[1])
        if not rust and target.parts[:1] == ("tahoe",):
            target = Path("sdk") / target
        local = source.parent / target
        # Rust paths are file-relative. C/C++ can also use -Iwifi and -I. for local headers.
        path = local
        if not rust and target.parts[:1] != ("..",) and not local.exists():
            local_layers = LAYERS if family == "wifi" else ("common", "vendors")
            if target.parts[0] in local_layers:
                base = root / family
            elif family == "bt" and target.parts[0] in LAYERS:
                base = root / "wifi"
            else:
                base = root
            path = base / target
        try:
            dest = path.resolve().relative_to(root).parts
        except ValueError:
            continue
        if dest[:2] == ("sdk", "tahoe"):
            allowed = family == "wifi" and origin[:3] == ("frontends", "apple", "tahoe")
        elif dest[:1] in (("tests",), ("build",)):
            allowed = False
        elif dest[:1] in (("wifi",), ("bt",)):
            if dest[0] != family or len(dest) < 2:
                allowed = False
            elif family == "bt":
                allowed = dest[1] == "common" or (origin[0] == "vendors" and dest[1:3] == origin[:2])
            else:
                allowed = dest[1] in LAYERS[origin[0]]
                if dest[1] in ("vendors", "targets"):
                    allowed = allowed and dest[2:3] == origin[1:2]
        else:
            continue
        if not allowed:
            line = text.count("\n", 0, edge.start()) + 1
            yield f"{source.relative_to(root)}:{line} includes {Path(*dest)}"


def check(*, software=False):
    errors = []
    for family in ("wifi", "bt"):
        for path in sorted((ROOT / family).rglob("*")):
            if software and path.relative_to(ROOT).parts[1] in ("vendors", "targets"):
                continue
            if path.suffix in SOURCES and path.is_file():
                errors.extend(violations(ROOT, path, path.read_text()))
    require(not errors, "Source dependency crosses module boundaries\n" + "\n".join(errors))
