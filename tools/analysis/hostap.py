"""Use the same pinned hostap primitives in kernel and host builds. Other authentication code runs only in host tests."""
import json

from tools.core import upstream
from tools.core.common import ROOT, SAN, WARN, require, run

SOURCES = ("sha1-internal.c", "sha1.c", "sha1-prf.c", "sha1-pbkdf2.c",
           "aes-internal.c", "aes-internal-dec.c", "aes-unwrap.c",
           "aes-internal-enc.c", "aes-ccm.c")
HEADERS = ("sha1.h", "sha1_i.h", "md5.h", "crypto.h", "aes.h", "aes_i.h", "aes_wrap.h")


def prepare(work):
    plan = json.loads((ROOT / "upstream/hostap.json").read_text())
    require(plan["revision"] == upstream.revision("hostap"), "hostap revision mismatch")
    folder = work / "primitives"
    paths = ["src/crypto/" + x for x in SOURCES + HEADERS] + [plan["license_path"]]
    hashes = upstream.materialize("hostap", folder, paths)
    require(sorted(paths) == sorted(hashes), "hostap algorithm or license scope changed")
    return folder, hashes


def compile_object(work, folder, kernel=()):
    out = work / ("crypto-kernel.o" if kernel else "crypto-host.o")
    flags = list(kernel) if kernel else ["-DWA_HOST_TEST", "-O1", *SAN, *WARN]
    run("xcrun", "clang", "-std=gnu11", "-Iwifi/protocols/wifi/hostap", "-I", folder / "src/crypto",
        *flags, "-c", "wifi/protocols/wifi/primitives.c", "-o", out)
    return out


def access_point(work):
    from tools.analysis import rsn
    plan = json.loads((ROOT / "upstream/hostap.json").read_text())
    ap = work / "authenticator"
    sources, _ = rsn.materialize(plan, ap)
    # The independent AP builds CCMP frames with wlantest without reading client keys.
    upstream.materialize("hostap", ap,
                    ["src/crypto/aes-ccm.c", "wlantest/ccmp.c", "wlantest/wlantest.h",
                     "wlantest/wlantest_ctrl.h"])
    sources.append(ap / "wlantest/ccmp.c")
    flags = ["-std=gnu11", "-DCONFIG_TESTING_OPTIONS", "-I", ap / "src", "-I", ap / "src/utils",
             *["-D" + define for define in plan["defines"]], "-O1", *SAN]
    run("xcrun", "clang", *flags, *WARN, "-Wno-unused-parameter", "-DWA_HOST_TEST",
        "-c", "tests/wifi/contract/ap.c", "-o", ap / "ap.o")
    run("xcrun", "clang", *flags, "-c", *[p for p in sources if p.parent.name!="rsn_supp"],
        cwd=ap)
    return sorted(ap.glob("*.o"))
