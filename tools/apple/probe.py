"""Compile kernel Rust objects and inspect local diagnostics."""
import os
import subprocess
from pathlib import Path

from tools.apple import probe_audit
from tools.core.common import output, require, run


def host_object(directory, source, cfg=()):
    # Use the host architecture for simulation. Separate objects and rlibs so ARM tests cannot link x86 kernel code.
    flags = ("rustc", "--edition=2024", "-Dwarnings", "-Cpanic=abort", "-O", "--out-dir", directory)
    library = directory / "libwhateverair_core.rlib"
    if not library.exists():
        run(*flags, "--crate-type=rlib", "--crate-name=whateverair_core", "wifi/core/lib.rs")
    run(*flags, "--crate-type=lib", "--emit=obj", "--extern", f"whateverair_core={library}", *cfg, source)
    return directory / (Path(source).stem + ".o")


def rust_object(directory, source, *, core=False, cfg=()):
    env = dict(os.environ, MACOSX_DEPLOYMENT_TARGET="26.0")
    flags = ("rustc", "--edition=2024", "--target", "x86_64-apple-darwin", "-Dwarnings", "-Cpanic=abort",
             "-Cno-redzone=yes", "-Ccode-model=kernel", "-Cno-vectorize-loops",
             "-Cno-vectorize-slp", "-Cjump-tables=no", "-Cforce-frame-pointers=yes", "-Copt-level=2",
             "-Ccodegen-units=1", "--out-dir", directory)
    deps = []
    if core:
        if not (directory / "libwhateverair_core.rlib").exists():
            run(*flags, "--crate-type=rlib", "--crate-name=whateverair_core", "wifi/core/lib.rs", env=env)
        deps = ["--extern", f"whateverair_core={directory}/libwhateverair_core.rlib"]
    run(*flags, "--crate-type=lib", "--emit=obj,llvm-ir", *deps, *cfg, source, env=env)
    obj = directory / (Path(source).stem + ".o")
    probe_audit.check_integer_code(output("objdump", "-d", "--no-show-raw-insn", obj), source)


def diagnostics(bundle):
    # Some kmutil versions return zero even on errors. Evaluate dependencies and authentication separately.
    result = run("kmutil", "print-diagnostics", "-p", bundle, stdout=subprocess.PIPE,
                 stderr=subprocess.STDOUT, text=True).stdout
    return classify(result)


def classify(result):
    require("Dependencies: OK" in result.splitlines(), "kmutil did not confirm module dependencies")
    warnings = set()
    for raw in result.splitlines():
        line = raw.strip()
        if line.startswith("Filesystem error: Invalid ownership"):
            warnings.add("Local file ownership does not meet loading requirements")
        elif "Authenticating extension failed: Bad code signature" in line:
            warnings.add("No trusted signature")
        elif line not in ("", "Error:", "Warning:", "Dependencies: OK") and not line.startswith(
                ("No variant specified", "Diagnosing ", "Resolving dependencies")):
            raise ValueError("Unrecognized kmutil diagnostic: " + line)
    require("Error:" not in result or warnings, "Unclassified kmutil error")
    return sorted(warnings)
