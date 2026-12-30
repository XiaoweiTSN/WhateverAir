#!/usr/bin/env python3
"""Build and release WhateverAir and WhateverBT offline or inspect their status."""
import argparse
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import vendors
from tools.core import common


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choices = (*vendors.NAMES, "all")
    parser.add_argument("--vendor", choices=choices, default=vendors.DEFAULT)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("fetch", help="Fetch and verify pinned public dependencies")
    sub.add_parser("test", help="Run all offline tests")
    build = sub.add_parser("build", help="Build and verify selected modules")
    build.add_argument("--target", choices=("wifi", "bt", "all"), default="all")
    build.add_argument("--config", choices=("release", "debug", "both"), default="release")
    release = sub.add_parser("release", help="Run all tests and package both configurations")
    release.add_argument("--version", default=common.VERSION)
    sub.add_parser("reproduce", help="Rebuild from a clean HEAD export and compare release files")
    status = sub.add_parser("status", help="Inspect both modules without changing their state")
    status.add_argument("--watch", action="store_true")
    for command in sub.choices.values():
        command.add_argument("--vendor", choices=choices, default=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.action == "status":
        from tools.core import status
        return status.check(args.watch, args.vendor)

    common.prepare()
    if args.action == "fetch":
        from tools.core import upstream
        for source in upstream.sources(args.vendor):
            print(source, upstream.revision(source), upstream.prepare(source), flush=True)
    elif args.action == "test":
        from tools.core import verify
        verify.test(args.vendor)
    elif args.action == "reproduce":
        from tools.core import reproduce
        reproduce.check(args.vendor)
    else:
        from tools.core import distribution
        if args.action == "build":
            distribution.build(args.target, args.config, args.vendor)
        else:
            distribution.release(args.version, args.vendor)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Command failed: {error}")
