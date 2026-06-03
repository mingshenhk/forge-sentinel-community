#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One-shot helper: download Semgrep Community rules from GitHub, vendor them, validate, and build a clean zip.

This is intended for the maintainer before uploading the Community edition to GitHub.
It downloads the upstream semgrep/semgrep-rules archive from GitHub and packages a
local/offline snapshot into forge_sentinel/semgrep_rules/community_snapshot/.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT.parent / "forge-sentinel-community-with-semgrep-rules.zip"


def run(cmd: list[str], *, optional: bool = False) -> int:
    print("[run]", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0 and not optional:
        raise SystemExit(proc.returncode)
    return proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", help="Existing semgrep-rules directory or zip. If omitted, downloads GitHub develop.zip.")
    ap.add_argument("--skip-validate", action="store_true", help="Skip Semgrep validation. Not recommended for release.")
    ap.add_argument("--strict-validate", action="store_true", help="Fail on invalid upstream community rules instead of quarantining them.")
    ap.add_argument("--skip-tests", action="store_true", help="Skip Python unit tests. Not recommended for release.")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Final release zip path")
    args = ap.parse_args()

    vendor_cmd = [sys.executable, "scripts/vendor_semgrep_rules.py"]
    if args.source:
        vendor_cmd += ["--source", args.source]
    run(vendor_cmd)

    if not args.skip_validate:
        validate_cmd = [sys.executable, "scripts/validate_semgrep_rules.py"]
        if args.strict_validate:
            validate_cmd.append("--strict")
        else:
            validate_cmd.append("--quarantine-invalid")
        run(validate_cmd)

    run([sys.executable, "-m", "compileall", "-q", "forge_sentinel", "tests", "scripts"])

    if not args.skip_tests:
        run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])

    run([sys.executable, "scripts/build_release_zip.py", "--out", args.out])
    print("[done] Full offline Community package is ready:", Path(args.out).resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
