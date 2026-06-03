#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Vendor a Semgrep Community rules snapshot into the package.

Usage examples:
  python scripts/vendor_semgrep_rules.py --source ~/Downloads/semgrep-rules-develop.zip
  python scripts/vendor_semgrep_rules.py --source ./semgrep-rules

This script intentionally copies Community repository YAML files into
forge_sentinel/semgrep_rules/community_snapshot/ so the default
Community scan can run offline after installation.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "forge_sentinel" / "semgrep_rules" / "community_snapshot"
MANIFEST = ROOT / "forge_sentinel" / "semgrep_rules" / "manifests" / "semgrep-community-snapshot.json"
NOTICE = ROOT / "THIRD_PARTY_NOTICES.md"

DEFAULT_ARCHIVE_URL = "https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.zip"
# Directory allow-list is intentionally broad: the upstream repository adds new
# language/framework folders over time. We copy YAML/YML files that look like
# Semgrep rule files (contain a top-level-ish ``rules:`` key) and exclude tests,
# fixtures, tooling, CI metadata, and Agent/MCP/AI-specific upstream rules.
# Agent/MCP-specific security content is reserved for commercial Pro/Team packs.
EXCLUDE_PARTS = {
    ".git",
    ".github",
    "ai",
    "scripts",
    "stats",
    "tests",
    "test",
    "fixtures",
    "fixture",
    "__pycache__",
    "node_modules",
    "vendor",
}
EXCLUDE_FILENAMES = {
    ".pre-commit-config.yaml",
    "template.yaml",
}


def run(cmd: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True)
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def resolve_source(source: str | None, work: Path) -> Path:
    if source:
        p = Path(source).expanduser().resolve()
        if not p.exists():
            raise SystemExit(f"Source not found: {p}")
    else:
        p = work / "semgrep-rules.zip"
        print(f"[vendor] Downloading {DEFAULT_ARCHIVE_URL}")
        urllib.request.urlretrieve(DEFAULT_ARCHIVE_URL, p)

    if p.is_dir():
        return p
    if zipfile.is_zipfile(p):
        out = work / "extracted"
        out.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(p) as zf:
            zf.extractall(out)
        dirs = [x for x in out.iterdir() if x.is_dir()]
        if len(dirs) == 1:
            return dirs[0]
        for d in dirs:
            if d.name.startswith("semgrep-rules"):
                return d
        raise SystemExit("Could not locate semgrep-rules directory inside zip")
    raise SystemExit("Source must be a directory or .zip archive")


def looks_like_semgrep_rule(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return False
    # Semgrep rule files use a top-level ``rules:`` key. Keep this simple and
    # dependency-free; full schema validation is handled by validate_semgrep_rules.py.
    return any(line.strip() == "rules:" for line in text.splitlines()[:80])


def should_copy(path: Path, repo_root: Path) -> bool:
    rel = path.relative_to(repo_root)
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return False
    if path.name in EXCLUDE_FILENAMES:
        return False
    if path.name.endswith((".test.yaml", ".test.yml")):
        return False
    if any(part in EXCLUDE_PARTS for part in rel.parts):
        return False
    return looks_like_semgrep_rule(path)


def copy_rules(repo_root: Path) -> list[str]:
    if DEST.exists():
        shutil.rmtree(DEST)
    DEST.mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file() or not should_copy(path, repo_root):
            continue
        rel = path.relative_to(repo_root)
        target = DEST / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        copied.append(str(rel).replace("\\", "/"))
    return copied


def write_manifest(repo_root: Path, copied: list[str]) -> None:
    commit = run(["git", "rev-parse", "HEAD"], repo_root) if (repo_root / ".git").exists() else None
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": "https://github.com/semgrep/semgrep-rules",
        "type": "Semgrep Community Edition rules snapshot",
        "license": "Semgrep Rules License v1.0",
        "commit": commit,
        "vendored_at": dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "included_paths": "all upstream YAML/YML files that look like Semgrep CE rule files, excluding tests/fixtures/tooling and upstream ai/ Agent/MCP rules",
        "rule_files": len(copied),
        "status": "vendored",
        "note": "This snapshot includes copied YAML/YML Semgrep Community rule files only. Semgrep Pro rules and Agent/MCP commercial-pack rules are not intentionally included.",
    }
    MANIFEST.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def copy_license(repo_root: Path) -> None:
    lines = [
        "# Third-party notices\n\n",
        "## Semgrep Community Edition rules snapshot\n\n",
        "This project vendors a snapshot of `semgrep/semgrep-rules`, maintained by Semgrep and the community. ",
        "The upstream repository describes these as Semgrep Community Edition rules distributed under the Semgrep Rules License v1.0.\n\n",
        "Source: https://github.com/semgrep/semgrep-rules\n\n",
    ]
    license_file = repo_root / "LICENSE"
    if license_file.exists():
        lines.append("### Upstream LICENSE excerpt/file\n\n")
        lines.append("```text\n")
        lines.append(license_file.read_text(encoding="utf-8", errors="ignore")[:20000])
        lines.append("\n```\n")
    NOTICE.write_text("".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", help="Path to semgrep-rules directory or downloaded semgrep-rules zip. If omitted, downloads develop.zip.")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="vendor-semgrep-rules-") as td:
        repo_root = resolve_source(args.source, Path(td))
        copied = copy_rules(repo_root)
        if not copied:
            raise SystemExit("No YAML/YML rules copied. Check source archive layout.")
        write_manifest(repo_root, copied)
        copy_license(repo_root)
        print(f"[vendor] Copied {len(copied)} Semgrep Community rule files into {DEST}")
        print(f"[vendor] Wrote manifest: {MANIFEST}")
        print(f"[vendor] Wrote notices: {NOTICE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
