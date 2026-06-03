#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Refresh vendored Semgrep rule manifest counts and deterministic snapshot hashes."""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_ROOT = ROOT / "forge_sentinel" / "semgrep_rules"
SNAPSHOT_ROOT = RULES_ROOT / "community_snapshot"
MANIFEST_DIR = RULES_ROOT / "manifests"
MANIFEST = MANIFEST_DIR / "semgrep-community-snapshot.json"
VALIDATION_REPORT = MANIFEST_DIR / "semgrep-validation-report.json"


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def active_rule_files(base: Path) -> list[Path]:
    if not base.exists():
        return []
    return sorted(
        [p for p in base.rglob("*") if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}],
        key=lambda p: rel(p).lower(),
    )


def disabled_rule_files(base: Path) -> list[Path]:
    if not base.exists():
        return []
    return sorted([p for p in base.rglob("*.disabled") if p.is_file()], key=lambda p: rel(p).lower())


def hash_files(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for path in paths:
        r = rel(path)
        h.update(r.encode("utf-8"))
        h.update(b"\0")
        h.update(path.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh Semgrep Community snapshot manifest counts.")
    ap.add_argument("--upstream-commit", default=None, help="Optional real upstream semgrep-rules commit SHA.")
    ap.add_argument("--upstream-ref", default="develop")
    args = ap.parse_args()

    MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
    all_active = active_rule_files(RULES_ROOT)
    snapshot_active = active_rule_files(SNAPSHOT_ROOT)
    disabled = disabled_rule_files(RULES_ROOT)
    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    existing = {}
    if MANIFEST.exists():
        try:
            existing = json.loads(MANIFEST.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    manifest = {
        "source": existing.get("source", "https://github.com/semgrep/semgrep-rules"),
        "type": "Semgrep Community Edition rules snapshot",
        "license": "Semgrep Rules License v1.0",
        "upstream_ref": args.upstream_ref,
        "upstream_commit": args.upstream_commit or existing.get("upstream_commit") or existing.get("commit") or "unknown-from-downloaded-archive",
        "vendored_at": existing.get("vendored_at"),
        "manifest_regenerated_at": generated_at,
        "included_paths": existing.get("included_paths", "all upstream YAML/YML files that look like Semgrep CE rule files, excluding tests/fixtures/tooling and upstream ai/ Agent/MCP rules"),
        "snapshot_active_rule_files": len(snapshot_active),
        "packaged_active_rule_files_total": len(all_active),
        "disabled_rule_files": len(disabled),
        "snapshot_content_sha256": hash_files(snapshot_active),
        "packaged_content_sha256": hash_files(all_active),
        "quarantine_policy": "*.disabled files are kept for traceability and are not executed by Semgrep.",
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    existing_report = {}
    if VALIDATION_REPORT.exists():
        try:
            existing_report = json.loads(VALIDATION_REPORT.read_text(encoding="utf-8"))
        except Exception:
            existing_report = {}
    existing_report.update({
        "active_rule_files_after_release_cleanup": len(all_active),
        "packaged_active_rule_files_total": len(all_active),
        "snapshot_active_rule_files": len(snapshot_active),
        "snapshot_active_rule_files_after_release_cleanup": len(snapshot_active),
        "disabled_rule_files": len(disabled),
        "manifest_regenerated_at": generated_at,
    })
    VALIDATION_REPORT.write_text(json.dumps(existing_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"[manifest] active packaged rules: {len(all_active)}")
    print(f"[manifest] active snapshot rules: {len(snapshot_active)}")
    print(f"[manifest] disabled rules: {len(disabled)}")
    print(f"[manifest] wrote {MANIFEST}")
    print(f"[manifest] wrote {VALIDATION_REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
