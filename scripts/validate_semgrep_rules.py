#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate packaged Semgrep rule files before release.

This validator is designed for an offline Community release workflow. It avoids
`semgrep validate` because that command may fetch Semgrep's online rule-lint
ruleset. Instead, it runs each active rule file against tiny local sample files
and treats parser/config errors as invalid rules.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_ROOT = ROOT / "forge_sentinel" / "semgrep_rules"
MANIFESTS = RULES_ROOT / "manifests"
REPORT = MANIFESTS / "semgrep-validation-report.json"

PROXY_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
    "ENV_HTTP_PROXY", "ENV_HTTPS_PROXY", "ENV_ALL_PROXY",
)


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in PROXY_KEYS:
        if env.get(key, "") == "":
            env.pop(key, None)
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    env.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    return env


def active_rule_files() -> list[Path]:
    return sorted([*RULES_ROOT.rglob("*.yaml"), *RULES_ROOT.rglob("*.yml")])


def make_targets(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    samples = {
        "test.py": "\n",
        "test.js": "\n",
        "test.ts": "\n",
        "Test.java": "\n",
        "main.go": "\n",
        "test.rb": "\n",
        "test.php": "\n",
        "test.cs": "\n",
        "test.kt": "\n",
        "test.swift": "\n",
        "test.scala": "\n",
        "test.rs": "\n",
        "test.yaml": "{}\n",
        "test.json": "{}\n",
        "main.tf": "\n",
        "Dockerfile": "FROM scratch\n",
        "test.sh": "#!/usr/bin/env bash\n",
        "test.html": "<html></html>\n",
        "test.c": "int main(){return 0;}\n",
    }
    for name, content in samples.items():
        (root / name).write_text(content, encoding="utf-8")
    return root


def check_with_semgrep(semgrep: str, path: Path, target_dir: Path, timeout: int) -> tuple[bool, str]:
    cmd = [
        semgrep,
        "scan",
        "--config", str(path),
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        str(target_dir),
    ]
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=clean_env())
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout}s"
    if proc.returncode not in (0, 1):
        return False, (proc.stderr or proc.stdout or "unknown error")[:2000]
    try:
        data = json.loads(proc.stdout or "{}")
        errors = data.get("errors") or []
        if errors:
            return False, json.dumps(errors[:3], ensure_ascii=False)[:2000]
    except Exception:
        pass
    return True, ""


def quarantine(path: Path) -> Path:
    target = path.with_suffix(path.suffix + ".disabled")
    i = 1
    while target.exists():
        target = path.with_suffix(path.suffix + f".disabled.{i}")
        i += 1
    path.rename(target)
    return target


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quarantine-invalid", action="store_true", help="Rename invalid community_snapshot rules to *.disabled instead of failing the release.")
    ap.add_argument("--strict", action="store_true", help="Fail on every invalid rule, including community snapshot rules.")
    ap.add_argument("--timeout", type=int, default=12, help="Per-rule Semgrep timeout in seconds.")
    ap.add_argument("--skip-semgrep", action="store_true", help="Only perform lightweight file counting/report generation.")
    args = ap.parse_args()

    files = active_rule_files()
    print(f"[validate] active YAML/YML rule files: {len(files)}")
    if not files:
        print("No active Semgrep YAML files found", file=sys.stderr)
        return 2

    semgrep = shutil.which("semgrep") or shutil.which("semgrep.exe")
    failures: list[dict[str, str]] = []
    quarantined: list[dict[str, str]] = []

    if not semgrep:
        print("[validate] Semgrep is not installed; install with: python -m pip install -r requirements.txt")
        if args.skip_semgrep:
            semgrep = ""
        else:
            return 2

    if semgrep and not args.skip_semgrep:
        with tempfile.TemporaryDirectory(prefix="forge-sentinel-semgrep-targets-") as td:
            target_dir = make_targets(Path(td))
            for idx, path in enumerate(files, 1):
                ok, detail = check_with_semgrep(semgrep, path, target_dir, args.timeout)
                if not ok:
                    rel = str(path.relative_to(ROOT)).replace("\\", "/")
                    is_community = "semgrep_rules/community_snapshot" in rel
                    item = {"path": rel, "error": detail[:2000]}
                    if args.quarantine_invalid and is_community and not args.strict:
                        disabled = quarantine(path)
                        item["quarantined_as"] = str(disabled.relative_to(ROOT)).replace("\\", "/")
                        quarantined.append(item)
                    else:
                        failures.append(item)
                if idx % 250 == 0:
                    print(f"[validate] checked {idx}/{len(files)} failures={len(failures)} quarantined={len(quarantined)}")

    active_after = len(active_rule_files())
    disabled = sorted(str(p.relative_to(ROOT)).replace("\\", "/") for p in RULES_ROOT.rglob("*.disabled"))
    payload = {
        "active_rule_files_before": len(files),
        "active_rule_files_after": active_after,
        "disabled_rule_files": len(disabled),
        "quarantined_this_run": quarantined,
        "failures": failures,
        "semgrep_checked": bool(semgrep and not args.skip_semgrep),
    }
    MANIFESTS.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[validate] Wrote report: {REPORT}")
    print(f"[validate] active_after={active_after} disabled_total={len(disabled)} quarantined={len(quarantined)} failures={len(failures)}")

    if failures:
        print("[validate] Invalid required/local rule files:", file=sys.stderr)
        for item in failures[:50]:
            print(f"- {item['path']}: {item['error'][:500]}", file=sys.stderr)
        return 1
    print("[validate] OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
