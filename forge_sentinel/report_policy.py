#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Report filtering, baselines, ignore rules, and CI exit policy."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .config import SEVERITY_ORDER


Severity = str


def severity_rank(value: str) -> int:
    return SEVERITY_ORDER.get(str(value or "info").lower(), 0)


def severity_at_least(value: str, threshold: str) -> bool:
    threshold = str(threshold or "none").lower()
    if threshold in {"", "none", "off", "false"}:
        return False
    return severity_rank(value) >= severity_rank(threshold)


def normalize_path(path: str) -> str:
    return str(path or "").replace("\\", "/").strip("/")


def finding_key(finding: Dict[str, Any]) -> str:
    """Stable enough key for baselines across report formats.

    The key intentionally avoids absolute project roots. It uses the relative file
    path, first line, issue type, and CWE so a baseline created on one machine can
    still work on another clone path.
    """
    raw = "|".join([
        normalize_path(str(finding.get("file_path") or "")),
        str(finding.get("start_line") or 0),
        str(finding.get("issue_type") or ""),
        str(finding.get("cwe") or ""),
    ])
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


def attach_finding_keys(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        item.setdefault("finding_key", finding_key(item))
        out.append(item)
    return out


def load_baseline(path: Optional[Path]) -> Set[str]:
    if not path or not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return set()
    if isinstance(data, list):
        return {str(x) for x in data if isinstance(x, str)}
    if isinstance(data, dict):
        if isinstance(data.get("finding_keys"), list):
            return {str(x) for x in data["finding_keys"]}
        if isinstance(data.get("findings"), list):
            keys = set()
            for item in data["findings"]:
                if isinstance(item, str):
                    keys.add(item)
                elif isinstance(item, dict):
                    keys.add(str(item.get("finding_key") or finding_key(item)))
            return keys
    return set()


def write_baseline_file(path: Path, findings: List[Dict[str, Any]], *, project: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    keyed = attach_finding_keys(findings)
    payload = {
        "version": 1,
        "project": project,
        "finding_keys": sorted({str(f["finding_key"]) for f in keyed}),
        "findings": [
            {
                "finding_key": f["finding_key"],
                "severity": f.get("severity"),
                "issue_type": f.get("issue_type"),
                "file_path": normalize_path(str(f.get("file_path") or "")),
                "start_line": f.get("start_line"),
                "cwe": f.get("cwe"),
            }
            for f in keyed
        ],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _clean_ignore_lines(path: Optional[Path]) -> List[str]:
    if not path or not path.exists():
        return []
    lines: List[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def _match_path_line(pattern: str, file_path: str, line: int) -> bool:
    # pattern can be foo/bar.py or foo/bar.py:123. Use glob matching.
    if ":" in pattern:
        maybe_path, maybe_line = pattern.rsplit(":", 1)
        if maybe_line.isdigit():
            return fnmatch.fnmatch(file_path, maybe_path) and int(maybe_line) == int(line or 0)
    return fnmatch.fnmatch(file_path, pattern)


def is_ignored(finding: Dict[str, Any], ignore_lines: List[str]) -> Tuple[bool, Optional[str]]:
    file_path = normalize_path(str(finding.get("file_path") or ""))
    issue = str(finding.get("issue_type") or "")
    cwe = str(finding.get("cwe") or "")
    key = str(finding.get("finding_key") or finding_key(finding))
    line = int(finding.get("start_line") or 0)
    evidence = " ".join(str(x) for x in (finding.get("evidence") or []))

    for pattern in ignore_lines:
        lower = pattern.lower()
        if lower.startswith("finding:") and fnmatch.fnmatch(key, pattern.split(":", 1)[1].strip()):
            return True, pattern
        if lower.startswith("issue:") and fnmatch.fnmatch(issue.lower(), pattern.split(":", 1)[1].strip().lower()):
            return True, pattern
        if lower.startswith("cwe:") and fnmatch.fnmatch(cwe.lower(), pattern.split(":", 1)[1].strip().lower()):
            return True, pattern
        if lower.startswith("rule:") and fnmatch.fnmatch(evidence.lower(), pattern.split(":", 1)[1].strip().lower()):
            return True, pattern
        if _match_path_line(pattern, file_path, line):
            return True, pattern
    return False, None


def apply_report_policy(
    findings: List[Dict[str, Any]],
    *,
    min_severity: str = "info",
    baseline_file: Optional[Path] = None,
    ignore_file: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    keyed = attach_finding_keys(findings)
    baseline = load_baseline(baseline_file)
    ignore_lines = _clean_ignore_lines(ignore_file)

    kept: List[Dict[str, Any]] = []
    stats = {
        "input_findings": len(keyed),
        "filtered_below_min_severity": 0,
        "filtered_by_baseline": 0,
        "filtered_by_ignore_file": 0,
        "min_severity": min_severity,
        "baseline_file": str(baseline_file) if baseline_file else None,
        "ignore_file": str(ignore_file) if ignore_file else None,
    }
    for finding in keyed:
        if min_severity and min_severity != "info" and severity_rank(str(finding.get("severity") or "info")) < severity_rank(min_severity):
            stats["filtered_below_min_severity"] += 1
            continue
        if baseline and str(finding["finding_key"]) in baseline:
            stats["filtered_by_baseline"] += 1
            continue
        ignored, reason = is_ignored(finding, ignore_lines)
        if ignored:
            stats["filtered_by_ignore_file"] += 1
            continue
        kept.append(finding)
    stats["output_findings"] = len(kept)
    return kept, stats


def should_fail(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    fail_on = str(fail_on or "none").lower()
    if fail_on in {"", "none", "off", "false"}:
        return False
    return any(severity_at_least(str(f.get("severity") or "info"), fail_on) for f in findings)



def severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        sev = str(finding.get("severity") or "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
    counts["high_or_critical"] = counts["high"] + counts["critical"]
    return counts


def policy_failure_reasons(
    findings: List[Dict[str, Any]],
    *,
    fail_on: str = "none",
    fail_on_new: str = "none",
    max_findings: Optional[int] = None,
    max_high: Optional[int] = None,
    max_critical: Optional[int] = None,
) -> List[str]:
    """Return human-readable CI failure reasons after all report filters.

    Baseline and ignore filtering already happen in apply_report_policy(), so the
    input here represents new/reported findings. This makes --fail-on-new an
    explicit CI-friendly alias for teams that baseline existing findings.
    """
    reasons: List[str] = []
    if should_fail(findings, fail_on):
        reasons.append(f"reported finding meets --fail-on {fail_on}")
    if should_fail(findings, fail_on_new):
        reasons.append(f"new/reported finding meets --fail-on-new {fail_on_new}")
    counts = severity_counts(findings)
    if max_findings is not None and len(findings) > max_findings:
        reasons.append(f"reported findings {len(findings)} > --max-findings {max_findings}")
    if max_high is not None and counts["high_or_critical"] > max_high:
        reasons.append(f"high+critical findings {counts['high_or_critical']} > --max-high {max_high}")
    if max_critical is not None and counts["critical"] > max_critical:
        reasons.append(f"critical findings {counts['critical']} > --max-critical {max_critical}")
    return reasons
