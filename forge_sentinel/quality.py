#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Product-quality filtering for Semgrep-only Community reports.

The scan engine should still collect all structural matches. The public report,
however, must not overwhelm users with low-signal audit findings by default.
This module keeps the default report focused while preserving full traceability
through --audit and --paranoid modes.
"""

from __future__ import annotations

import copy
import re
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Tuple

from .config import SEVERITY_ORDER


HIGH_SIGNAL_RULE_PARTS = {
    # Code execution / process execution
    "python-eval-exec",
    "dynamic_code_execution",
    "dangerous-subprocess-use-audit",
    "dangerous-asyncio-create-exec-audit",
    "command_execution",
    "command-injection",
    "os-command",
    "shell-injection",
    # Injection / dangerous web sinks
    "sql-injection",
    "sql_injection",
    "ssrf",
    "template-injection",
    "xss",
    "deserialization",
    "pickle",
    "yaml-load",
    # Secrets / crypto / auth bypass
    "secret",
    "credential",
    "hardcoded",
    "jwt",
    "tls",
    "crypto",
}

AUDIT_ONLY_RULE_PARTS = {
    "path_file_access",
    "path-traversal-open",
    "path-traversal-shutil",
    "non-literal-import",
    "dynamic-urllib-use-detected",
    "insecure_random",
    "insecure-random",
    "eval-detected",
    "exec-detected",
    "subprocess-import",
    "import-subprocess",
    "use-defusedcsv",
}

DUPLICATE_RULE_PARTS = {
    # These usually duplicate the local-core dynamic_code_execution finding.
    "eval-detected",
    "exec-detected",
}


ISSUE_TITLES = [
    (("python-eval-exec", "dynamic_code_execution", "eval-detected", "exec-detected"), "Dynamic Code Execution"),
    (("dangerous-subprocess-use-audit", "dangerous-asyncio-create-exec-audit", "command_execution", "python-os-system"), "Process Execution / Command Injection Audit"),
    (("path_file_access", "path-traversal-open", "path-traversal-shutil"), "File Path Access Audit"),
    (("non-literal-import",), "Dynamic Import Audit"),
    (("dynamic-urllib-use-detected",), "Dynamic URL Fetch Audit"),
    (("insecure_random", "insecure-random"), "Insecure Randomness Audit"),
    (("weak-crypto", "crypto", "md5", "sha1"), "Weak Cryptography"),
    (("ssrf",), "Server-Side Request Forgery"),
    (("sql",), "SQL Injection"),
]


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return " ".join(_as_text(v) for v in value)
    if isinstance(value, dict):
        return " ".join(_as_text(v) for v in value.values())
    return str(value)


def finding_rule_text(finding: Dict[str, Any]) -> str:
    related = finding.get("related_detections") or {}
    return " ".join(
        [
            _as_text(finding.get("rules_used")),
            _as_text(finding.get("skills_used")),
            _as_text(related.get("rule_id")),
            _as_text(related.get("rules_used")),
            _as_text(finding.get("evidence")),
            _as_text(finding.get("issue_type")),
        ]
    ).lower()


def has_rule_part(finding: Dict[str, Any], parts: Iterable[str]) -> bool:
    text = finding_rule_text(finding)
    return any(part.lower() in text for part in parts)


def normalize_cwe_value(raw: Any) -> str:
    """Normalize Semgrep CWE metadata into stable `CWE-123` tokens."""
    values: List[str] = []
    if isinstance(raw, (list, tuple, set)):
        source = [str(x) for x in raw]
    else:
        source = [str(raw or "")]
    for item in source:
        for match in re.findall(r"CWE-\d+", item, flags=re.I):
            token = match.upper()
            if token not in values:
                values.append(token)
    return ", ".join(values)


def normalize_title(finding: Dict[str, Any]) -> str:
    text = finding_rule_text(finding)
    for parts, title in ISSUE_TITLES:
        if any(part in text for part in parts):
            return title
    title = str(finding.get("issue_type") or "Security Finding").strip()
    title = re.sub(r"\s+", " ", title)
    # Trim noisy Semgrep prose, but keep meaningful custom titles.
    title = title.split(". ", 1)[0].strip()
    if len(title) > 96:
        title = title[:93].rstrip() + "..."
    return title or "Security Finding"


def quality_category(finding: Dict[str, Any]) -> str:
    text = finding_rule_text(finding)
    if any(part in text for part in ("python-eval-exec", "dynamic_code_execution", "eval-detected", "exec-detected")):
        return "dynamic-code-execution"
    if any(part in text for part in ("dangerous-subprocess", "command_execution", "python-os-system", "create_subprocess")):
        return "process-execution"
    if any(part in text for part in ("path_file_access", "path-traversal-open", "path-traversal-shutil")):
        return "file-path-audit"
    if "non-literal-import" in text:
        return "dynamic-import"
    if "dynamic-urllib" in text:
        return "dynamic-url-fetch"
    if any(part in text for part in ("insecure_random", "insecure-random")):
        return "insecure-randomness"
    if "ssrf" in text:
        return "ssrf"
    if "sql" in text:
        return "sql-injection"
    return normalize_title(finding).lower().replace(" ", "-")[:80]


def is_fixed_clear_command(finding: Dict[str, Any]) -> bool:
    snippet = str(finding.get("vulnerable_snippet") or "").replace("'", '"')
    compact = re.sub(r"\s+", "", snippet.lower())
    return (
        "os.system(\"cls\"ifos.name==\"nt\"else\"clear\")" in compact
        or "os.system(\"clear\")" in compact
        or "os.system(\"cls\")" in compact
    )


def is_duplicate_audit_rule(finding: Dict[str, Any]) -> bool:
    return has_rule_part(finding, DUPLICATE_RULE_PARTS)


def is_audit_only(finding: Dict[str, Any]) -> bool:
    return has_rule_part(finding, AUDIT_ONLY_RULE_PARTS)


def is_high_signal(finding: Dict[str, Any]) -> bool:
    sev = str(finding.get("severity") or "info").lower()
    if sev in {"critical", "high"} and not is_audit_only(finding):
        return True
    return has_rule_part(finding, HIGH_SIGNAL_RULE_PARTS) and sev in {"critical", "high"}


def _severity_rank(finding: Dict[str, Any]) -> int:
    return SEVERITY_ORDER.get(str(finding.get("severity") or "info").lower(), 0)


def normalize_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for f in findings:
        item = copy.deepcopy(f)
        item["issue_type"] = normalize_title(item)
        item["cwe"] = normalize_cwe_value(item.get("cwe"))
        item.setdefault("quality", {})
        item["quality"].setdefault("category", quality_category(item))
        normalized.append(item)
    return normalized


def cluster_nearby_findings(findings: List[Dict[str, Any]], *, window: int = 10) -> Tuple[List[Dict[str, Any]], int]:
    """Collapse nearby matches in the same file/category into one report item."""
    ordered = sorted(
        findings,
        key=lambda f: (
            str(f.get("file_path") or ""),
            quality_category(f),
            int(f.get("start_line") or 0),
            -_severity_rank(f),
            -float(f.get("confidence") or 0),
        ),
    )
    kept: List[Dict[str, Any]] = []
    suppressed = 0

    for item in ordered:
        file_path = str(item.get("file_path") or "")
        category = quality_category(item)
        line = int(item.get("start_line") or 0)
        target = None
        for existing in reversed(kept):
            if str(existing.get("file_path") or "") != file_path:
                continue
            if quality_category(existing) != category:
                continue
            existing_line = int(existing.get("start_line") or 0)
            existing_end = int(existing.get("end_line") or existing_line or 0)
            if abs(line - existing_line) <= window or (existing_line <= line <= existing_end + window):
                target = existing
                break
        if target is None:
            kept.append(item)
            continue

        suppressed += 1
        # Prefer the more severe/higher-confidence item as the visible representative.
        replace = (_severity_rank(item), float(item.get("confidence") or 0)) > (
            _severity_rank(target), float(target.get("confidence") or 0)
        )
        representative = item if replace else target
        secondary = target if replace else item
        if replace:
            idx = kept.index(target)
            kept[idx] = representative
            target = representative
        rd = dict(target.get("related_detections") or {})
        rd["clustered_nearby"] = int(rd.get("clustered_nearby") or 0) + 1
        rd.setdefault("clustered_rules", [])
        for rule in (secondary.get("rules_used") or []):
            if rule not in rd["clustered_rules"]:
                rd["clustered_rules"].append(rule)
        target["related_detections"] = rd
        target["end_line"] = max(int(target.get("end_line") or line), int(secondary.get("end_line") or line))
        quality = dict(target.get("quality") or {})
        quality["clustered_nearby"] = int(quality.get("clustered_nearby") or 0) + 1
        target["quality"] = quality
    return kept, suppressed


def apply_quality_policy(
    findings: List[Dict[str, Any]],
    *,
    mode: str = "default",
    max_default_findings: int = 25,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Filter and cluster findings for product-grade report quality.

    Modes:
    - default: concise, high-signal findings only.
    - audit: includes audit-oriented medium findings, still suppresses known fixed false positives.
    - paranoid: preserves all structural matches.
    """
    mode = (mode or "default").lower()
    if mode not in {"default", "audit", "paranoid"}:
        mode = "default"

    normalized = normalize_findings(findings)
    stats: Dict[str, Any] = {
        "quality_mode": mode,
        "quality_input_findings": len(normalized),
        "filtered_by_quality": 0,
        "filtered_known_false_positive": 0,
        "filtered_audit_only": 0,
        "filtered_duplicate_audit": 0,
        "clustered_nearby": 0,
        "quality_output_findings": 0,
    }

    if mode == "paranoid":
        stats["quality_output_findings"] = len(normalized)
        return normalized, stats

    selected: List[Dict[str, Any]] = []
    for finding in normalized:
        if is_fixed_clear_command(finding):
            stats["filtered_known_false_positive"] += 1
            continue
        if is_duplicate_audit_rule(finding):
            stats["filtered_duplicate_audit"] += 1
            continue
        if mode == "default":
            if is_audit_only(finding):
                stats["filtered_audit_only"] += 1
                continue
            if not is_high_signal(finding):
                stats["filtered_by_quality"] += 1
                continue
        selected.append(finding)

    clustered, clustered_count = cluster_nearby_findings(selected, window=10)
    stats["clustered_nearby"] = clustered_count

    clustered = sorted(
        clustered,
        key=lambda f: (
            _severity_rank(f),
            float(f.get("confidence") or 0),
            -int(f.get("start_line") or 0),
        ),
        reverse=True,
    )

    if mode == "default" and len(clustered) > max_default_findings:
        stats["filtered_by_quality"] += len(clustered) - max_default_findings
        clustered = clustered[:max_default_findings]

    stats["quality_output_findings"] = len(clustered)
    return clustered, stats
