#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Report builder for generating security scan reports.

Supports Markdown, TXT, HTML, JSON, and SARIF output formats.
"""

from __future__ import annotations

import html as html_mod
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ..config import SEVERITY_ORDER


class ReportBuilder:
    """Builds security scan reports in multiple formats."""

    def __init__(self, run_dir: Path, root: Path, model: str, graph: str):
        self.run_dir = run_dir
        self.root = root
        self.model = model
        self.graph = graph

    def build(
        self,
        findings: List[Dict[str, Any]],
        candidates_count: int,
        files_count: int,
        formats: Tuple[str, ...],
        policy_stats: Dict[str, Any] | None = None,
    ) -> None:
        findings = sorted(
            findings,
            key=lambda f: (
                SEVERITY_ORDER.get(str(f.get("severity") or "info").lower(), 0),
                float(f.get("confidence") or 0),
                str(f.get("file_path") or ""),
            ),
            reverse=True,
        )
        rep = self.run_dir / "reports"
        rep.mkdir(parents=True, exist_ok=True)
        report_summary = self.summary_stats(findings)
        policy_stats = policy_stats or {}
        md = self.markdown(findings, candidates_count, files_count, report_summary, policy_stats)
        summary = {
            "project": str(self.root),
            "model": self.model,
            "graph": self.graph,
            "files": files_count,
            "candidates": candidates_count,
            "findings": len(findings),
            "by_severity": report_summary["by_severity"],
            "top_files": report_summary["top_files"],
            "top_cwe": report_summary["top_cwe"],
            "policy": policy_stats,
        }

        if "md" in formats:
            (rep / "report.md").write_text(md, encoding="utf-8")
        if "txt" in formats:
            (rep / "report.txt").write_text(re.sub(r"[#`*_]", "", md), encoding="utf-8")
        if "html" in formats:
            html_content = (
                "<html><meta charset='utf-8'><body><pre style='white-space:pre-wrap'>"
                + html_mod.escape(md)
                + "</pre></body></html>"
            )
            (rep / "report.html").write_text(html_content, encoding="utf-8")
        if "json" in formats:
            (rep / "report.json").write_text(
                json.dumps({"summary": summary, "findings": findings}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        if "sarif" in formats:
            (rep / "report.sarif").write_text(
                json.dumps(self.sarif(findings), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

    def summary_stats(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        by_severity = Counter(str(f.get("severity") or "info").lower() for f in findings)
        by_file = Counter(str(f.get("file_path") or "unknown") for f in findings)
        by_cwe = Counter()
        for f in findings:
            cwe_raw = str(f.get("cwe") or "")
            for item in re.split(r"[,;\s]+", cwe_raw):
                item = item.strip()
                if item.startswith("CWE-"):
                    by_cwe[item] += 1
        return {
            "by_severity": dict(sorted(by_severity.items(), key=lambda kv: kv[0])),
            "top_files": by_file.most_common(10),
            "top_cwe": by_cwe.most_common(10),
        }

    def markdown(
        self,
        findings: List[Dict[str, Any]],
        candidates_count: int,
        files_count: int,
        report_summary: Dict[str, Any] | None = None,
        policy_stats: Dict[str, Any] | None = None,
    ) -> str:
        report_summary = report_summary or self.summary_stats(findings)
        policy_stats = policy_stats or {}
        parts = [
            "# ForgeSentinel Community Report",
            "",
            "## Summary",
            f"- Project: `{self.root}`",
            f"- Model: `{self.model}`",
            f"- Graph: `{self.graph}`",
            f"- Files: `{files_count}`",
            f"- Candidates: `{candidates_count}`",
            f"- Reported Findings: `{len(findings)}`",
            "",
            "## Risk Summary",
            "",
        ]
        by_severity = report_summary.get("by_severity", {})
        if by_severity:
            for sev in ("critical", "high", "medium", "low", "info"):
                if sev in by_severity:
                    parts.append(f"- {sev}: `{by_severity[sev]}`")
        else:
            parts.append("No findings reported.")

        top_files = report_summary.get("top_files", [])
        if top_files:
            parts += ["", "## Top Risky Files", ""]
            for file_path, count in top_files[:10]:
                parts.append(f"- `{file_path}`: {count}")

        top_cwe = report_summary.get("top_cwe", [])
        if top_cwe:
            parts += ["", "## Top CWE", ""]
            for cwe, count in top_cwe[:10]:
                parts.append(f"- `{cwe}`: {count}")

        if policy_stats:
            if policy_stats.get("quality_mode"):
                parts += ["", "## Report Quality Mode", ""]
                for key in (
                    "quality_mode", "quality_input_findings", "quality_output_findings",
                    "filtered_by_quality", "filtered_audit_only",
                    "filtered_duplicate_audit", "filtered_known_false_positive",
                    "clustered_nearby",
                ):
                    if key in policy_stats:
                        parts.append(f"- {key}: `{policy_stats[key]}`")
                if policy_stats.get("quality_mode") == "default":
                    parts.append("- tip: run with `--audit` to include medium audit findings, or `--paranoid` to include every structural rule match.")

            parts += ["", "## Policy Filters", ""]
            for key in (
                "input_findings", "filtered_below_min_severity",
                "filtered_by_baseline", "filtered_by_ignore_file", "output_findings",
            ):
                if key in policy_stats:
                    parts.append(f"- {key}: `{policy_stats[key]}`")
            if policy_stats.get("baseline_file"):
                parts.append(f"- baseline_file: `{policy_stats['baseline_file']}`")
            if policy_stats.get("ignore_file"):
                parts.append(f"- ignore_file: `{policy_stats['ignore_file']}`")

        parts += ["", "## Findings", ""]
        if not findings:
            parts.append("No findings reported.")
        else:
            for i, f in enumerate(findings, 1):
                parts += [
                    f"### F-{i:05d}: {f.get('issue_type')}",
                    f"- Finding Key: `{f.get('finding_key', '')}`",
                    f"- Status: `{f.get('status', 'confirmed')}`",
                    f"- Severity: `{f.get('severity')}`",
                    f"- Confidence: `{f.get('confidence')}`",
                    f"- File: `{f.get('file_path')}`",
                    f"- Lines: `{f.get('start_line')}-{f.get('end_line')}`",
                    f"- CWE: `{f.get('cwe')}`",
                    f"- Rules: `{', '.join(f.get('rules_used') or f.get('skills_used') or [])}`",
                    f"- Related detections: `{len((f.get('related_detections') or {}).get('rules_used') or (f.get('related_detections') or {}).get('skills_used') or [])}`",
                    *(
                        [f"- Clustered nearby matches: `{(f.get('quality') or {}).get('clustered_nearby')}`"]
                        if (f.get('quality') or {}).get('clustered_nearby') else []
                    ),
                    "",
                    "```",
                    str(f.get("vulnerable_snippet") or ""),
                    "```",
                    "",
                    str(f.get("reason") or ""),
                    "",
                ]
        return "\n".join(parts)

    def sarif(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        rules: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []
        for idx, f in enumerate(findings, 1):
            rule_id = str(f.get("issue_type") or "security-finding").lower().replace(" ", "-")
            rules.setdefault(rule_id, {
                "id": rule_id,
                "name": str(f.get("issue_type") or "Security Finding"),
                "shortDescription": {"text": str(f.get("issue_type") or "Security Finding")},
                "fullDescription": {"text": str(f.get("reason") or "")[:1000]},
                "properties": {"cwe": str(f.get("cwe") or ""), "status": str(f.get("status") or "confirmed")},
            })
            level = "error" if str(f.get("severity") or "").lower() in {"critical", "high"} else "warning"
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(f.get("reason") or f.get("issue_type") or "Security finding")[:2000]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(f.get("file_path") or "")},
                        "region": {
                            "startLine": int(f.get("start_line") or 1),
                            "endLine": int(f.get("end_line") or f.get("start_line") or 1),
                        },
                    }
                }],
                "properties": {
                    "confidence": f.get("confidence"),
                    "status": f.get("status", "confirmed"),
                    "finding_key": f.get("finding_key"),
                    "related_detections": f.get("related_detections"),
                },
            })
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "ForgeSentinel Community",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }],
        }
