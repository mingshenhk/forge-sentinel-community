#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Finding validation and normalization.

Validates LLM review findings against the original source code,
normalizes fields, and checks for consistency.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import utils as ut
from ..config import ISSUE_CWE_MAP
from ..models import Candidate


class FindingValidator:
    """Validates and normalizes LLM review findings against source code."""

    def __init__(self, root: Path):
        self.root = root

    def normalize(
        self, c: Candidate, raw: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Normalize raw LLM output into a structured finding."""
        issue = raw.get("issue_type") or c.risk_type
        cwe, owasp = ISSUE_CWE_MAP.get(
            str(issue), (raw.get("cwe"), raw.get("owasp"))
        )
        if c.cwe and not cwe:
            cwe = c.cwe[0]

        has = bool(raw.get("has_security_issue", False))
        conf = max(
            0,
            min(
                1,
                float(
                    raw.get("confidence", c.confidence_hint if has else 0.2) or 0
                ),
            ),
        )
        sev = (
            str(raw.get("severity"))
            or ("high" if conf >= 0.75 else "medium" if conf >= 0.55 else "low")
        ).lower()
        skills = (
            raw.get("skills_used")
            if isinstance(raw.get("skills_used"), list)
            else c.skill_ids
        )

        return {
            "candidate_id": c.candidate_id,
            "status": "raw",
            "has_security_issue": has,
            "issue_type": issue if has else None,
            "cwe": cwe if has else None,
            "owasp": owasp if has else None,
            "severity": sev if has else None,
            "confidence": conf,
            "file_path": c.file_path,
            "start_line": raw.get("start_line"),
            "end_line": raw.get("end_line"),
            "vulnerable_snippet": raw.get("vulnerable_snippet"),
            "reason": str(raw.get("reason") or ""),
            "evidence": (
                raw.get("evidence") if isinstance(raw.get("evidence"), list) else []
            ),
            "skills_used": [str(x) for x in skills],
            "skill_packs": c.skill_packs,
            "evidence_gaps": (
                raw.get("evidence_gaps")
                if isinstance(raw.get("evidence_gaps"), list)
                else []
            ),
            "candidate": c.to_dict(),
        }

    def validate(
        self, f: Dict[str, Any]
    ) -> Tuple[bool, Dict[str, Any], List[str]]:
        """Validate a finding against the actual source file."""
        if not f.get("has_security_issue"):
            return False, f, ["model returned no issue"]

        errs: List[str] = []
        fp = self.root / f["file_path"]
        text = ut.safe_read_text(fp)
        if text is None:
            return False, f, ["file unreadable"]

        lines = text.splitlines()
        start = self._int(f.get("start_line"))
        end = self._int(f.get("end_line"))
        sn = f.get("vulnerable_snippet") or ""

        if sn and sn not in text:
            errs.append("snippet not found in file")

        if start is None or end is None:
            line = self._int(f.get("candidate", {}).get("line"))
            start = max(1, line - 2) if line else None
            end = min(len(lines), line + 2) if line else None
            if start and end:
                f["start_line"] = start
                f["end_line"] = end
                f["vulnerable_snippet"] = "\n".join(lines[start - 1 : end])
            else:
                errs.append("invalid line range")
        elif not (1 <= start <= end <= len(lines)):
            errs.append("line range out of bounds")

        if not f.get("evidence"):
            errs.append("empty evidence")
        if not f.get("reason"):
            errs.append("empty reason")
        if not f.get("skills_used"):
            errs.append("empty skills_used")

        f["status"] = "validated" if not errs else "invalid"
        f["validation_errors"] = errs
        return not errs, f, errs

    @staticmethod
    def _int(v) -> Optional[int]:
        try:
            return int(v) if v is not None else None
        except Exception:
            return None
