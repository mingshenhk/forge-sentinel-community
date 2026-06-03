#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prompt building for LLM-based security review.

Builds structured prompts with context, skill information, and expected
JSON response schemas for the review LLM.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..models import SecuritySkill


class PromptBuilder:
    """Builds prompts for LLM security review."""

    INITIAL_SYSTEM = (
        "You are a source code security review model. "
        "Only judge whether the candidate has a real security vulnerability. "
        "Respond with strict JSON only. No Markdown. No fix suggestions. "
        "No <think> blocks. If evidence is insufficient, has_security_issue=false. "
        "vulnerable_snippet should contain the vulnerable code excerpt."
    )

    SECOND_SYSTEM = (
        "You are a source code security audit senior model. "
        "Only judge whether the finding is a real vulnerability or a false positive. "
        "No fix suggestions. Only strict JSON."
    )

    @staticmethod
    def _skills(skills: List[SecuritySkill], strength: str) -> str:
        limit = 2 if strength == "quick" else 5 if strength == "deep" else 3
        return (
            "\n\n".join(s.short_prompt() for s in skills[:limit])
            or "No specialized skills; assess using general source code security knowledge."
        )

    @staticmethod
    def initial_messages(
        ctx: Dict[str, Any], skills: List[SecuritySkill], strength: str
    ) -> List[Dict[str, str]]:
        """Build initial review messages."""
        user = (
            "[Active Security Skills]\n"
            + PromptBuilder._skills(skills, strength)
            + "\n\n[GraphContext JSON]\n"
            + json.dumps(ctx, ensure_ascii=False, indent=2)
            + "\n\nResponse schema: "
            + '{"has_security_issue": bool, "issue_type": str | null, '
            + '"cwe": str | null, "owasp": str | null, '
            + '"severity": "critical|high|medium|low|info" | null, '
            + '"confidence": number, "start_line": number | null, '
            + '"end_line": number | null, "vulnerable_snippet": str | null, '
            + '"reason": str, "evidence": list[str], '
            + '"skills_used": list[str], "evidence_gaps": list[str]}'
        )
        return [
            {"role": "system", "content": PromptBuilder.INITIAL_SYSTEM},
            {"role": "user", "content": user},
        ]

    @staticmethod
    def second_messages(
        ctx: Dict[str, Any], finding: Dict[str, Any],
        skills: List[SecuritySkill], strength: str,
    ) -> List[Dict[str, str]]:
        """Build second-pass verification messages."""
        user = (
            "[Active Security Skills]\n"
            + PromptBuilder._skills(skills, strength)
            + "\n\n[Finding]\n"
            + json.dumps(finding, ensure_ascii=False, indent=2)
            + "\n\n[GraphContext]\n"
            + json.dumps(ctx, ensure_ascii=False, indent=2)
            + "\n\nResponse: "
            + '{"verdict": "confirm|reject|uncertain", '
            + '"confidence": number, "reason": str, '
            + '"evidence_requirements_met": bool, '
            + '"evidence_gaps": list[str]}'
        )
        return [
            {"role": "system", "content": PromptBuilder.SECOND_SYSTEM},
            {"role": "user", "content": user},
        ]
