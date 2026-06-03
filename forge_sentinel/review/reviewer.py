#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Single reviewer - reviews candidates using LLM with two-pass verification."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import utils as ut
from ..llm import LlamaClient
from ..models import Candidate, SecuritySkill
from .prompt import PromptBuilder
from .validator import FindingValidator


class Reviewer:
    """Reviews candidates using LLM with two-pass verification.

    First pass: initial review with context.
    Second pass: verification of confirmed findings.
    """

    def __init__(
        self,
        client: LlamaClient,
        validator: FindingValidator,
        run_dir: Path,
        registry,
        strength: str,
    ):
        self.client = client
        self.validator = validator
        self.run_dir = run_dir
        self.registry = registry
        self.strength = strength
        (run_dir / "model_outputs").mkdir(parents=True, exist_ok=True)

    def skills_for(self, c: Candidate) -> List[SecuritySkill]:
        return [
            self.registry.get(x)
            for x in c.skill_ids
            if self.registry.maybe_get(x)
        ]

    def review_candidate(
        self, c: Candidate, ctx: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Review a single candidate with two-pass LLM verification."""
        skills = self.skills_for(c)

        # First pass: initial review
        raw = self.client.chat(
            PromptBuilder.initial_messages(ctx, skills, self.strength)
        )
        (self.run_dir / "model_outputs" / f"{c.candidate_id}.initial.txt").write_text(
            raw, encoding="utf-8", errors="replace"
        )

        obj = ut.extract_json_object(raw)
        if obj is None:
            ut.append_jsonl(
                self.run_dir / "findings_raw.jsonl",
                {"candidate_id": c.candidate_id, "parse_error": True, "raw_text": raw[:4000]},
            )
            return None

        finding = self.validator.normalize(c, obj)
        ut.append_jsonl(self.run_dir / "findings_raw.jsonl", finding)

        ok, validated, _ = self.validator.validate(finding)
        if not ok:
            return None

        # Second pass: verification
        second = self.client.chat(
            PromptBuilder.second_messages(ctx, validated, skills, self.strength),
            max_tokens=1024,
        )
        (self.run_dir / "model_outputs" / f"{c.candidate_id}.second.txt").write_text(
            second, encoding="utf-8", errors="replace"
        )

        obj2 = ut.extract_json_object(second) or {}
        verdict = str(obj2.get("verdict", "")).lower()
        conf = float(obj2.get("confidence", 0) or 0)
        validated["second_pass"] = obj2

        if verdict == "confirm" and conf >= 0.75:
            validated["status"] = "confirmed"
            validated["confidence"] = max(validated["confidence"], conf)
            return validated

        return None
