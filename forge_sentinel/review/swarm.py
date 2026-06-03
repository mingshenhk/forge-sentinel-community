#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Swarm multi-expert review system.

Multiple specialized expert roles review the same candidate, and their
results are aggregated through weighted voting for higher accuracy and
lower false-positive rates.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import utils as ut
from ..llm import LlamaClient
from ..models import Candidate, SecuritySkill, SwarmConfig
from .prompt import PromptBuilder
from .validator import FindingValidator


class SwarmReviewer:
    """Multi-expert swarm review system using weighted voting."""

    def __init__(
        self,
        client: LlamaClient,
        validator: FindingValidator,
        run_dir: Path,
        registry,
        strength: str = "standard",
        swarm_cfg: Optional[SwarmConfig] = None,
    ):
        self.client = client
        self.validator = validator
        self.run_dir = run_dir
        self.registry = registry
        self.strength = strength
        self.cfg = swarm_cfg or SwarmConfig()

        if not self.cfg.experts:
            self.cfg.experts = SwarmConfig.default_experts()

        if strength == "deep":
            self.cfg.enabled = True
        if self.strength == "standard":
            self.cfg.enable_aggregator_llm = False

        self._swarm_dir = run_dir / "swarm_reviews"
        self._swarm_dir.mkdir(parents=True, exist_ok=True)

    def review_candidate(
        self, c: Candidate, ctx: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Run swarm review: multiple experts + aggregation."""
        if not self.cfg.enabled or self.strength == "quick":
            return None

        experts = (
            self.cfg.experts[:3]
            if self.strength == "quick"
            else self.cfg.experts
        )

        reviews: List[Dict[str, Any]] = []
        for expert in experts:
            try:
                review = self._run_expert(c, ctx, expert)
                if review:
                    reviews.append(review)
            except Exception as ex:
                ut.append_jsonl(
                    self._swarm_dir / "swarm_errors.jsonl",
                    {
                        "candidate_id": c.candidate_id,
                        "expert": expert.name,
                        "error": str(ex),
                    },
                )

        if reviews:
            ut.append_jsonl(
                self._swarm_dir / "swarm_votes.jsonl",
                {
                    "candidate_id": c.candidate_id,
                    "file": c.file_path,
                    "line": c.line,
                    "risk_type": c.risk_type,
                    "reviews": reviews,
                },
            )

        aggregated = self._aggregate(c, reviews)
        if not aggregated:
            return None

        if self.cfg.enable_aggregator_llm and len(reviews) >= 2:
            return self._aggregator_llm_verdict(c, ctx, reviews, aggregated)

        return aggregated

    def _run_expert(
        self, c: Candidate, ctx: Dict[str, Any], expert
    ) -> Optional[Dict[str, Any]]:
        """Run a single expert review."""
        skills = self._skills_for(c)
        messages = self._expert_messages(ctx, skills, expert)
        raw = self.client.chat(
            messages, max_tokens=1024, temperature=expert.temperature
        )

        expert_file = (
            self._swarm_dir
            / f"{c.candidate_id}_{expert.name.replace(' ', '_')}.txt"
        )
        expert_file.write_text(raw, encoding="utf-8")

        obj = ut.extract_json_object(raw)
        if not obj:
            return None

        finding = self.validator.normalize(c, obj)
        finding["_expert"] = expert.name
        finding["_expert_weight"] = expert.weight
        finding["_expert_temp"] = expert.temperature
        return finding

    def _expert_messages(
        self, ctx: Dict[str, Any], skills: List[SecuritySkill], expert
    ) -> List[Dict[str, str]]:
        """Build messages for an expert role."""
        skills_text = PromptBuilder._skills(skills, self.strength)
        user = (
            f"You are: {expert.name}\n"
            f"Role: {expert.role_description}\n"
            f"Focus: {expert.focus_areas}\n\n"
            f"[Active Security Skills]\n{skills_text}\n\n"
            f"[GraphContext JSON]\n"
            f"{json.dumps(ctx, ensure_ascii=False, indent=2)}\n\n"
            "Respond ONLY with this exact JSON schema:\n"
            '{"has_security_issue": bool, "issue_type": str | null, '
            '"cwe": str | null, "owasp": str | null, '
            '"severity": str, "confidence": float (0-1), '
            '"reasoning": str (1 sentence)}'
        )
        return [
            {"role": "system", "content": expert.system_prompt},
            {"role": "user", "content": user},
        ]

    def _skills_for(self, c: Candidate) -> List[SecuritySkill]:
        return [
            self.registry.maybe_get(sid)
            for sid in c.skill_ids
            if self.registry.maybe_get(sid)
        ]

    def _aggregate(
        self, c: Candidate, reviews: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Weighted voting aggregation of expert reviews."""
        if not reviews:
            return None

        pos_votes = [r for r in reviews if r.get("has_security_issue")]
        neg_votes = [r for r in reviews if not r.get("has_security_issue")]

        total_weight = sum(r.get("_expert_weight", 1.0) for r in reviews)
        pos_weight = sum(r.get("_expert_weight", 1.0) for r in pos_votes)

        if total_weight == 0:
            return None

        weighted_conf = pos_weight / total_weight

        if weighted_conf < self.cfg.weighted_confidence_threshold:
            return None
        if len(pos_votes) < self.cfg.min_experts_agree:
            return None

        # Most common issue type
        issue_counts: Dict[str, int] = {}
        for r in pos_votes:
            t = r.get("issue_type") or c.risk_type
            issue_counts[t] = issue_counts.get(t, 0) + 1
        top_issue = max(issue_counts, key=issue_counts.get)

        avg_conf = sum(r.get("confidence", 0.5) for r in pos_votes) / max(len(pos_votes), 1)

        sev_counts: Dict[str, int] = {}
        for r in pos_votes:
            s = r.get("severity", "medium")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        top_sev = max(sev_counts, key=sev_counts.get)

        cwes = sorted(
            set(r.get("cwe") for r in pos_votes if r.get("cwe"))
        )

        finding = self.validator.normalize(
            c,
            {
                "has_security_issue": True,
                "issue_type": top_issue,
                "cwe": cwes[0] if cwes else None,
                "severity": top_sev,
                "confidence": min(
                    1.0, avg_conf * (1.0 + 0.1 * (len(pos_votes) / max(len(reviews), 1)))
                ),
                "swarm_summary": {
                    "total_experts": len(reviews),
                    "positive_votes": len(pos_votes),
                    "negative_votes": len(neg_votes),
                    "weighted_confidence": round(weighted_conf, 3),
                    "experts_positive": [r.get("_expert") for r in pos_votes],
                    "experts_negative": [r.get("_expert") for r in neg_votes],
                },
            },
        )

        ok, validated, errs = self.validator.validate(finding)
        if not ok:
            ut.append_jsonl(
                self._swarm_dir / "swarm_validation_errors.jsonl",
                {"candidate_id": c.candidate_id, "errors": errs, "finding": finding},
            )
            return None

        return validated

    def _aggregator_llm_verdict(
        self,
        c: Candidate,
        ctx: Dict[str, Any],
        reviews: List[Dict[str, Any]],
        aggregated: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Use LLM aggregator for final verdict from expert opinions."""
        expert_summaries = []
        for r in reviews:
            expert_summaries.append(
                f"Expert: {r.get('_expert', 'unknown')}\n"
                f"  Verdict: {'VULNERABLE' if r.get('has_security_issue') else 'SAFE'}\n"
                f"  Issue: {r.get('issue_type', 'N/A')}\n"
                f"  Severity: {r.get('severity', 'N/A')}\n"
                f"  Confidence: {r.get('confidence', 0.0):.2f}\n"
                f"  Reasoning: {r.get('reasoning', 'N/A')}"
            )

        system_prompt = (
            "You are a senior security review aggregator. Synthesize multiple expert opinions "
            "into a final verdict. Consider expertise weight, confidence levels, and reasoning "
            "quality. If experts disagree, favor the more conservative/exploitability-focused "
            "assessment. Output strict JSON only."
        )

        nl = "\n"
        user = (
            f"[Candidate]\nFile: {c.file_path}\nLine: {c.line}\n"
            f"Risk Type: {c.risk_type}\n\n"
            f"[Expert Reviews]\n{nl.join(expert_summaries)}\n\n"
            f"[Aggregated Stats]\nTotal experts: {len(reviews)}\n"
            f"Positive votes: {len([r for r in reviews if r.get('has_security_issue')])}\n"
            f"Negative votes: {len([r for r in reviews if not r.get('has_security_issue')])}\n\n"
            "Respond with:\n"
            '{"verdict": "confirm|reject", "confidence": float (0-1), '
            '"final_issue_type": str|null, "final_cwe": str|null, '
            '"final_severity": str, "reasoning": str (1 sentence)}'
        )

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user},
        ]

        try:
            raw = self.client.chat(messages, max_tokens=1024, temperature=0.0)
            aggregator_file = self._swarm_dir / f"{c.candidate_id}_aggregator.txt"
            aggregator_file.write_text(raw, encoding="utf-8")

            result = ut.extract_json_object(raw)
            if result and result.get("verdict") == "confirm":
                conf = float(result.get("confidence", 0.0))
                if conf >= 0.65:
                    aggregated["has_security_issue"] = True
                    aggregated["confidence"] = min(1.0, conf * 1.1)
                    if result.get("final_issue_type"):
                        aggregated["issue_type"] = result["final_issue_type"]
                    if result.get("final_cwe"):
                        aggregated["cwe"] = result["final_cwe"]
                    if result.get("final_severity"):
                        aggregated["severity"] = result["final_severity"]
                    return aggregated
            return None
        except Exception as ex:
            ut.append_jsonl(
                self._swarm_dir / "swarm_errors.jsonl",
                {
                    "candidate_id": c.candidate_id,
                    "error": f"Aggregator LLM failed: {ex}",
                },
            )
            return aggregated
