#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scan runner - orchestrates the full security scan pipeline."""

from __future__ import annotations

import json
import traceback
from pathlib import Path
from typing import List

from . import utils as ut
from .config import DEFAULT_HOST, DEFAULT_PORT
from .llm import LlamaClient, deepseek
from .llm.local import LlamaServerManager
from .models import Candidate, ScanConfig
from .privacy import PrivacyAwareLLMClient, write_privacy_manifest
from .report_policy import apply_report_policy, policy_failure_reasons, write_baseline_file
from .quality import apply_quality_policy
from .profiler import ProjectProfiler
from .report.builder import ReportBuilder
from .review.graph import CodeGraphContextBackend, GraphContextBuilder
from .review.reviewer import Reviewer
from .review.semgrep import SemgrepIntegration
from .review.swarm import SwarmReviewer
from .review.validator import FindingValidator
from .scanner import ProjectScanner


class _EmptyRuleRegistry:
    """No local heuristic registry. Community scanning is Semgrep-only."""

    def maybe_get(self, sid: str):
        return None

    def all_skills(self):
        return []

    def pack_names(self):
        return []

    def skills_in_pack(self, pack: str):
        return []


class ScanRunner:
    """Orchestrates the full security scan pipeline.

    Flow:
      1. Discover source files
      2. Profile project languages/traits
      3. Generate candidates with Semgrep only
      4. Build graph context
      5. Review candidates (single + swarm, optional LLM)
      6. Generate reports
    """

    def __init__(self, cfg: ScanConfig) -> None:
        self.cfg = cfg
        self.run_id = ut.now_id()
        self.run_dir = (cfg.out_dir / self.run_id).resolve()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        write_privacy_manifest(
            self.run_dir / "privacy.json",
            provider=cfg.provider if not cfg.no_llm else "rules-only",
            privacy_mode=cfg.privacy_mode,
            no_llm=cfg.no_llm,
        )

    def run(self) -> int:
        """Execute the full scan pipeline."""
        # Step 1: Scan files
        scanner = ProjectScanner(
            self.cfg.project_path, self.cfg.max_files
        )
        files = scanner.scan(
            self.cfg.single_file
            if self.cfg.scan_mode == "single"
            else None
        )
        print(f"[scan] Project: {self.cfg.project_path}")
        print(f"[scan] Source files: {len(files)}")
        if not files:
            return 2

        # Step 2: Profile project.
        # Community no longer runs local heuristic/regex skills. All reported
        # candidates come from Semgrep YAML rules only.
        registry = _EmptyRuleRegistry()
        profile = ProjectProfiler(
            self.cfg.project_path, files
        ).build()
        print(f"[profile] Languages: {profile.languages}")
        print(
            f"[profile] Traits: {', '.join(profile.traits) if profile.traits else 'none'}"
        )
        print("[engine] Mode: structural rules only; heuristic regex rules disabled")

        (self.run_dir / "profile.json").write_text(
            json.dumps(profile.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (self.run_dir / "skills_used.json").write_text(
            json.dumps([], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        # Step 3: Prepare graph context.
        # Do not run external graph tools in --no-llm mode; rules-only mode should
        # remain a simple zero-LLM path. Semgrep is still required because it is
        # the Community edition's structural SAST engine.
        graph = CodeGraphContextBackend(
            self.cfg.project_path,
            False if self.cfg.no_llm else self.cfg.graph_backend in {"codegraphcontext", "auto", "cgc"},
        )
        if not self.cfg.no_llm:
            try:
                graph.index()
            except Exception:
                print("[graph] CodeGraphContext error, using fallback")

        # Step 4: Semgrep-only candidate generation.
        candidates: List[Candidate] = []
        candidate_stats = {
            "engine": "structural-rules",
            "raw_matches": 0,
            "after_negative_filter": 0,
            "after_line_limit": 0,
            "after_file_limit": 0,
            "after_global_limit": 0,
            "deduped": 0,
            "skipped_comment_or_noise": 0,
            "skipped_low_confidence": 0,
            "files_with_candidates": 0,
            "clustered_nearby": 0,
        }

        # Step 5: Semgrep integration
        if self.cfg.semgrep_enabled:
            try:
                semgrep = SemgrepIntegration(
                    self.cfg.semgrep_rules_dir,
                    preset=self.cfg.semgrep_preset,
                    extra_configs=self.cfg.semgrep_configs,
                    verbose=self.cfg.verbose,
                )
                if self.cfg.semgrep_required and not semgrep.available:
                    raise RuntimeError("Required scan engine is not available. Run: python -m pip install -r requirements.txt")
                semgrep_candidates = semgrep.scan(
                    files,
                    registry,
                    self.cfg.min_confidence_hint,
                    project_root=str(self.cfg.project_path),
                )
                candidates = sorted(
                    semgrep_candidates, key=lambda x: x.confidence_hint, reverse=True
                )
                if len(candidates) > self.cfg.max_candidates:
                    candidates = candidates[: self.cfg.max_candidates]
                candidate_stats.update({
                    "raw_matches": len(semgrep_candidates),
                    "after_negative_filter": len(semgrep_candidates),
                    "after_line_limit": len(semgrep_candidates),
                    "after_file_limit": len(semgrep_candidates),
                    "after_global_limit": len(candidates),
                    "deduped": len(candidates),
                    "files_with_candidates": len({c.file_path for c in candidates}),
                })
                print(f"[engine] Rule matches: {len(candidates)}")
            except Exception as ex:
                if self.cfg.semgrep_required:
                    raise
                print(f"[engine] Analysis engine error (non-fatal): {ex}")

        # Step 6: Save candidates
        ut.write_jsonl(
            self.run_dir / "candidates.jsonl",
            [c.to_dict() for c in candidates],
        )
        (self.run_dir / "candidate_stats.json").write_text(
            json.dumps(candidate_stats, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"[scan] Candidates generated: {len(candidates)}")
        print(
            f"[scan] Stats: engine=structural-rules raw={candidate_stats.get('raw_matches')} "
            f"deduped={candidate_stats.get('deduped')} "
            f"skipped_low_conf={candidate_stats.get('skipped_low_confidence')}"
        )

        if self.cfg.dry_run_candidates:
            print(f"[scan] Dry-run complete: {self.run_dir / 'candidates.jsonl'}")
            return 0

        if not candidates:
            ReportBuilder(
                self.run_dir, self.cfg.project_path, "not-used",
                "not-used-rules-only" if self.cfg.no_llm else "fallback",
            ).build([], 0, len(files), self.cfg.report_formats, policy_stats={})
            ut.update_latest_run_pointer(self.run_dir)
            return 0

        if self.cfg.no_llm:
            raw_rule_findings = [self._candidate_to_rule_finding(c) for c in candidates]
            quality_findings, quality_stats = apply_quality_policy(
                raw_rule_findings,
                mode=self.cfg.report_mode,
            )
            print(
                f"[quality] Report mode: {quality_stats.get('quality_mode')}; "
                f"surfaced {len(quality_findings)} of {len(raw_rule_findings)} rule matches"
            )
            if quality_stats.get("filtered_audit_only") and self.cfg.report_mode == "default":
                print("[quality] Audit-only matches hidden. Re-run with --audit to include them, or --paranoid for everything.")
            rule_findings, policy_stats = apply_report_policy(
                quality_findings,
                min_severity=self.cfg.min_severity,
                baseline_file=self.cfg.baseline_file,
                ignore_file=self.cfg.ignore_file,
            )
            policy_stats.update(quality_stats)
            if self.cfg.write_baseline:
                write_baseline_file(self.cfg.write_baseline, rule_findings, project=str(self.cfg.project_path))
                print(f"[baseline] Wrote baseline: {self.cfg.write_baseline}")
            ReportBuilder(
                self.run_dir, self.cfg.project_path, "rules-only",
                "not-used-rules-only",
            ).build(rule_findings, len(candidates), len(files), self.cfg.report_formats, policy_stats=policy_stats)
            ut.update_latest_run_pointer(self.run_dir)
            print(f"[scan] Rules-only complete. Candidates: {len(candidates)}. Reported: {len(rule_findings)}. Output: {self.run_dir}")
            failure_reasons = policy_failure_reasons(
                rule_findings,
                fail_on=self.cfg.fail_on,
                fail_on_new=self.cfg.fail_on_new,
                max_findings=self.cfg.max_findings,
                max_high=self.cfg.max_high,
                max_critical=self.cfg.max_critical,
            )
            if failure_reasons:
                for reason in failure_reasons:
                    print(f"[policy] Failing: {reason}")
                return 1
            return 0

        # Step 7: Determine LLM provider. Open-source default is local-first.
        mgr = None
        client = None
        provider_used = self.cfg.provider
        if self.cfg.provider == "deepseek":
            if self.cfg.privacy_mode == "local-only":
                raise RuntimeError("Cloud provider rejected by privacy_mode=local-only")
            api_key = self.cfg.deepseek_api_key or deepseek.get_deepseek_api_key()
            client = deepseek.create_deepseek_client(
                api_key=api_key,
                model=self.cfg.deepseek_model,
                base_url=self.cfg.deepseek_base_url,
            )
            client = PrivacyAwareLLMClient(client, self.cfg.privacy_mode, self.run_dir)
            model_name = f"deepseek:{self.cfg.deepseek_model}"
            print(f"[llm] Using DeepSeek API: {self.cfg.deepseek_model} privacy={self.cfg.privacy_mode}")
        elif self.cfg.provider == "local":
            mgr = LlamaServerManager(
                self.cfg.host,
                self.cfg.port,
                self.cfg.llama_server_path,
                self.cfg.model_path,
                self.cfg.context_size,
                self.cfg.gpu_layers,
                self.cfg.keep_server,
            )
            mgr.start()
            client = LlamaClient(self.cfg.host, self.cfg.port)
            model_name = mgr.model_path.name if mgr.model_path else "local"
            print(f"[llm] Using local model: {model_name}")
        else:
            # auto is intentionally local-first. It uses cloud only when local startup
            # fails, a DeepSeek key exists, and privacy_mode explicitly allows cloud.
            try:
                mgr = LlamaServerManager(
                    self.cfg.host,
                    self.cfg.port,
                    self.cfg.llama_server_path,
                    self.cfg.model_path,
                    self.cfg.context_size,
                    self.cfg.gpu_layers,
                    self.cfg.keep_server,
                )
                mgr.start()
                client = LlamaClient(self.cfg.host, self.cfg.port)
                model_name = mgr.model_path.name if mgr.model_path else "local"
                provider_used = "local"
                print("[llm] Auto: using local model")
            except Exception as local_ex:
                if self.cfg.privacy_mode == "local-only" or not deepseek.get_deepseek_api_key():
                    raise RuntimeError(
                        "Auto provider could not start local model and cloud is not allowed/configured"
                    ) from local_ex
                client = deepseek.create_deepseek_client(
                    model=self.cfg.deepseek_model,
                    base_url=self.cfg.deepseek_base_url,
                )
                client = PrivacyAwareLLMClient(client, self.cfg.privacy_mode, self.run_dir)
                model_name = f"deepseek:{self.cfg.deepseek_model}"
                provider_used = "deepseek"
                print(f"[llm] Auto: local failed; using DeepSeek API privacy={self.cfg.privacy_mode}")

        # Re-write privacy manifest with the actual provider selected by auto mode.
        write_privacy_manifest(
            self.run_dir / "privacy.json",
            provider=provider_used,
            privacy_mode=self.cfg.privacy_mode,
            no_llm=False,
        )

        # Step 8: Review candidates
        reviewer = Reviewer(
            client,
            FindingValidator(self.cfg.project_path),
            self.run_dir,
            registry,
            self.cfg.scan_strength,
        )
        swarm = SwarmReviewer(
            client,
            FindingValidator(self.cfg.project_path),
            self.run_dir,
            registry,
            self.cfg.scan_strength,
        )
        ctxb = GraphContextBuilder(
            self.cfg.project_path,
            {f.rel_path: f for f in files},
            graph,
            registry,
            self.cfg.scan_strength,
        )

        confirmed: List = []
        for idx, c in enumerate(candidates, 1):
            print(
                f"[review] {idx}/{len(candidates)} {c.risk_type} "
                f"{c.file_path}:{c.line}"
            )
            try:
                ctx = ctxb.build(c)
                ut.append_jsonl(self.run_dir / "graph_contexts.jsonl", ctx)

                f_result = (
                    swarm.review_candidate(c, ctx)
                    if swarm.cfg.enabled
                    else None
                )
                if not f_result and swarm.cfg.enabled:
                    print("  -> swarm inconclusive, falling back to single reviewer")
                    f_result = reviewer.review_candidate(c, ctx)
                elif not f_result:
                    f_result = reviewer.review_candidate(c, ctx)

                if f_result:
                    confirmed.append(f_result)
                    ut.append_jsonl(
                        self.run_dir / "findings_verified.jsonl", f_result
                    )
                    print("  -> confirmed")
                else:
                    print("  -> not confirmed")
            except Exception as ex:
                ut.append_jsonl(
                    self.run_dir / "errors.jsonl",
                    {
                        "candidate_id": c.candidate_id,
                        "error": str(ex),
                        "traceback": traceback.format_exc(),
                    },
                )
                print(f"  -> error: {ex}")

        ut.write_jsonl(
            self.run_dir / "findings_verified.jsonl", confirmed
        )

        # Step 9: Generate reports
        confirmed, quality_stats = apply_quality_policy(
            confirmed,
            mode=self.cfg.report_mode,
        )
        confirmed, policy_stats = apply_report_policy(
            confirmed,
            min_severity=self.cfg.min_severity,
            baseline_file=self.cfg.baseline_file,
            ignore_file=self.cfg.ignore_file,
        )
        policy_stats.update(quality_stats)
        if self.cfg.write_baseline:
            write_baseline_file(self.cfg.write_baseline, confirmed, project=str(self.cfg.project_path))
            print(f"[baseline] Wrote baseline: {self.cfg.write_baseline}")
        ReportBuilder(
            self.run_dir,
            self.cfg.project_path,
            model_name,
            "codegraphcontext" if graph.available else "fallback_builtin",
        ).build(
            confirmed,
            len(candidates),
            len(files),
            self.cfg.report_formats,
            policy_stats=policy_stats,
        )
        ut.update_latest_run_pointer(self.run_dir)

        print(f"[scan] Complete. Confirmed/reported: {len(confirmed)}. Output: {self.run_dir}")

        # Step 10: Cleanup
        if mgr:
            mgr.stop()

        failure_reasons = policy_failure_reasons(
            confirmed,
            fail_on=self.cfg.fail_on,
            fail_on_new=self.cfg.fail_on_new,
            max_findings=self.cfg.max_findings,
            max_high=self.cfg.max_high,
            max_critical=self.cfg.max_critical,
        )
        if failure_reasons:
            for reason in failure_reasons:
                print(f"[policy] Failing: {reason}")
            return 1
        return 0


    @staticmethod
    def _candidate_to_rule_finding(c: Candidate) -> dict:
        """Convert an unverified rule candidate into a reportable finding.

        These are not LLM-confirmed findings. The status field is deliberately
        explicit so community users can run a no-network scan without confusing
        candidate hits with verified vulnerabilities.
        """
        severity = "high" if c.confidence_hint >= 0.78 else "medium" if c.confidence_hint >= 0.55 else "low"
        return {
            "status": "rule_match_needs_review",
            "issue_type": c.risk_type,
            "severity": severity,
            "confidence": c.confidence_hint,
            "file_path": c.file_path,
            "start_line": c.line,
            "end_line": c.line,
            "cwe": ", ".join(c.cwe),
            "rules_used": c.skill_ids,
            "vulnerable_snippet": c.snippet,
            "reason": "Matched a structural security rule. Review source/sink reachability before treating this as a confirmed vulnerability.",
            "evidence": [x for x in [c.source_hint, c.sink_hint] if x],
            "related_detections": {
                "rules_used": c.skill_ids,
                "rule_packs": c.skill_packs,
                "rule_id": c.rule_id,
            },
        }
