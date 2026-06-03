#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Data models for ForgeSentinel Community."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclasses.dataclass
class SourceFile:
    """Represents a source file to be scanned."""
    path: Path
    rel_path: str
    language: str
    text: str


@dataclasses.dataclass
class SecuritySkill:
    """A single security detection skill/rule."""
    id: str
    name: str
    pack: str
    languages: List[str]
    cwe: List[str]
    issue_types: List[str]
    trigger_patterns: List[str]
    negative_patterns: List[str]
    audit_checklist: List[str]
    false_positive_rules: List[str]
    required_evidence: List[str]
    prompt_guidance: str
    severity_hint: str = "medium"
    default_enabled: bool = False

    def applies_to_language(self, lang: str) -> bool:
        return "*" in self.languages or lang in self.languages

    def short_prompt(self) -> str:
        return (
            f"Skill ID: {self.id}\n"
            f"Name: {self.name}\n"
            f"Pack: {self.pack}\n"
            f"CWE: {', '.join(self.cwe)}\n"
            f"Issue types: {', '.join(self.issue_types)}\n"
            f"Checklist: {'; '.join(self.audit_checklist[:6])}\n"
            f"False positives: {'; '.join(self.false_positive_rules[:5])}\n"
            f"Required evidence: {'; '.join(self.required_evidence[:5])}\n"
            f"Guidance: {self.prompt_guidance}"
        )

    def to_public_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ProjectProfile:
    """Profile of a scanned project."""
    root: str
    languages: Dict[str, float]
    language_counts: Dict[str, int]
    traits: List[str]
    auto_skill_packs: List[str]
    files_scanned_for_profile: int

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Candidate:
    """A candidate vulnerability found by pattern matching."""
    candidate_id: str
    file_path: str
    language: str
    line: int
    risk_type: str
    rule_id: str
    source_hint: Optional[str] = None
    sink_hint: Optional[str] = None
    snippet: str = ""
    confidence_hint: float = 0.5
    skill_ids: List[str] = dataclasses.field(default_factory=list)
    skill_packs: List[str] = dataclasses.field(default_factory=list)
    cwe: List[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ScanConfig:
    """Configuration for a scan session."""
    project_path: Path
    scan_mode: str = "project"
    single_file: Optional[Path] = None
    out_dir: Path = Path("runs")
    graph_backend: str = "codegraphcontext"
    scan_strength: str = "standard"
    skills_mode: str = "auto"
    skill_pack_mode: str = "auto"
    model_path: Optional[Path] = None
    llama_server_path: Optional[Path] = None
    host: str = "127.0.0.1"
    port: int = 8080
    context_size: int = 8192
    gpu_layers: str = "auto"
    max_files: int = 2000
    max_candidates: int = 500
    dry_run_candidates: bool = False
    keep_server: bool = False
    report_formats: Tuple[str, ...] = ("md", "html", "json", "sarif")
    max_candidates_per_file: int = 80
    max_candidates_per_line: int = 3
    min_confidence_hint: float = 0.35
    semgrep_enabled: bool = True
    semgrep_required: bool = True
    semgrep_rules_dir: Optional[Path] = None
    semgrep_preset: str = "community-full"  # local-core | community-full | community-paranoid | online-registry
    semgrep_configs: Tuple[str, ...] = ()
    no_llm: bool = False
    min_severity: str = "info"
    fail_on: str = "none"
    fail_on_new: str = "none"
    max_findings: Optional[int] = None
    max_high: Optional[int] = None
    max_critical: Optional[int] = None
    ci_mode: bool = False
    ignore_file: Optional[Path] = None
    baseline_file: Optional[Path] = None
    write_baseline: Optional[Path] = None
    privacy_mode: str = "local-only"  # local-only | minimal-cloud | redacted-cloud
    # Cloud LLM config. Provider is local by default for open-source trust.
    provider: str = "local"  # "local", "deepseek", "auto" (local-first; cloud only if privacy allows)
    deepseek_api_key: Optional[str] = None
    deepseek_model: str = "deepseek-chat"  # DeepSeek V4 Flash
    deepseek_base_url: str = "https://api.deepseek.com"
    verbose: bool = False
    report_mode: str = "default"  # default | audit | paranoid


@dataclasses.dataclass
class SwarmExpert:
    """A single expert role in the swarm review system."""
    name: str
    role_description: str
    system_prompt: str
    temperature: float = 0.0
    weight: float = 1.0
    focus_areas: str = "general security"


@dataclasses.dataclass
class SwarmConfig:
    """Configuration for the swarm review system."""
    enabled: bool = True
    experts: Optional[List[SwarmExpert]] = None
    min_experts_agree: int = 2
    weighted_confidence_threshold: float = 0.6
    enable_aggregator_llm: bool = True

    @staticmethod
    def default_experts() -> List[SwarmExpert]:
        """Create the default set of expert roles for security review."""
        return [
            SwarmExpert(
                name="Security Architect",
                role_description="Architecture-level security analysis",
                system_prompt="""You are a senior Security Architect reviewing source code for vulnerabilities.
Focus on: architecture-level flaws, trust boundaries, privilege escalation paths, data flow security,
authentication/authorization design flaws, and insecure design patterns.
Be conservative: only flag issues that represent real architectural risks.
Output strict JSON only.""",
                temperature=0.0, weight=1.0,
                focus_areas="architecture, trust boundaries, design flaws"
            ),
            SwarmExpert(
                name="Penetration Tester",
                role_description="Exploitability-oriented security analysis",
                system_prompt="""You are an experienced Penetration Tester auditing source code.
Focus on: real-world exploitability, attack surface, input validation bypasses,
injection vectors, and practical attack chains.
Be aggressive: flag anything that could potentially be exploited, even if unlikely.
Output strict JSON only.""",
                temperature=0.3, weight=1.0,
                focus_areas="exploitability, attack vectors, input validation"
            ),
            SwarmExpert(
                name="OWASP Specialist",
                role_description="OWASP Top 10 and CWE classification",
                system_prompt="""You are an OWASP Top 10 specialist and CWE mapping expert.
Focus on: correctly classifying the issue under OWASP categories, assigning accurate CWE numbers,
determining severity per OWASP risk rating methodology, and identifying relevant OWASP Top 10 entries.
Be precise about category mapping.
Output strict JSON only.""",
                temperature=0.1, weight=0.8,
                focus_areas="OWASP classification, CWE mapping, severity"
            ),
            SwarmExpert(
                name="Code Quality Auditor",
                role_description="Code-level pattern and logic analysis",
                system_prompt="""You are a meticulous Code Auditor reviewing source code line by line.
Focus on: code-level logic flaws, race conditions in the specific snippet, improper error handling,
resource management issues, and violation of secure coding standards.
Be conservative: only flag issues you can directly observe in the code.
Output strict JSON only.""",
                temperature=0.0, weight=0.9,
                focus_areas="code logic, error handling, resource management"
            ),
            SwarmExpert(
                name="Privacy & Compliance Reviewer",
                role_description="Data privacy and compliance review",
                system_prompt="""You are a Privacy and Compliance security reviewer.
Focus on: data leakage, PII exposure, logging of sensitive information, insecure data storage,
compliance violations (GDPR, PCI-DSS, HIPAA, SOC2), consent bypasses, and data handling issues.
Only flag issues with clear privacy/compliance impact.
Output strict JSON only.""",
                temperature=0.2, weight=0.7,
                focus_areas="data privacy, compliance, PII, logging"
            ),
        ]
