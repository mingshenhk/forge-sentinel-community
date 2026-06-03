#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Semgrep SAST integration for structural vulnerability detection.

Community edition policy:
- Semgrep CLI is required.
- The default ruleset is local/offline: bundled local-core rules plus a vendored
  Semgrep Community rules snapshot when present.
- Runtime Registry downloads happen only in the explicit online-registry ruleset
  or when the user supplies Registry-style --semgrep-config entries.
- Large vendored snapshots are executed as Semgrep config directories, not one
  subprocess per YAML file. This keeps Community scans usable after vendoring
  thousands of rules.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

from .. import utils as ut
from ..models import Candidate, SourceFile


class SemgrepIntegration:
    """Integrates Semgrep into the candidate generation pipeline."""

    SEMGREP_CMD = shutil.which("semgrep") or shutil.which("semgrep.exe") or "semgrep"

    ONLINE_REGISTRY_CONFIGS = (
        "auto",
        "p/security-audit",
        "p/python",
        "p/javascript",
        "p/typescript",
        "p/java",
        "p/golang",
        "p/ruby",
        "p/php",
        "p/csharp",
    )

    RULESET_ALIASES = {
        "local": "local-core",
        "default": "community-full",
        "full": "community-full",
        "paranoid": "community-paranoid",
    }

    VALID_RULESETS = {
        "local-core",
        "community-full",
        "community-paranoid",
        "online-registry",
    }

    # Some upstream CE rules may temporarily rely on newer Semgrep behavior or
    # lint features. They are kept in the repository as *.disabled files by the
    # validation/quarantine script and are not picked up by Semgrep.
    ACTIVE_RULE_SUFFIXES = ("*.yaml", "*.yml")

    def __init__(
        self,
        rules_dir: Optional[Path] = None,
        preset: str = "community-full",
        extra_configs: Sequence[str] = (),
        verbose: bool = False,
    ):
        self.rules_root = rules_dir or (Path(__file__).resolve().parents[1] / "semgrep_rules")
        self.ruleset = self.RULESET_ALIASES.get(preset, preset)
        self.extra_configs = tuple(x for x in extra_configs if x)
        self.verbose = bool(verbose or os.environ.get("FORGE_SENTINEL_DEBUG") == "1")
        self.project_root: Optional[str] = None
        self._local_configs: List[Path] = []
        self._snapshot_root: Optional[Path] = None
        self._registry_configs: Tuple[str, ...] = ()
        self._active_rule_count = 0
        self.available = self._check_available()

    def _log(self, message: str) -> None:
        if self.verbose:
            print(f"[engine-detail] {message}")

    def _resolve_semgrep_cmd(self) -> bool:
        if shutil.which("semgrep") or shutil.which("semgrep.exe"):
            return True
        scripts_dir = Path(sys.prefix) / "Scripts"
        for name in ("semgrep.exe", "semgrep"):
            candidate = scripts_dir / name
            if candidate.exists():
                self.SEMGREP_CMD = str(candidate)
                return True
        self._log("Required analyzer binary not found. Run: python -m pip install -r requirements.txt")
        return False

    @staticmethod
    def _is_registry_config(config: str) -> bool:
        return config == "auto" or config.startswith("p/") or config.startswith("r/")

    @staticmethod
    def _dedupe(items: Iterable[str]) -> Tuple[str, ...]:
        seen: set[str] = set()
        out: List[str] = []
        for item in items:
            if item and item not in seen:
                out.append(item)
                seen.add(item)
        return tuple(out)

    def _count_active_rules(self, path: Path) -> int:
        if not path.exists():
            return 0
        total = 0
        for pattern in self.ACTIVE_RULE_SUFFIXES:
            total += sum(1 for p in path.rglob(pattern) if p.is_file())
        return total

    def _has_active_rules(self, path: Path) -> bool:
        return self._count_active_rules(path) > 0

    def _check_available(self) -> bool:
        if not self._resolve_semgrep_cmd():
            return False

        if self.ruleset not in self.VALID_RULESETS:
            self._log(f"Unknown ruleset: {self.ruleset}")
            return False

        if not self.rules_root.exists():
            self._log(f"Rules directory not found: {self.rules_root}")
            return False

        local_core = self.rules_root / "local_core"
        snapshot = self.rules_root / "community_snapshot"

        local_config = local_core if local_core.exists() else self.rules_root
        local_count = self._count_active_rules(local_config)
        snapshot_count = self._count_active_rules(snapshot)

        if local_count <= 0:
            self._log(f"No active local-core .yaml/.yml rule files in: {local_config}")
            return False

        self._local_configs = [local_config]
        self._snapshot_root = snapshot if snapshot_count > 0 else None
        if self.ruleset == "local-core":
            self._snapshot_root = None
            self._active_rule_count = local_count
        elif self.ruleset in {"community-full", "community-paranoid"}:
            if snapshot_count <= 0:
                self._log(
                    "Vendored Community snapshot not found; running local-core rules only. "
                    "Populate it with: python scripts/vendor_semgrep_rules.py --source semgrep-rules.zip"
                )
            self._active_rule_count = local_count + snapshot_count
        elif self.ruleset == "online-registry":
            self._registry_configs = self.ONLINE_REGISTRY_CONFIGS
            self._active_rule_count = local_count + snapshot_count

        self._registry_configs = self._dedupe(tuple(self._registry_configs) + tuple(self.extra_configs))

        self._log(
            f"Analyzer ready: base config dirs={len(self._local_configs)}, "
            f"active packaged rule files={self._active_rule_count}, "
            f"ruleset={self.ruleset}, explicit/online configs={len(self._registry_configs)}"
        )
        return True

    def _snapshot_configs_for_files(self, files: List[SourceFile]) -> List[Path]:
        """Select vendored snapshot directories for the current project.

        `community-full` is intentionally curated and language-aware. The
        package still contains a broad Semgrep Community snapshot, but running
        every vendored YAML by default can be too slow for a CLI first run.
        Use `community-paranoid` when you explicitly want all active snapshot
        directories and accept slower scans / more noise.
        """
        if not self._snapshot_root or not self._snapshot_root.exists():
            return []
        if self.ruleset in {"community-paranoid", "online-registry"}:
            return sorted(
                [p for p in self._snapshot_root.iterdir() if p.is_dir() and self._has_active_rules(p)],
                key=lambda p: p.name.lower(),
            )

        languages = {f.language for f in files}
        suffixes = {f.path.suffix.lower() for f in files}
        names = {f.path.name.lower() for f in files}
        rel_configs: list[str] = []

        curated = {
            "python": ["python/lang/security"],
            "java": ["java/lang/security"],
            "javascript": ["javascript/lang/security", "javascript/express/security"],
            "typescript": ["javascript/lang/security", "typescript/lang/security"],
            "go": ["go/lang/security"],
            "ruby": ["ruby/lang/security", "ruby/rails/security"],
            "php": ["php/lang/security"],
            "csharp": ["csharp/lang/security"],
            "rust": ["rust/lang/security"],
            "scala": ["scala/lang/security"],
            "swift": ["swift/lang/security"],
            "kotlin": ["kotlin/lang/security"],
            "yaml": ["yaml/github-actions/security", "yaml/kubernetes/security", "yaml/openapi/security"],
            "json": ["json"],
            "terraform": ["terraform"],
            "dockerfile": ["dockerfile"],
            "shell": ["bash/lang/security"],
        }
        for lang in sorted(languages):
            rel_configs.extend(curated.get(lang, []))
        if any(name == "dockerfile" or name.endswith(".dockerfile") for name in names):
            rel_configs.extend(curated["dockerfile"])
        if suffixes & {".tf", ".tfvars"}:
            rel_configs.extend(curated["terraform"])
        if names & {"requirements.txt", "package.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile", "go.mod", "pom.xml", "build.gradle"}:
            rel_configs.append("package_managers")

        out: list[Path] = []
        seen: set[Path] = set()
        for rel in rel_configs:
            path = self._snapshot_root / rel
            if path.exists() and path.is_dir() and self._has_active_rules(path) and path not in seen:
                out.append(path)
                seen.add(path)
        return out

    def scan(
        self,
        files: List[SourceFile],
        registry,
        min_confidence: float = 0.55,
        project_root: str = "",
    ) -> List[Candidate]:
        """Run Semgrep and return Candidate objects."""
        self.project_root = project_root
        if not self.available or not files:
            return []

        file_paths = [str(f.path) for f in files]
        if not file_paths:
            return []

        candidates: List[Candidate] = []
        errors: List[str] = []
        snapshot_configs = self._snapshot_configs_for_files(files)
        configs: List[Tuple[str, str]] = [("local", str(p)) for p in self._local_configs]
        configs.extend(("community", str(p)) for p in snapshot_configs)
        configs.extend(("extra", c) for c in self._registry_configs)
        self._log(f"Scan configs selected: local={len(self._local_configs)} community={len(snapshot_configs)} extra={len(self._registry_configs)}")

        online_warnings: List[str] = []
        for kind, config in configs:
            self._log(f"Running config ({kind}): {config}")
            try:
                candidates.extend(self._run_config(config, file_paths, registry, min_confidence, kind))
            except Exception as ex:
                if kind == "extra" and self._is_registry_config(config):
                    online_warnings.append(f"{config}: {ex}")
                    continue
                errors.append(f"{kind}:{config}: {ex}")

        if online_warnings:
            print("[engine] Online/extra rule source warning(s); local bundled rules still ran:")
            for warning in online_warnings[:8]:
                print(f"[engine]   - {warning[:500]}")

        if errors:
            joined = "\n".join(errors[:12])
            raise RuntimeError(
                "Structural analysis engine execution failed. Packaged local rules and user-supplied local configs "
                "must be valid. Details:\n" + joined
            )

        self._log(f"Analyzer matched {len(candidates)} candidates")
        return candidates

    def _run_config(
        self,
        config: str,
        file_paths: List[str],
        registry,
        min_confidence: float,
        kind: str,
    ) -> List[Candidate]:
        """Run one Semgrep config directory/file or Registry ruleset."""
        cmd = [
            self.SEMGREP_CMD,
            "scan",
            "--config",
            config,
            "--json",
            "--quiet",
            "--metrics=off",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
        ]
        cmd.extend(file_paths)

        code, stdout, stderr = ut.run_subprocess(cmd, timeout=180)
        if code not in (0, 1):
            detail = (stderr or stdout or "unknown semgrep error")[:2000]
            raise RuntimeError(f"Analyzer scan failed for {config}: {detail}")
        if not stdout:
            return []

        return self._parse_output(stdout, config, registry, min_confidence, kind)

    @staticmethod
    def _snippet_from_file(path: str, line: int, before: int = 2, after: int = 2) -> str:
        """Fallback source snippet when Semgrep JSON omits line text."""
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            return ""
        if not lines or line <= 0:
            return ""
        start = max(1, line - before)
        end = min(len(lines), line + after)
        return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1))

    def _parse_output(
        self,
        json_output: str,
        config: str,
        registry,
        min_confidence: float,
        kind: str,
    ) -> List[Candidate]:
        """Parse Semgrep JSON output into Candidate objects."""
        try:
            data = json.loads(json_output)
        except json.JSONDecodeError:
            return []

        results = data.get("results", [])
        if not results:
            return []

        candidates: List[Candidate] = []
        seen: set[str] = set()

        for r in results:
            raw_path = r.get("path", "")
            path = (
                os.path.relpath(raw_path, start=self.project_root)
                if os.path.isabs(raw_path) and self.project_root
                else raw_path
            )
            path = path.replace("\\", "/")
            line = r.get("start", {}).get("line", 0)
            check_id = r.get("check_id", "")

            dedup_key = f"{path}:{line}:{check_id}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            extra = r.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            severity = str(extra.get("severity", "WARNING")).upper()
            message = extra.get("message", "") or "Security Finding"

            source_rule_id = metadata.get("source_rule_id", "")
            cwe_list = metadata.get("cwe", [])
            if isinstance(cwe_list, str):
                cwe_list = [cwe_list]

            # Community is Semgrep-only. Keep Semgrep rule IDs in the report
            # instead of mapping them to local heuristic skills.
            skill = None
            if registry is not None and source_rule_id:
                try:
                    skill = registry.maybe_get(source_rule_id)
                except Exception:
                    skill = None
            semgrep_rule_id = source_rule_id or check_id
            skill_ids = [semgrep_rule_id] if semgrep_rule_id else []
            skill_packs = [skill.pack] if skill else ([f"semgrep:{kind}"] if kind else ["semgrep"])
            cwe_final = cwe_list if cwe_list else (skill.cwe if skill else [])
            issue_type = (
                skill.issue_types[0]
                if skill and skill.issue_types
                else str(message).split("\n", 1)[0][:80] or "Security Finding"
            )
            risk_type = issue_type

            snippet = (extra.get("lines", "") or "").strip()
            if not snippet or snippet.lower() == "requires login":
                snippet = self._snippet_from_file(raw_path, line)

            sev_map = {"ERROR": 0.85, "WARNING": 0.70, "INFO": 0.55}
            confidence = sev_map.get(severity, min_confidence)
            if confidence < min_confidence:
                continue

            ext = Path(path).suffix.lower()
            lang_map = {
                ".py": "python",
                ".js": "javascript",
                ".ts": "typescript",
                ".jsx": "javascript",
                ".tsx": "typescript",
                ".java": "java",
                ".go": "go",
                ".rb": "ruby",
                ".php": "php",
                ".cs": "csharp",
                ".yml": "yaml",
                ".yaml": "yaml",
                ".json": "json",
                ".tf": "terraform",
                ".dockerfile": "dockerfile",
            }
            language = lang_map.get(ext, "unknown")

            candidates.append(
                Candidate(
                    candidate_id=f"semgrep:{check_id}:{path}:{line}",
                    file_path=path,
                    language=language,
                    line=line,
                    risk_type=str(risk_type),
                    rule_id=f"semgrep:{check_id}",
                    source_hint=check_id,
                    sink_hint=str(message)[:160],
                    snippet=snippet,
                    confidence_hint=confidence,
                    skill_ids=skill_ids,
                    skill_packs=skill_packs,
                    cwe=list(cwe_final),
                )
            )
        return candidates
