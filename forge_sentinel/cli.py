#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI entry point for ForgeSentinel Community.

Usage:
  forge-sentinel scan --path /path/to/project
  forge-sentinel profile --path /path/to/project
  forge-sentinel model-check
  forge-sentinel graph-build --path /path/to/project
"""

from __future__ import annotations

import argparse
import json
import os
import traceback
from pathlib import Path
from typing import List, Optional, Tuple

from . import utils as ut
from .config import DEFAULT_HOST, DEFAULT_PORT
from .llm.local import LlamaServerManager
from .models import ScanConfig
from .profiler import ProjectProfiler
from .review.graph import CodeGraphContextBackend
from .runner import ScanRunner
from .scanner import ProjectScanner


def parse_formats(v: str) -> Tuple[str, ...]:
    parts = [x.strip().lower() for x in v.split(",") if x.strip()]
    bad = [x for x in parts if x not in {"md", "txt", "html", "json", "sarif"}]
    if bad:
        raise argparse.ArgumentTypeError(
            f"Unsupported formats: {', '.join(bad)}"
        )
    return tuple(parts or ["md", "html", "json", "sarif"])



def parse_semgrep_configs(v: str) -> Tuple[str, ...]:
    parts = tuple(x.strip() for x in v.split(",") if x.strip())
    return parts


def normalize_ruleset(v: str) -> str:
    aliases = {
        "local": "local-core",
        "default": "community-full",
        "full": "community-full",
        "paranoid": "community-paranoid",
    }
    return aliases.get(v, v)

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="forge-sentinel",
        description="ForgeSentinel Community local-first SAST. First install dependencies with: python -m pip install -r requirements.txt",
    )
    sub = p.add_subparsers(dest="command")

    # scan subcommand
    scan = sub.add_parser("scan", description="Scan a project. Semgrep is required; use --no-llm for rules/Semgrep-only scanning.")
    scan.add_argument("--path", required=True)
    scan.add_argument("--mode", choices=["project", "single"], default="project")
    scan.add_argument("--file")
    scan.add_argument("--out", default="runs")
    scan.add_argument("--no-llm", action="store_true", help="Rules/Semgrep-only scan; no LLM calls and no code leaves the machine")
    scan.add_argument("--privacy", default="local-only", choices=["local-only", "minimal-cloud", "redacted-cloud"], help="Outbound code policy. local-only rejects cloud providers.")
    scan.add_argument(
        "--graph-backend", default="codegraphcontext",
        choices=["codegraphcontext", "auto", "none"],
    )
    scan.add_argument(
        "--strength", default="standard",
        choices=["quick", "standard", "deep"],
    )
    # Deprecated no-op flags retained only for old scripts. Community is Semgrep-only.
    scan.add_argument("--skills", default="none", help=argparse.SUPPRESS)
    scan.add_argument("--skill-pack", default="none", help=argparse.SUPPRESS)
    scan.add_argument("--model", default="auto")
    scan.add_argument("--llama-server", default="auto")
    scan.add_argument("--host", default=DEFAULT_HOST)
    scan.add_argument("--port", type=int, default=DEFAULT_PORT)
    scan.add_argument("--ctx", type=int, default=8192)
    scan.add_argument("--gpu-layers", default="auto")
    scan.add_argument("--max-files", type=int, default=2000)
    scan.add_argument("--max-candidates", type=int, default=500)
    scan.add_argument("--max-candidates-per-file", type=int, default=80)
    scan.add_argument("--max-candidates-per-line", type=int, default=3)
    scan.add_argument("--min-confidence-hint", type=float, default=0.35)
    scan.add_argument(
        "--min-severity",
        choices=["info", "low", "medium", "high", "critical"],
        default="info",
        help="Only report findings at or above this severity. Default: info.",
    )
    scan.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Return a non-zero exit code when a reported finding meets or exceeds this severity. Default: none.",
    )

    scan.add_argument(
        "--ci",
        action="store_true",
        help="CI convenience mode: defaults to --min-severity medium, --fail-on high, and md,json,sarif formats unless explicitly overridden.",
    )
    scan.add_argument(
        "--fail-on-new",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Fail when a non-baselined/non-ignored reported finding meets or exceeds this severity. Alias-friendly CI gate for new findings.",
    )
    scan.add_argument(
        "--max-findings",
        type=int,
        default=None,
        help="Fail when the number of reported findings is greater than this value.",
    )
    scan.add_argument(
        "--max-high",
        type=int,
        default=None,
        help="Fail when reported high+critical findings are greater than this value.",
    )
    scan.add_argument(
        "--max-critical",
        type=int,
        default=None,
        help="Fail when reported critical findings are greater than this value.",
    )
    scan.add_argument(
        "--baseline",
        help="Baseline JSON file. Findings already in the baseline are filtered from reports and fail gates.",
    )
    scan.add_argument(
        "--write-baseline",
        help="Write the current reported findings to a baseline JSON file after filtering ignore/min-severity.",
    )
    scan.add_argument(
        "--ignore-file",
        help="Optional ignore file. Defaults to .forge-sentinel-ignore when present in the scanned project.",
    )
    scan.add_argument("--dry-run-candidates", action="store_true")
    scan.add_argument("--verbose", action="store_true", help="Show low-level engine details and raw analyzer progress.")
    scan.add_argument(
        "--audit",
        action="store_true",
        help="Show audit-oriented medium findings that are hidden in the concise default report.",
    )
    scan.add_argument(
        "--paranoid",
        action="store_true",
        help="Show all structural rule matches and, unless overridden, run the broadest packaged ruleset.",
    )
    scan.add_argument("--keep-server", action="store_true")
    scan.add_argument(
        "--formats", type=parse_formats, default=("md", "html", "json", "sarif"),
    )
    # DeepSeek options
    scan.add_argument(
        "--provider", default="local",
        choices=["local", "deepseek", "auto"],
        help="LLM provider. Default is local. auto is local-first and cloud only when privacy allows.",
    )
    scan.add_argument(
        "--deepseek-model", default="deepseek-chat",
        help="DeepSeek model name",
    )
    scan.add_argument(
        "--deepseek-base-url", default="https://api.deepseek.com",
        help="DeepSeek API base URL",
    )
    # Semgrep options
    scan.add_argument("--semgrep-rules-dir", help="Custom local Semgrep rules directory")
    scan.add_argument(
        "--ruleset",
        dest="ruleset",
        default="community-full",
        choices=["local-core", "community-full", "community-paranoid", "online-registry"],
        help=(
            "Semgrep ruleset. local-core=bundled project rules only; "
            "community-full=local-core + vendored Semgrep Community snapshot; "
            "community-paranoid=all vendored snapshot rules for high recall; "
            "online-registry=explicitly allow Semgrep Registry configs. Default: community-full."
        ),
    )
    scan.add_argument(
        "--semgrep-preset",
        dest="legacy_semgrep_preset",
        choices=["local", "default", "full", "paranoid"],
        help="Backward-compatible alias. Prefer --ruleset local-core/community-full/community-paranoid/online-registry.",
    )
    scan.add_argument(
        "--semgrep-config",
        type=parse_semgrep_configs,
        default=(),
        help="Additional Semgrep --config values, comma-separated, e.g. p/flask,p/java or path/to/rules.yaml",
    )

    # graph-build subcommand
    gb = sub.add_parser("graph-build")
    gb.add_argument("--path", required=True)

    # model-check subcommand
    mc = sub.add_parser("model-check")
    mc.add_argument("--model", default="auto")
    mc.add_argument("--llama-server", default="auto")

    # profile subcommand
    pr = sub.add_parser("profile")
    pr.add_argument("--path", required=True)
    pr.add_argument("--max-files", type=int, default=2000)
    pr.add_argument("--json", action="store_true")

    return p


def cmd_model_check(args) -> int:
    mgr = LlamaServerManager(
        DEFAULT_HOST,
        DEFAULT_PORT,
        None if args.llama_server == "auto" else Path(args.llama_server),
        None if args.model == "auto" else Path(args.model),
    )
    print("llama-server:", mgr.llama_server_path)
    print("model:", mgr.model_path)
    print("Note: vision/mmproj/clip/projector are auto-excluded.")
    return 0


def cmd_graph_build(args) -> int:
    backend = CodeGraphContextBackend(Path(args.path), True)
    return 0 if backend.index() else 1


def cmd_profile(args) -> int:

    root = Path(args.path).resolve()
    files = ProjectScanner(root, args.max_files).scan()
    profile = ProjectProfiler(root, files).build()
    data = profile.to_dict()
    data["engine"] = "structural-rules"
    data["auto_enabled_skill_ids"] = []

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(f"root: {profile.root}")
        print(f"files: {profile.files_scanned_for_profile}")
        print(f"languages: {profile.languages}")
        print(f"traits: {', '.join(profile.traits)}")
        print("engine: structural-rules")
        print("auto_enabled_skills: 0")
    return 0


def cmd_scan(args) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Project path does not exist: {root}")
        return 2

    single = Path(args.file).resolve() if args.mode == "single" and args.file else None
    if args.mode == "single" and not single:
        print("Single file mode requires --file")
        return 2

    # Semgrep is a required Community runtime dependency.
    # Developers should install it with: python -m pip install -r requirements.txt
    semgrep_enabled = True

    if args.no_llm and args.provider != "local":
        print("--no-llm ignores LLM provider; use --provider local or omit --provider.")
        return 2
    if args.privacy == "local-only" and args.provider == "deepseek":
        print("Refusing cloud provider with --privacy local-only. Use --privacy minimal-cloud or redacted-cloud to opt in.")
        return 2

    semgrep_rules_dir = Path(args.semgrep_rules_dir).resolve() if args.semgrep_rules_dir else None
    ignore_file = Path(args.ignore_file).resolve() if args.ignore_file else (root / ".forge-sentinel-ignore" if (root / ".forge-sentinel-ignore").exists() else None)
    baseline_file = Path(args.baseline).resolve() if args.baseline else None
    write_baseline = Path(args.write_baseline).resolve() if args.write_baseline else None

    # CI convenience mode keeps explicit user choices, but provides safe defaults
    # for common GitHub/GitLab quality gate usage.
    if args.ci:
        if args.min_severity == "info":
            args.min_severity = "medium"
        if args.fail_on == "none" and args.fail_on_new == "none":
            args.fail_on_new = "high"
        if args.formats == ("md", "html", "json", "sarif"):
            args.formats = ("md", "json", "sarif")

    selected_ruleset = normalize_ruleset(args.legacy_semgrep_preset or args.ruleset)
    report_mode = "paranoid" if args.paranoid else "audit" if args.audit else "default"
    # Product defaults stay concise. Explicit paranoid mode switches both report
    # filtering and packaged rule selection to high-recall unless the legacy
    # preset was explicitly supplied.
    if args.paranoid and not args.legacy_semgrep_preset and args.ruleset == "community-full":
        selected_ruleset = "community-paranoid"
    from .review.semgrep import SemgrepIntegration
    semgrep_preflight = SemgrepIntegration(
        semgrep_rules_dir,
        preset=selected_ruleset,
        extra_configs=args.semgrep_config,
        verbose=args.verbose,
    )
    if not semgrep_preflight.available:
        print("Required scan engine is missing. Install dependencies first: python -m pip install -r requirements.txt")
        return 2

    cfg = ScanConfig(
        project_path=root,
        scan_mode=args.mode,
        single_file=single,
        out_dir=Path(args.out).resolve(),
        graph_backend=args.graph_backend,
        scan_strength=args.strength,
        skills_mode=args.skills,
        skill_pack_mode=args.skill_pack,
        model_path=None if args.model == "auto" else Path(args.model).resolve(),
        llama_server_path=None if args.llama_server == "auto" else Path(args.llama_server).resolve(),
        host=args.host,
        port=args.port,
        context_size=args.ctx,
        gpu_layers=args.gpu_layers,
        max_files=args.max_files,
        max_candidates=args.max_candidates,
        dry_run_candidates=args.dry_run_candidates,
        keep_server=args.keep_server,
        report_formats=args.formats,
        max_candidates_per_file=args.max_candidates_per_file,
        max_candidates_per_line=args.max_candidates_per_line,
        min_confidence_hint=args.min_confidence_hint,
        min_severity=args.min_severity,
        fail_on=args.fail_on,
        fail_on_new=args.fail_on_new,
        max_findings=args.max_findings,
        max_high=args.max_high,
        max_critical=args.max_critical,
        ci_mode=args.ci,
        ignore_file=ignore_file,
        baseline_file=baseline_file,
        write_baseline=write_baseline,
        semgrep_enabled=semgrep_enabled,
        semgrep_required=True,
        semgrep_rules_dir=semgrep_rules_dir,
        semgrep_preset=selected_ruleset,
        semgrep_configs=args.semgrep_config,
        no_llm=args.no_llm,
        privacy_mode=args.privacy,
        provider=args.provider,
        deepseek_model=args.deepseek_model,
        deepseek_base_url=args.deepseek_base_url,
        verbose=args.verbose,
        report_mode=report_mode,
    )
    return ScanRunner(cfg).run()


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        commands = {
            "scan": cmd_scan,
            "graph-build": cmd_graph_build,
            "model-check": cmd_model_check,
            "profile": cmd_profile,
        }
        return commands[args.command](args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except Exception as ex:
        print(f"Error: {type(ex).__name__}: {ex}")
        if os.environ.get("FORGE_SENTINEL_DEBUG") == "1":
            traceback.print_exc()
        else:
            print("Set FORGE_SENTINEL_DEBUG=1 to show a full traceback.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
