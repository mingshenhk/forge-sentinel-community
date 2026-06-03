from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def run_cmd(args, env=None):
    child_env = os.environ.copy()
    if env:
        child_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "forge_sentinel", *args],
        cwd=str(ROOT),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=120,
        env=child_env,
    )


class CliSmokeTests(unittest.TestCase):
    def test_profile_smoke(self):
        p = run_cmd(["profile", "--path", "examples/vulnerable-python", "--json"])
        self.assertEqual(p.returncode, 0, p.stdout)
        data = json.loads(p.stdout)
        self.assertIn("python", data["languages"])

    def test_help_points_to_requirements_install(self):
        p = run_cmd(["--help"])
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("pip install -r requirements.txt", p.stdout)
        self.assertNotIn("--semgrep {auto,on,off}", p.stdout)

    def test_rules_only_scan_generates_reports_when_semgrep_installed(self):
        if not (shutil.which("semgrep") or shutil.which("semgrep.exe")):
            self.skipTest("Semgrep is not installed; run python -m pip install -r requirements.txt")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "runs"
            p = run_cmd([
                "scan", "--path", "examples/vulnerable-python", "--no-llm",
                "--ruleset", "local-core",
                "--out", str(out), "--formats", "md,json,sarif",
            ])
            self.assertEqual(p.returncode, 0, p.stdout)
            run_dirs = sorted(out.iterdir())
            self.assertTrue(run_dirs, p.stdout)
            reports = run_dirs[-1] / "reports"
            self.assertTrue((reports / "report.md").exists())
            self.assertTrue((reports / "report.json").exists())
            self.assertTrue((reports / "report.sarif").exists())
            self.assertTrue((run_dirs[-1] / "privacy.json").exists())
            json.loads((reports / "report.json").read_text(encoding="utf-8"))
            sarif = json.loads((reports / "report.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif.get("version"), "2.1.0")
            privacy = json.loads((run_dirs[-1] / "privacy.json").read_text(encoding="utf-8"))
            self.assertEqual(privacy["source_code_outbound_behavior"], "none")
            self.assertNotIn("CodeGraphContext", p.stdout)
            stats = json.loads((run_dirs[-1] / "candidate_stats.json").read_text(encoding="utf-8"))
            self.assertEqual(stats.get("engine"), "structural-rules")

    def test_scan_fails_clearly_when_semgrep_missing(self):
        # Simulate a fresh environment before runtime dependencies are installed.
        p = run_cmd([
            "scan", "--path", "examples/vulnerable-python", "--no-llm", "--max-files", "1",
        ], env={"PATH": ""})
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("Required scan engine", p.stdout)
        self.assertIn("pip install -r requirements.txt", p.stdout)


    def test_packaged_semgrep_rules_are_yaml_parseable(self):
        try:
            import yaml
        except Exception:
            self.skipTest("PyYAML is not installed in this test environment")
        rules_dir = ROOT / "forge_sentinel" / "semgrep_rules"
        rule_files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))
        self.assertTrue(rule_files)
        for rule_file in rule_files:
            with self.subTest(rule_file=str(rule_file.relative_to(ROOT))):
                data = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
                self.assertIsInstance(data, dict)
                self.assertIn("rules", data)
                self.assertIsInstance(data["rules"], list)

    def test_packaged_semgrep_rules_do_not_use_legacy_regex_key(self):
        rules_dir = ROOT / "forge_sentinel" / "semgrep_rules"
        for rule_file in sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml")):
            text = rule_file.read_text(encoding="utf-8")
            self.assertNotIn("- regex:", text, f"Use Semgrep pattern-regex in {rule_file}")

    def test_new_ruleset_flag_is_documented(self):
        p = run_cmd(["scan", "--help"])
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("--ruleset", p.stdout)
        self.assertIn("community-full", p.stdout)

    def test_cloud_rejected_in_local_only(self):
        p = run_cmd([
            "scan", "--path", "examples/vulnerable-python", "--provider", "deepseek",
            "--privacy", "local-only", "--max-files", "1",
        ])
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("Refusing cloud provider", p.stdout)

    def test_redaction_masks_common_secrets(self):
        from forge_sentinel.privacy import redact_text
        fake_key = "sk-" + ("a" * 26)
        sample = f'token="{fake_key}" email admin@example.com mysql://u:p@127.0.0.1/db'
        redacted = redact_text(sample)
        self.assertNotIn(fake_key, redacted)
        self.assertNotIn('admin@example.com', redacted)
        self.assertNotIn('mysql://u:p@127.0.0.1/db', redacted)

    def test_run_ids_are_unique_enough(self):
        from forge_sentinel.utils import now_id
        ids = {now_id() for _ in range(5)}
        self.assertGreater(len(ids), 1)


if __name__ == "__main__":
    unittest.main()

class ReportPolicyTests(unittest.TestCase):
    def test_report_policy_baseline_and_ignore(self):
        from forge_sentinel.report_policy import apply_report_policy, write_baseline_file
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            findings = [
                {"issue_type": "Command Injection", "severity": "high", "file_path": "app.py", "start_line": 10, "cwe": "CWE-78"},
                {"issue_type": "Debug/Test Code Exposure", "severity": "low", "file_path": "debug.py", "start_line": 1, "cwe": "CWE-489"},
            ]
            baseline = td_path / "baseline.json"
            kept, stats = apply_report_policy(findings, min_severity="medium")
            self.assertEqual(len(kept), 1)
            self.assertEqual(stats["filtered_below_min_severity"], 1)
            write_baseline_file(baseline, kept, project="demo")
            kept2, stats2 = apply_report_policy(findings, min_severity="medium", baseline_file=baseline)
            self.assertEqual(len(kept2), 0)
            self.assertEqual(stats2["filtered_by_baseline"], 1)

    def test_scan_help_documents_ci_flags(self):
        p = run_cmd(["scan", "--help"])
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("--fail-on", p.stdout)
        self.assertIn("--baseline", p.stdout)
        self.assertIn("--ignore-file", p.stdout)


class EnhancedPolicyTests(unittest.TestCase):
    def test_scan_help_documents_enhanced_ci_flags(self):
        p = run_cmd(["scan", "--help"])
        self.assertEqual(p.returncode, 0, p.stdout)
        for flag in ["--ci", "--fail-on-new", "--max-findings", "--max-high", "--max-critical"]:
            self.assertIn(flag, p.stdout)

    def test_policy_failure_reasons(self):
        from forge_sentinel.report_policy import policy_failure_reasons
        findings = [
            {"severity": "critical", "issue_type": "Command Injection", "file_path": "app.py", "start_line": 1, "cwe": "CWE-78"},
            {"severity": "high", "issue_type": "SQL Injection", "file_path": "app.py", "start_line": 2, "cwe": "CWE-89"},
        ]
        reasons = policy_failure_reasons(findings, fail_on_new="high", max_critical=0, max_high=1)
        joined = "\n".join(reasons)
        self.assertIn("--fail-on-new high", joined)
        self.assertIn("--max-critical 0", joined)
        self.assertIn("--max-high 1", joined)


class CommunityProBoundaryTests(unittest.TestCase):
    def test_agent_mcp_rules_not_shipped_in_community_snapshot(self):
        snapshot = ROOT / "forge_sentinel" / "semgrep_rules" / "community_snapshot"
        self.assertFalse((snapshot / "ai").exists(), "Agent/MCP upstream ai/ rules belong in Pro/Team packs, not Community")
        names = [str(p.relative_to(ROOT)).lower() for p in snapshot.rglob("*") if p.is_file()]
        self.assertFalse(any("mcp-" in n or "agent-unbounded" in n for n in names))

    def test_agent_examples_not_shipped_in_community(self):
        self.assertFalse((ROOT / "examples" / "vulnerable-agent").exists())
        self.assertFalse((ROOT / "examples" / "clean-agent").exists())

    def test_local_heuristic_skills_are_removed_from_community(self):
        from forge_sentinel.rules import SkillRegistry
        registry = SkillRegistry()
        self.assertEqual(registry.all_skills(), [])
        self.assertEqual(registry.pack_names(), [])
        self.assertFalse((ROOT / "forge_sentinel" / "review" / "candidate_gen.py").exists())

class ReportQualityTests(unittest.TestCase):
    def test_quality_policy_hides_fixed_clear_and_clusters_eval(self):
        from forge_sentinel.quality import apply_quality_policy
        findings = [
            {
                "issue_type": "Possible command injection",
                "severity": "high",
                "confidence": 0.85,
                "file_path": "cli.py",
                "start_line": 1,
                "end_line": 1,
                "cwe": "CWE-78",
                "rules_used": ["command_execution"],
                "related_detections": {"rule_id": "semgrep:python-os-system"},
                "vulnerable_snippet": 'os.system("cls" if os.name == "nt" else "clear")',
            },
            {
                "issue_type": "Dynamic code execution detected",
                "severity": "high",
                "confidence": 0.85,
                "file_path": "session.py",
                "start_line": 81,
                "end_line": 81,
                "cwe": "CWE-94",
                "rules_used": ["dynamic_code_execution"],
                "related_detections": {"rule_id": "semgrep:python-eval-exec"},
                "vulnerable_snippet": "compiled = compile(code, '<input>', 'eval')",
            },
            {
                "issue_type": "Dynamic code execution detected",
                "severity": "high",
                "confidence": 0.85,
                "file_path": "session.py",
                "start_line": 82,
                "end_line": 82,
                "cwe": "CWE-94",
                "rules_used": ["dynamic_code_execution"],
                "related_detections": {"rule_id": "semgrep:python-eval-exec"},
                "vulnerable_snippet": "result = eval(compiled, self.namespace)",
            },
            {
                "issue_type": "Untrusted user input in importlib.import_module",
                "severity": "medium",
                "confidence": 0.7,
                "file_path": "providers/__init__.py",
                "start_line": 13,
                "end_line": 13,
                "cwe": "CWE-706: Use of Incorrectly-Resolved Name or Reference",
                "rules_used": ["non-literal-import"],
                "related_detections": {"rule_id": "semgrep:non-literal-import"},
                "vulnerable_snippet": "module = import_module(module_path)",
            },
        ]
        default, stats = apply_quality_policy(findings, mode="default")
        self.assertEqual(len(default), 1)
        self.assertEqual(default[0]["issue_type"], "Dynamic Code Execution")
        self.assertEqual(stats["filtered_known_false_positive"], 1)
        self.assertEqual(stats["filtered_audit_only"], 1)
        self.assertEqual(stats["clustered_nearby"], 1)
        audit, audit_stats = apply_quality_policy(findings, mode="audit")
        self.assertEqual(len(audit), 2)
        self.assertEqual(audit_stats["filtered_known_false_positive"], 1)
        paranoid, paranoid_stats = apply_quality_policy(findings, mode="paranoid")
        self.assertEqual(len(paranoid), 4)
        self.assertEqual(paranoid_stats["quality_output_findings"], 4)

    def test_scan_help_documents_quality_modes(self):
        p = run_cmd(["scan", "--help"])
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("--audit", p.stdout)
        self.assertIn("--paranoid", p.stdout)
