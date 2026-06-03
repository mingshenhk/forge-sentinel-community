#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Graph context building for security review.

Provides:
  - CodeGraphContextBackend: interfaces with external codegraph CLI tool
  - DataFlowAnalyzer: lightweight intra-file taint tracing
  - GraphContextBuilder: assembles context for LLM review
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import utils as ut
from ..models import Candidate, SecuritySkill, SourceFile

# Data-flow source patterns used only for optional LLM context building.
# They do not generate findings in Community; findings are Semgrep-only.
SOURCE_PATTERNS = [
    (r"\brequest\.(args|form|json|data|files|body|params|query|cookies|headers)\b", "http_request"),
    (r"\breq\.(query|body|params|headers|files)\b", "http_request"),
    (r"\b(input\s*\(|raw_input\s*\()", "stdin"),
    (r"\b(argv|sys\.argv|command_line_args)\b", "cli_arg"),
    (r"\b(getenv|os\.getenv|os\.environ|process\.env|System\.getenv|std::env::var|env\s*\()", "env_var"),
    (r"\b(body|payload|data)\s*[:=]\s*(request|req|event|message|notification)", "untrusted_input"),
    (r"\b(read\s*\(|readText|readFile|readFileSync|file_get_contents|File\.readAllText|Files\.readString|os\.ReadFile|std::fs::read_to_string)\b", "file_read"),
    (r"\b(recv|readline|next|data|message|response\.text|resp\.body|result)\s*[:=]", "network_input"),
    (r"\b(find|findOne|findById|findAll|select|query|execute|fetchAll|getResult)\s*\(", "db_result"),
]


class CodeGraphContextBackend:
    """Interface with external CodeGraphContext CLI for call graph analysis."""

    def __init__(self, root: Path, enabled: bool = True):
        self.root = root.resolve()
        self.enabled = enabled
        self.available = False

    def check(self) -> bool:
        return bool(self.enabled and shutil.which("codegraphcontext"))

    def index(self) -> bool:
        if not self.check():
            print("[graph] CodeGraphContext not detected, using fallback.")
            return False
        cmd = shutil.which("codegraphcontext")
        print("[graph] Running CodeGraphContext index...")
        code, out, err = ut.run_subprocess(
            [cmd, "index", str(self.root)], cwd=self.root, timeout=600
        )
        self.available = code == 0
        if not self.available:
            print("[graph] CodeGraphContext failed, fallback:", (out + err)[-1000:])
        else:
            print("[graph] CodeGraphContext index complete.")
        return self.available

    def query_callers(self, symbol: str) -> str:
        if not self.available or not symbol:
            return ""
        code, out, err = ut.run_subprocess(
            [shutil.which("codegraphcontext"), "analyze", "callers", symbol],
            cwd=self.root,
            timeout=60,
        )
        return out.strip() if code == 0 else (out + err).strip()


class DataFlowAnalyzer:
    """Lightweight intra-file taint tracer using regex-based variable backtracing.

    For a candidate at a sink, scans backward through the file to find
    how the variable was assigned and whether it traces to a user-controlled source.
    """

    SOURCE_PATTERNS = list(SOURCE_PATTERNS)

    SINK_EXTRACTORS: Dict[str, List[re.Pattern]] = {
        "Command Injection": [
            re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]"),
            re.compile(r"system\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "Dynamic Code Execution": [
            re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]"),
            re.compile(r"compile\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "Path Traversal": [
            re.compile(r"\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*[,\)]"),
            re.compile(r"open\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "Arbitrary File Read": [
            re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]"),
            re.compile(r"readFile\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "Arbitrary File Write": [
            re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]"),
            re.compile(r"writeFile\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "SQL Injection": [
            re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]"),
            re.compile(r"execute\s*\(\s*([A-Za-z_]\w*)"),
        ],
        "SSRF": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
        "XSS": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
        "Template Injection": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
        "Open Redirect": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
        "Unsafe Deserialization": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
        "NoSQL Injection": [re.compile(r"\(\s*([A-Za-z_]\w*)\s*[,\)]")],
    }

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def analyze(
        self, c: Candidate, lines: List[str]
    ) -> Dict[str, Any]:
        """Perform lightweight data-flow analysis for a candidate."""
        result: Dict[str, Any] = {
            "source_found": False,
            "source_type": None,
            "source_line": None,
            "source_snippet": None,
            "trace_steps": [],
            "flow_description": "No data-flow trace available.",
        }
        if not lines or c.line < 1 or c.line > len(lines):
            return result

        sink_line = lines[c.line - 1]
        var_name = self._extract_variable(sink_line, c.risk_type, c.file_path)
        if not var_name:
            return result

        trace = self._backtrace_variable(lines, c.line, var_name)
        if not trace:
            return result

        result["trace_steps"] = trace["steps"]

        origin_text = trace.get("origin_text", "")

        src_type = self._classify_source(origin_text)
        if src_type:
            result["source_found"] = True
            result["source_type"] = src_type
            result["source_line"] = trace["origin_lineno"]
            result["source_snippet"] = origin_text[:240]
            flow_parts = [f"Variable `{var_name}` on line {c.line}"]
            for step in trace["steps"]:
                flow_parts.append(f"  -> {step}")
            flow_parts.append(
                f"  -> Source: [{src_type}] line {trace['origin_lineno']}: "
                f"{origin_text[:120].strip()}"
            )
            result["flow_description"] = "\n".join(flow_parts)
        elif trace["origin_lineno"] < c.line:
            flow_parts = [f"Variable `{var_name}` on line {c.line}"]
            for step in trace["steps"]:
                flow_parts.append(f"  -> {step}")
            result["flow_description"] = "\n".join(flow_parts)

        return result

    def _extract_variable(
        self, line: str, risk_type: str, file_path: str
    ) -> Optional[str]:
        patterns = self.SINK_EXTRACTORS.get(risk_type, [])
        for pat in patterns:
            m = pat.search(line)
            if m:
                var = m.group(1).strip()
                if var and not var.startswith(
                    ("'", '"', "0", "1", "true", "false", "null", "None")
                ):
                    return var

        m = re.search(r"\(\s*[A-Za-z_]\w*\s*=\s*([A-Za-z_]\w*)", line)
        if m:
            var = m.group(1).strip()
            if var and len(var) >= 2:
                return var

        m = re.search(r"\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*[,\)]", line)
        if m:
            var = m.group(1).strip()
            if var and not var.startswith(
                ("'", '"', "0", "1", "true", "false", "null", "None")
            ):
                return var
        return None

    def _backtrace_variable(
        self, lines: List[str], start_line: int, var_name: str, max_steps: int = 10
    ) -> Optional[Dict]:
        visited: set[str] = set()
        current_var = var_name
        current_line = start_line
        steps: List[str] = []

        for _ in range(max_steps):
            visited.add(current_var)
            origin = self._find_assignment(lines, current_line, current_var)
            if not origin:
                break

            lineno, line_text = origin
            steps.append(f"line {lineno}: {line_text.strip()[:160]}")

            src_type = self._classify_source(line_text)
            if src_type:
                return {
                    "origin_lineno": lineno,
                    "origin_text": line_text,
                    "steps": steps,
                }

            rhs_vars = self._extract_rhs_variables(line_text, current_var)
            if not rhs_vars:
                return {
                    "origin_lineno": lineno,
                    "origin_text": line_text,
                    "steps": steps,
                }

            next_var = None
            for v in rhs_vars:
                if v not in visited:
                    next_var = v
                    break
            if not next_var:
                break
            current_var = next_var
            current_line = lineno

        return {"origin_lineno": 1, "origin_text": lines[0], "steps": steps}

    def _find_assignment(
        self, lines: List[str], start: int, var_name: str
    ) -> Optional[Tuple[int, str]]:
        patterns = [
            re.compile(r"^\s*" + re.escape(var_name) + r"\s*(?:=|:=)\s*"),
            re.compile(r"^\s*" + re.escape(var_name) + r"\s*:\s*\w+\s*=\s*"),
            re.compile(r"^\s*(self\.)?\s*" + re.escape(var_name) + r"\s*=\s*"),
            re.compile(r"^\s*(let|var|const|val)\s+" + re.escape(var_name) + r"\s*="),
            re.compile(r"^\s*" + re.escape(var_name) + r"\s*:=\s*"),
        ]
        for lineno in range(start - 1, -1, -1):
            line = lines[lineno]
            for pat in patterns:
                if pat.search(line) and "=" in line:
                    return (lineno + 1, line)
            if re.search(r"(def|fun|fn|function|lambda)", line):
                if re.search(r"\b" + re.escape(var_name) + r"\b\s*[,)]", line):
                    return (lineno + 1, line)
        return None

    def _extract_rhs_variables(self, line: str, assigned_var: str) -> List[str]:
        eq_idx = line.find("=")
        if eq_idx < 0:
            return []
        rhs = line[eq_idx + 1:].strip()
        rhs = re.sub(r"'[^']*'", "", rhs)
        rhs = re.sub(r'"[^"]*"', "", rhs)
        rhs = re.sub(r'\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w+)*\s*\([^)]*\)', "", rhs)

        keywords = {
            "if", "else", "for", "while", "def", "class", "return", "import",
            "from", "true", "false", "null", "none", "nil", "undefined",
            "self", "this", "super", "new", "try", "catch", "finally", "in",
            "and", "or", "not", "is", "lambda", "yield", "with", "as",
            "void", "int", "str", "bool", "float", "list", "dict", "set",
            "var", "let", "const", "val", "fun", "fn", "def", "proc",
        }
        vars_found: set[str] = set()
        for m in re.finditer(r"\b([A-Za-z_]\w*)\b", rhs):
            v = m.group(1)
            if (
                v not in keywords
                and v != assigned_var
                and not v[0].isupper()
                and len(v) >= 2
            ):
                vars_found.add(v)
        return list(vars_found)

    def _classify_source(self, line: str) -> Optional[str]:
        for pattern, src_type in self.SOURCE_PATTERNS:
            if re.search(pattern, line, re.I):
                return src_type
        return None


class GraphContextBuilder:
    """Assembles review context for a candidate from graph, dataflow, and skills."""

    def __init__(
        self,
        root: Path,
        files_by_rel: Dict[str, SourceFile],
        graph: CodeGraphContextBackend,
        registry,
        strength: str = "standard",
    ):
        self.root = root
        self.files = files_by_rel
        self.graph = graph
        self.registry = registry
        self.strength = strength
        self.dflow = DataFlowAnalyzer(root)

    def build(self, c: Candidate) -> Dict[str, Any]:
        """Build context dict for a candidate."""
        sf = self.files.get(c.file_path)
        lines = sf.text.splitlines() if sf else []

        s = max(1, c.line - 50)
        e = min(len(lines), c.line + 50)
        if self.strength == "quick":
            s = max(1, c.line - 25)
            e = min(len(lines), c.line + 25)
        if self.strength == "deep":
            s = max(1, c.line - 100)
            e = min(len(lines), c.line + 100)

        code = (
            "\n".join(f"{n}: {lines[n-1]}" for n in range(s, e + 1))
            if sf else ""
        )
        imports = (
            [
                ln.strip() for ln in lines[:300]
                if re.search(
                    r"^\s*(import|from|#include|using|use\s+|const .*require|package\s+)", ln
                )
            ]
            if sf else []
        )

        active = []
        for sid in c.skill_ids:
            sk = self.registry.maybe_get(sid)
            if sk:
                active.append({
                    "id": sk.id, "name": sk.name, "pack": sk.pack,
                    "cwe": sk.cwe, "issue_types": sk.issue_types,
                    "severity_hint": sk.severity_hint,
                })

        dflow_ctx = self.dflow.analyze(c, lines)

        return {
            "project": {
                "root": str(self.root),
                "graph_backend": "codegraphcontext" if self.graph.available else "fallback_builtin",
            },
            "file": {"path": c.file_path, "language": c.language},
            "candidate": c.to_dict(),
            "imports": imports[:60],
            "graph_queries": {"callers_text": ""},
            "related_code": {"current_block": code},
            "active_skills": active,
            "dataflow": dflow_ctx,
        }
