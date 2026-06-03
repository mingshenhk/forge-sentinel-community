#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Privacy helpers for outbound LLM requests.

The scanner is local-first. Cloud providers are opt-in. When redacted-cloud
mode is enabled, messages are redacted before they leave the machine.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict, List


REDACTION_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.I | re.S), "<PRIVATE_KEY_REDACTED>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<AWS_ACCESS_KEY_REDACTED>"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "<AWS_TEMP_KEY_REDACTED>"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), "<OPENAI_STYLE_KEY_REDACTED>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "<GITHUB_TOKEN_REDACTED>"),
    (re.compile(r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*(['\"])[^'\"]{6,}\2"), r"\1=<SECRET_REDACTED>"),
    (re.compile(r"(?i)\b(mysql|postgres|postgresql|mongodb|redis)://[^\s'\"<>]+"), "<DATABASE_URL_REDACTED>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP_REDACTED>"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<EMAIL_REDACTED>"),
]


def redact_text(text: str) -> str:
    """Redact common secrets and sensitive identifiers from a text blob."""
    out = text or ""
    for pattern, replacement in REDACTION_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_obj(obj: Any) -> Any:
    """Recursively redact strings inside JSON-like objects."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


class PrivacyAwareLLMClient:
    """LLM client wrapper that enforces outbound privacy policy."""

    def __init__(self, inner: Any, privacy_mode: str, run_dir: Path | None = None):
        self.inner = inner
        self.privacy_mode = privacy_mode
        self.run_dir = run_dir

    def chat(self, messages: List[Dict[str, str]], *args: Any, **kwargs: Any) -> str:
        outbound = messages
        if self.privacy_mode == "redacted-cloud":
            outbound = redact_obj(copy.deepcopy(messages))
        return self.inner.chat(outbound, *args, **kwargs)


def write_privacy_manifest(path: Path, *, provider: str, privacy_mode: str, no_llm: bool) -> None:
    """Write a local manifest explaining the scan's outbound-code behavior."""
    manifest = {
        "provider": provider,
        "privacy_mode": privacy_mode,
        "no_llm": bool(no_llm),
        "source_code_outbound_behavior": (
            "none" if no_llm or provider == "local" or privacy_mode == "local-only"
            else "minimal_candidate_context_redacted" if privacy_mode == "redacted-cloud"
            else "minimal_candidate_context"
        ),
        "cloud_is_explicit_opt_in": provider not in {"local", "rules-only"},
        "notes": [
            "Rule and Semgrep scanning run locally.",
            "Cloud LLM mode is rejected when privacy_mode is local-only.",
            "redacted-cloud mode redacts common secrets before outbound LLM calls.",
            "Local run artifacts may contain source snippets; keep the runs directory private.",
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
