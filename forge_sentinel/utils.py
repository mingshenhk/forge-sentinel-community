#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Utility functions for ForgeSentinel Community."""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import socket
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


def now_id() -> str:
    """Generate a timestamp-based ID for run directories."""
    return _dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S-%f")


def script_dir() -> Path:
    """Get the directory of the current script."""
    try:
        return Path(__file__).resolve().parent
    except NameError:
        return Path.cwd().resolve()


def split_csv(v: str) -> List[str]:
    """Split a comma-separated string into a list of trimmed values."""
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def normalize_ws(s: str) -> str:
    """Normalize whitespace in a string."""
    return re.sub(r"\s+", " ", s or "").strip()


def safe_read_text(path: Path, max_bytes: int = 2_000_000) -> Optional[str]:
    """Safely read text from a file with encoding fallback."""
    try:
        if not path.exists() or not path.is_file() or path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
        for enc in ("utf-8", "utf-8-sig", "gb18030", "latin-1"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                pass
        return data.decode("utf-8", errors="replace")
    except Exception:
        return None


def run_subprocess(
    cmd: List[str],
    cwd: Optional[Path] = None,
    timeout: Optional[int] = None,
) -> Tuple[int, str, str]:
    """Run a subprocess and return (returncode, stdout, stderr).

    Empty proxy environment variables can break Semgrep's OCaml runtime on
    some systems. Remove blank proxy values and disable Semgrep telemetry/version
    checks for deterministic local-first scans.
    """
    env = os.environ.copy()
    for key in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
        "ENV_HTTP_PROXY", "ENV_HTTPS_PROXY", "ENV_ALL_PROXY",
    ):
        if env.get(key, "") == "":
            env.pop(key, None)
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    env.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    try:
        p = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as ex:
        return 124, ex.stdout or "", ex.stderr or f"Timeout after {timeout}s"
    except FileNotFoundError as ex:
        return 127, "", str(ex)
    except Exception as ex:
        return 1, "", f"{type(ex).__name__}: {ex}"


def is_port_open(host: str, port: int, timeout: float = 0.8) -> bool:
    """Check if a TCP port is open."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def http_json(
    url: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Make an HTTP request and parse JSON response."""
    data = (
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if payload is not None
        else None
    )
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=data,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except urllib.error.URLError as e:
        raise RuntimeError(f"HTTP request failed: {e.reason}") from e
    except socket.timeout:
        raise RuntimeError(f"HTTP request timed out ({timeout}s)")


def strip_think_blocks(text: str) -> str:
    """Remove think blocks and code fences from LLM output."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S | re.I)
    text = re.sub(r"```(?:json)?", "", text, flags=re.I).replace("```", "")
    return text.strip()


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """Extract a JSON object from LLM output text."""
    text = strip_think_blocks(text)
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    i, j = text.find("{"), text.rfind("}")
    if i >= 0 and j > i:
        chunk = text[i : j + 1]
        for variant in (chunk, re.sub(r",\s*([}\]])", r"\1", chunk)):
            try:
                obj = json.loads(variant)
                return obj if isinstance(obj, dict) else None
            except Exception:
                pass
    return None


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    """Write rows to a JSONL file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def append_jsonl(path: Path, row: Dict[str, Any]) -> None:
    """Append a row to a JSONL file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")



def update_latest_run_pointer(run_dir: Path) -> None:
    """Update `<out>/latest` to point at or copy the newest run directory.

    Symlinks are preferred because they are cheap and work well in CI. On
    Windows without symlink privileges, fall back to a clean directory copy so
    paths like `runs/latest/reports/report.sarif` still work.
    """
    run_dir = run_dir.resolve()
    latest = run_dir.parent / "latest"
    try:
        if latest.is_symlink() or latest.is_file():
            latest.unlink()
        elif latest.exists():
            shutil.rmtree(latest)
        try:
            latest.symlink_to(run_dir.name, target_is_directory=True)
        except Exception:
            shutil.copytree(run_dir, latest)
    except Exception:
        # Latest pointer is a convenience feature; it must not fail a scan.
        pass
