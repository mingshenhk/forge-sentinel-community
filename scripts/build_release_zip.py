#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a clean source release zip for GitHub upload/download."""
from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NAME = "forge-sentinel-community-release-clean.zip"

EXCLUDE_DIR_NAMES = {
    ".git", ".venv", "venv", "env", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "build", "dist", "runs", "logs",
    "models", "bin",
}
EXCLUDE_SUFFIXES = {
    ".pyc", ".pyo", ".log", ".tmp", ".gguf", ".safetensors", ".onnx",
}
EXCLUDE_FILES = {
    ".env", "semgrep-rules-develop.zip", "semgrep-rules.zip",
    "forge-sentinel-community.zip",
}


def is_excluded(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    if any(part in EXCLUDE_DIR_NAMES or part.endswith(".egg-info") for part in rel.parts):
        return True
    if path.name in EXCLUDE_FILES:
        return True
    if path.suffix.lower() in EXCLUDE_SUFFIXES:
        return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT.parent / DEFAULT_NAME))
    ap.add_argument("--root-name", default="forge-sentinel-community")
    args = ap.parse_args()

    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()

    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if path.is_file() and not is_excluded(path):
            files.append(path)

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(files, key=lambda p: str(p).lower()):
            arc = Path(args.root_name) / path.relative_to(ROOT)
            zf.write(path, arc.as_posix())

    print(f"[release] Wrote {out}")
    print(f"[release] Files: {len(files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
