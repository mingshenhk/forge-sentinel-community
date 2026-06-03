#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Project file scanner - discovers and reads source files."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from .config import IGNORE_DIRS, IGNORE_FILE_PATTERNS, SUPPORTED_SUFFIXES
from .models import SourceFile
from . import utils as ut


class ProjectScanner:
    """Scans a project directory for source files to analyze.

    Discovers files by extension, respects ignore patterns,
    and handles encoding detection.
    """

    def __init__(self, root: Path, max_files: int = 2000) -> None:
        self.root = root.resolve()
        self.max_files = max_files

    def detect_language(self, path: Path) -> str:
        """Detect the programming language of a file by its name."""
        name = path.name.lower()
        rel = str(path).replace("\\", "/").lower()

        # Special file names
        if name == "dockerfile" or name.endswith(".dockerfile"):
            return "dockerfile"
        if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            return "yaml"
        if name == "makefile" or name.endswith(".mk"):
            return "makefile"
        if name == "cmakelists.txt":
            return "cmake"
        if name in {"requirements.txt", "constraints.txt", "dev-requirements.txt"}:
            return "requirements"
        if name in {"go.mod", "go.sum"}:
            return "gomod"
        if name in {"cargo.toml", "cargo.lock"}:
            return "toml"
        if name in {"gemfile", "gemfile.lock"}:
            return "ruby"
        if name in {"composer.json", "composer.lock"}:
            return "json"
        if name in {"package.json", "package-lock.json", "npm-shrinkwrap.json"}:
            return "json"
        if name in {"pnpm-lock.yaml", "yarn.lock"}:
            return "yaml"
        if name in {"pom.xml"}:
            return "xml"
        if name.endswith(".gradle") or name.endswith(".gradle.kts") or \
           name in {"settings.gradle", "settings.gradle.kts"}:
            return "gradle"
        if "/.github/workflows/" in rel and name.endswith((".yml", ".yaml")):
            return "yaml"
        if name.startswith(".env"):
            return "env"

        return SUPPORTED_SUFFIXES.get(path.suffix.lower(), "")

    def should_ignore(self, path: Path) -> bool:
        """Check if a file should be ignored during scanning."""
        name = path.name.lower()

        # Keep important lock files
        keep_names = {
            "yarn.lock", "poetry.lock", "cargo.lock", "gemfile.lock",
            "composer.lock", "package-lock.json", "pnpm-lock.yaml",
            "npm-shrinkwrap.json",
        }
        if name in keep_names:
            return False

        # Ignore known directories
        if {x.lower() for x in path.parts} & IGNORE_DIRS:
            return True

        # Check against ignore patterns
        rel = (
            str(path.relative_to(self.root)).replace("\\", "/")
            if self._is_rel(path)
            else str(path)
        )
        return any(p.match(rel) for p in IGNORE_FILE_PATTERNS)

    def _is_rel(self, path: Path) -> bool:
        try:
            path.relative_to(self.root)
            return True
        except ValueError:
            return False

    def scan(self, single_file: Optional[Path] = None) -> List[SourceFile]:
        """Scan the project directory and return discovered source files."""
        if single_file:
            text = ut.safe_read_text(single_file)
            lang = self.detect_language(single_file)
            if text and lang:
                rel = (
                    str(single_file.relative_to(self.root))
                    if self._is_rel(single_file)
                    else str(single_file)
                ).replace("\\", "/")
                return [SourceFile(single_file, rel, lang, text)]
            return []

        files: List[SourceFile] = []
        for path in self.root.rglob("*"):
            if len(files) >= self.max_files:
                break
            if not path.is_file() or self.should_ignore(path):
                continue
            lang = self.detect_language(path)
            if not lang:
                continue
            text = ut.safe_read_text(path)
            if text is None:
                continue
            files.append(
                SourceFile(
                    path,
                    str(path.relative_to(self.root)).replace("\\", "/"),
                    lang,
                    text,
                )
            )
        return files
