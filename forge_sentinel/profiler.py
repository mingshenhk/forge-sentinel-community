#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Project profiling for language-aware Semgrep rule selection.

Analyzes a scanned project to determine its characteristics, languages,
frameworks, and project type. Community no longer enables local heuristic
skills; the profile is used to choose Semgrep rule directories.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set

from . import utils as ut
from .models import ProjectProfile, SecuritySkill, SourceFile
from .scanner import ProjectScanner


class ProjectProfiler:
    """Profiles a project to determine its characteristics and traits.

    Analyzes file languages, detects frameworks, project types, and
    automatically determines which skill packs should be enabled.
    """

    def __init__(self, root: Path, files: List[SourceFile]) -> None:
        self.root = root.resolve()
        self.files = files

    def build(self) -> ProjectProfile:
        """Build a complete profile of the project."""
        counts: Dict[str, int] = {}
        for f in self.files:
            counts[f.language] = counts.get(f.language, 0) + 1

        total = max(1, sum(counts.values()))
        langs = {
            k: round(v / total, 4)
            for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)
        }

        names = {Path(f.rel_path).name.lower() for f in self.files}
        rels = {f.rel_path.lower() for f in self.files}
        text = "\n".join(f.text[:3000] for f in self.files[:100]).lower()

        traits: Set[str] = set(counts)

        # Detect project types from configuration file names
        if {"requirements.txt", "pyproject.toml", "setup.py", "poetry.lock"} & names:
            traits.add("python_project")
        if {"package.json", "pnpm-lock.yaml", "yarn.lock"} & names:
            traits.add("node_project")
        if {"go.mod", "go.sum"} & names:
            traits.add("go_project")
        if {"cargo.toml", "cargo.lock"} & names:
            traits.add("rust_project")
        if {"pom.xml", "build.gradle", "gradle.properties"} & names:
            traits.add("java_kotlin_project")
        if any(n.endswith((".sln", ".csproj")) for n in names):
            traits.add("dotnet_project")
        if {"cmakelists.txt", "makefile", "compile_commands.json"} & names:
            traits.add("native_project")

        if any(r.startswith(".github/workflows/") for r in rels) or {
            "dockerfile", "docker-compose.yml", "docker-compose.yaml",
            "compose.yml", "compose.yaml", "package.json", "requirements.txt",
            "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts",
            "go.mod", "cargo.toml", "makefile", "cmakelists.txt", "install.sh",
        } & names:
            traits.add("build_supply_chain")

        if {"composer.json", "gemfile"} & names or any(
            n.endswith((".sh", ".bash", ".zsh", ".ps1")) for n in names
        ):
            traits.add("php_ruby_shell_project")

        # Mobile platform detection
        if "androidmanifest.xml" in names or any(
            "src/main/androidmanifest.xml" in r for r in rels
        ) or "android" in text or "com.android.application" in text:
            traits.add("mobile_platform")

        if "info.plist" in names or any(
            n.endswith((".plist", ".entitlements")) for n in names
        ) or any(k in text for k in [
            "uikit", "wkwebview", "cfbundleurlschemes", "keychain", "nsuserdefaults",
        ]):
            traits.add("mobile_platform")

        # OS platform detection
        if any(k in text for k in [
            "loadlibrary", "createservice", "namedpipeserverstream",
            r"\\\\.\\pipe\\", "hkey_current_user", "hkey_local_machine",
            "localsystem", "dllimport",
        ]):
            traits.add("windows_platform")

        if any(n.endswith((".service", ".timer", ".socket")) for n in names) or any(
            k in text for k in [
                "setuid", "setgid", "ld_preload", "ld_library_path",
                "nonewprivileges", "privatetmp", "protectsystem",
            ]
        ):
            traits.add("linux_platform")

        if any(k in text for k in [
            "nsxpcconnection", "xpc_connection", "machservice",
            "com.apple.security", "dyld_insert_libraries", "nsapptransportsecurity",
        ]):
            traits.add("macos_platform")

        # Framework detection
        if any(k in text for k in [
            "flask", "fastapi", "django", "starlette", "sanic", "aiohttp",
            "express", "fastify", "nestjs", "koa", "hapi",
            "springframework", "spring boot", "servlet",
            "gin-gonic", "echo.labstack", "gofiber",
            "actix-web", "rocket::", "asp.net", "minimal api",
            "graphql", "apollo", "grpc", "websocket", "socket.io", "signalr",
            "restcontroller", "@app.route", "router.get", "router.post",
        ]):
            traits.add("web_framework")

        # Community profiling intentionally does not auto-enable or expose
        # Agent/MCP-specific packs. Those checks are sold separately in Pro/Team.

        return ProjectProfile(
            root=str(self.root),
            languages=langs,
            language_counts=counts,
            traits=sorted(traits),
            # Kept for backward-compatible profile JSON shape.
            # Community now uses Semgrep-only detection, so no local skill packs
            # are auto-enabled.
            auto_skill_packs=[],
            files_scanned_for_profile=len(self.files),
        )

