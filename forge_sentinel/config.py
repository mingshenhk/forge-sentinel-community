#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Configuration constants for ForgeSentinel Community."""

from __future__ import annotations

import re
from typing import Dict, Tuple

# Application info
APP_NAME = "ForgeSentinel Community"
VERSION = "Community"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080

# Supported file suffixes mapped to language names
SUPPORTED_SUFFIXES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".go": "go", ".rs": "rust",
    ".cs": "csharp",
    ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".h": "c_cpp_header", ".hpp": "cpp",
    ".php": "php", ".rb": "ruby", ".sh": "shell", ".bash": "shell",
    ".zsh": "shell", ".ps1": "powershell",
    ".swift": "swift", ".m": "objc", ".mm": "objc_cpp",
    ".scala": "scala", ".dart": "dart", ".lua": "lua",
    ".html": "html", ".css": "css",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml",
    ".xml": "xml", ".properties": "properties", ".env": "env",
    ".cmake": "cmake", ".mk": "makefile",
    ".gradle": "gradle", ".kts": "kotlin",
    ".tf": "terraform", ".tfvars": "terraform",
    ".dockerfile": "dockerfile",
    ".ini": "config", ".conf": "config", ".cfg": "config",
    ".proto": "proto", ".graphql": "graphql", ".gql": "graphql",
    ".plist": "plist", ".entitlements": "plist",
    ".service": "systemd", ".timer": "systemd", ".socket": "systemd",
}

# Directories to ignore during scanning
IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "target", "out", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".venv", "venv", "env", ".idea", ".vscode", ".cache",
    "coverage", ".next", ".nuxt", ".gradle", ".mvn", "runs", "logs",
}

# File patterns to ignore during scanning
IGNORE_FILE_PATTERNS = [
    re.compile(r".*\.min\.js$", re.I),
    re.compile(r".*\.map$", re.I),
    re.compile(r".*\.lock$", re.I),
    re.compile(r".*\.log$", re.I),
    re.compile(r".*\.(png|jpg|jpeg|gif|webp|bmp|ico|pdf|zip|rar|7z|tar|gz|exe|dll|so|dylib|class|jar)$", re.I),
]

# Severity ordering for sorting
SEVERITY_ORDER: Dict[str, int] = {
    "critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1,
}

# Issue type to CWE/OWASP mapping
ISSUE_CWE_MAP: Dict[str, Tuple[str, str | None]] = {
    "Command Injection": ("CWE-78", "A03: Injection"),
    "Path Traversal": ("CWE-22", "A01: Broken Access Control"),
    "Dynamic Code Execution": ("CWE-94", "A03: Injection"),
    "Unsafe Deserialization": ("CWE-502", "A08: Software and Data Integrity Failures"),
    "Hardcoded Secret": ("CWE-798", None),
    "Sensitive Logging": ("CWE-532", None),
    "Weak Crypto": ("CWE-327", None),
    "Insecure Randomness": ("CWE-330", None),
    "TLS Certificate Validation Disabled": ("CWE-295", None),
    "Missing Authorization": ("CWE-862", None),
    "Out-of-bounds Write": ("CWE-787", None),
    "Out-of-bounds Read": ("CWE-125", None),
    "Use After Free": ("CWE-416", None),
    "Double Free": ("CWE-415", None),
    "Integer Overflow": ("CWE-190", None),
    "Format String": ("CWE-134", None),
    "Race Condition": ("CWE-362", None),
    "Deadlock": ("CWE-833", None),
    "Prototype Pollution": ("CWE-1321", None),
    "ReDoS": ("CWE-1333", None),
    "SQL Injection": ("CWE-89", "A03: Injection"),
    "SSRF": ("CWE-918", "A10: Server-Side Request Forgery"),
    "Arbitrary File Read": ("CWE-552", None),
    "Arbitrary File Write": ("CWE-73", None),
    "Zip Slip Archive Traversal": ("CWE-22", None),
    "Symlink Race": ("CWE-59", None),
    "Insecure File Permission": ("CWE-732", None),
    "Environment Variable Trust": ("CWE-15", None),
    "Insecure IPC": ("CWE-285", None),
    "Insecure Update Mechanism": ("CWE-494", None),
    "Fake Authentication / Authorization": ("CWE-862", None),
    "Frontend-only Security": ("CWE-602", None),
    "Demo Secret Leftover": ("CWE-798", None),
    "Security Disabled For Testing": ("CWE-489", None),
    "Overbroad Exception Handling": ("CWE-703", None),
    "Unvalidated Configuration Trust": ("CWE-15", None),
    "Unbounded Resource Use": ("CWE-400", None),
    "Incomplete Cleanup": ("CWE-459", None),
    "Configurable Code Execution": ("CWE-94", None),
    "Unsafe Auto Update": ("CWE-494", None),
    "Debug Endpoint Leftover": ("CWE-489", None),
    "GitHub Actions Injection": ("CWE-94", None),
    "GitHub Actions Unpinned Action": ("CWE-829", None),
    "GitHub Actions pull_request_target Abuse": ("CWE-829", None),
    "CI/CD Secret Exposure": ("CWE-798", None),
    "Poisoned Pipeline Execution": ("CWE-829", None),
    "Dependency Confusion": ("CWE-829", None),
    "Unpinned Dependency": ("CWE-1104", None),
    "Install Script Execution": ("CWE-829", None),
    "Package Lifecycle Script Risk": ("CWE-829", None),
    "Docker Insecure Base Image": ("CWE-1104", None),
    "Docker Root User": ("CWE-250", None),
    "Docker Secret In Image": ("CWE-798", None),
    "Docker curl pipe sh": ("CWE-494", None),
    "Kubernetes Privileged Container": ("CWE-250", None),
    "Kubernetes Host Mount": ("CWE-732", None),
    "Terraform Secret Exposure": ("CWE-798", None),
    "Artifact Integrity Missing": ("CWE-353", None),
    "Release Token Overprivileged": ("CWE-266", None),
    "LDAP Injection": ("CWE-90", "A03: Injection"),
    "XPath Injection": ("CWE-643", "A03: Injection"),
    "XSS": ("CWE-79", "A03: Injection"),
    "CSRF": ("CWE-352", None),
    "Open Redirect": ("CWE-601", None),
    "Insecure CORS": ("CWE-942", None),
    "Broken Access Control": ("CWE-862", "A01: Broken Access Control"),
    "IDOR": ("CWE-639", "A01: Broken Access Control"),
    "JWT Verification Bypass": ("CWE-347", None),
    "Session Cookie Security": ("CWE-614", None),
    "Template Injection": ("CWE-1336", "A03: Injection"),
    "Unsafe File Upload": ("CWE-434", None),
    "GraphQL Overexposure": ("CWE-200", None),
    "gRPC Metadata Auth Missing": ("CWE-306", None),
    "WebSocket Auth Missing": ("CWE-306", None),
    "NoSQL Injection": ("CWE-943", "A03: Injection"),
    "Lock Order Inversion": ("CWE-667", None),
    "Missing Lock Around Shared State": ("CWE-362", None),
    "Thread Pool Exhaustion": ("CWE-400", None),
    "Android Exported Component": ("CWE-926", None),
    "Android Intent Injection": ("CWE-939", None),
    "Android WebView Bridge Risk": ("CWE-749", None),
    "Android Cleartext Traffic": ("CWE-319", None),
    "Android Hardcoded Key": ("CWE-798", None),
    "iOS Sensitive Storage Misuse": ("CWE-922", None),
    "iOS URL Scheme Hijack": ("CWE-939", None),
    "iOS WebView Local File Risk": ("CWE-22", None),
    "Windows DLL Search Order Hijacking": ("CWE-427", None),
    "Windows Registry Trust": ("CWE-15", None),
    "Windows Service Permission Misconfiguration": ("CWE-732", None),
    "Windows Named Pipe ACL Weakness": ("CWE-284", None),
    "Linux SUID/SGID Risk": ("CWE-732", None),
    "Linux World Writable Path": ("CWE-732", None),
    "Linux systemd Unit Hardening Missing": ("CWE-250", None),
    "Linux LD_PRELOAD/Library Path Risk": ("CWE-427", None),
    "macOS XPC Security Weakness": ("CWE-284", None),
    "macOS Plist/Entitlement Risk": ("CWE-266", None),
}
