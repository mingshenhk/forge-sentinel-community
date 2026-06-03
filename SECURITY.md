# Security Policy

## Reporting vulnerabilities

Please report vulnerabilities privately to the project maintainers before public disclosure.
Include:

- affected version or commit
- reproduction steps
- expected and actual behavior
- impact analysis
- any suggested fix

Do not include real production secrets in reports.

## Scope

In scope:

- code execution in the scanner
- accidental cloud use when local-only is requested
- secret leakage in reports or outbound LLM requests
- path traversal or unsafe file writes in report generation
- malicious rule file handling

Out of scope:

- vulnerabilities in third-party tools such as Semgrep or llama.cpp
- vulnerabilities in intentionally vulnerable examples
- findings produced by the scanner against third-party code

## Secure defaults

- Default provider is local.
- Cloud LLMs require explicit `--provider deepseek` or a privacy-allowed `--provider auto` fallback.
- `--privacy local-only` blocks cloud providers.
- `--no-llm` performs a no-LLM rules-only scan. Use `--semgrep-preset local` when you also want bundled-only/offline Semgrep rules.
