# Report Quality Modes

ForgeSentinel Community runs structural Semgrep rules, then applies a product-quality report layer. This keeps normal reports useful while preserving full traceability for audits.

## Default

Command:

```bash
forge-sentinel scan --path . --no-llm
```

Default mode is concise. It surfaces high-signal findings, clusters nearby duplicates, and hides low-signal audit-only matches such as broad dynamic-import audits, generic file-path operation audits, fixed clear-screen command false positives, and duplicate eval/exec detections.

Raw structural matches are still saved in `runs/<run-id>/candidates.jsonl`.

## Audit

Command:

```bash
forge-sentinel scan --path . --no-llm --audit
```

Audit mode includes medium audit-oriented findings that default mode hides. It is useful when reviewing a security-sensitive codebase and you are willing to triage more noise.

## Paranoid

Command:

```bash
forge-sentinel scan --path . --no-llm --paranoid
```

Paranoid mode shows every structural rule match and switches to the broadest packaged ruleset unless a ruleset is explicitly selected. It is useful for deep internal audits, not for first-run developer experience.

## Recommendation

- Use default mode for normal local development.
- Use `--audit` before releases or when hardening a project.
- Use `--paranoid` for deep manual review and research.
