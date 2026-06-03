
## Community quiet-engine update

- Switched default scan logs to ForgeSentinel product-oriented output.
- Added `--verbose` for low-level analyzer diagnostics.
- Kept Semgrep as the underlying Community rules engine while avoiding noisy `[semgrep]` terminal logs by default.

# Changelog

## Community Stable Candidate

- Removed the local regex/heuristic candidate engine from Community.
- Removed local heuristic skill registrations and CLI skill-list commands.
- Semgrep is now the only source of Community scan candidates.
- Reports now label Semgrep detections as rules instead of local skills.
- Kept profile, CI, SARIF, baseline, ignore, privacy, and optional LLM verification workflows.

## Community quality-mode update

- Added product-grade report quality modes: default, `--audit`, and `--paranoid`.
- Default reports now hide low-signal audit-only structural matches and fixed clear-screen command false positives.
- Nearby duplicate matches, such as repeated `compile`/`eval`/`exec` findings in the same function, are clustered into a single finding.
- Reports now include quality-mode statistics so users can see how many raw rule matches were surfaced, hidden, or clustered.

