# Release Notes

## Community Stable Candidate

- Renamed project to ForgeSentinel Community.
- Community scanning is now Semgrep-only to reduce false positives from local heuristic rules.
- Bundles local Semgrep rules plus a vendored Semgrep Community Edition rules snapshot.
- Supports CI gates, SARIF, JSON/HTML/Markdown reports, baselines, and ignore files.
- Keeps Agent/MCP-specific detection logic out of Community and reserved for Pro/Team editions.


## Quiet default scan output

Default scans now show ForgeSentinel-level progress only. Use `--verbose` for low-level analyzer details.

## Community quality-mode update

- Added product-grade report quality modes: default, `--audit`, and `--paranoid`.
- Default reports now hide low-signal audit-only structural matches and fixed clear-screen command false positives.
- Nearby duplicate matches, such as repeated `compile`/`eval`/`exec` findings in the same function, are clustered into a single finding.
- Reports now include quality-mode statistics so users can see how many raw rule matches were surfaced, hidden, or clustered.

