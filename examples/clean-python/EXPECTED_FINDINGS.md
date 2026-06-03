# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/clean-python --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Expected: no high-confidence security findings. Some generic low/medium candidates may appear in paranoid mode.

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
