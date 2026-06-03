# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/vulnerable-python --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Command Injection via subprocess shell=True
- Path Traversal / Arbitrary File Read
- Hardcoded Secret

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
