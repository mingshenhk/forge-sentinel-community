# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/vulnerable-nodejs --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Command Injection via child_process.exec
- Arbitrary File Read via fs.readFileSync
- SQL Injection via query concatenation
- Weak MD5 Hashing
- Sensitive Logging / Hardcoded Secret

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
