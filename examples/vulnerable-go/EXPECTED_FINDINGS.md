# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/vulnerable-go --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Command Injection via sh -c
- SQL Injection via query concatenation
- Arbitrary File Read
- Weak MD5 Hashing
- Insecure Randomness
- Hardcoded Secret

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
