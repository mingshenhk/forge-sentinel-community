# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/vulnerable-java --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Command Injection via Runtime.exec string concatenation
- SQL Injection via Statement string concatenation
- Path Traversal / Arbitrary File Read
- Unsafe Java Deserialization
- Weak MD5 Hashing
- Insecure Randomness
- Hardcoded Secret

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
