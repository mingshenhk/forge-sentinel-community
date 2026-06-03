# Expected findings

This example is intentionally used to validate scanner behavior.

Run:

```bash
forge-sentinel scan --path examples/vulnerable-iac --no-llm --ruleset community-full --formats md,json,sarif
```

Expected categories:

- Docker root user / latest base image / secret in image
- Kubernetes privileged container / secret in manifest
- Terraform security group open to 0.0.0.0/0
- GitHub Actions pull_request_target / unpinned action / shell injection risk

Exact rule IDs and line numbers can change when the vendored Semgrep Community snapshot is refreshed.
