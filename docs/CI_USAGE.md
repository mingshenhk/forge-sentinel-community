# CI usage

Community scans can be used as a CI quality gate without any LLM call.

## Recommended CI command

```bash
forge-sentinel scan --path . --no-llm --ci --baseline .forge-sentinel-baseline.json --fail-on-new high --formats md,json,sarif
```

`--ci` applies safer defaults when not explicitly overridden:

- `--min-severity medium`
- `--fail-on-new high`
- `--formats md,json,sarif`

## Exit code behavior

- `0`: scan completed and no reported finding violated the policy gate.
- `1`: scan completed and at least one reported finding violated the policy gate.
- `2`: configuration/runtime error such as missing path or missing Semgrep.

## Severity gates

Fail on any reported high or critical finding:

```bash
forge-sentinel scan --path . --no-llm --min-severity medium --fail-on high
```

Fail only on new high or critical findings after baseline/ignore filters:

```bash
forge-sentinel scan --path . --no-llm --baseline .forge-sentinel-baseline.json --fail-on-new high
```

## Count gates

```bash
forge-sentinel scan --path . --no-llm --ci --max-critical 0 --max-high 0 --max-findings 50
```

- `--max-critical 0`: no critical findings allowed.
- `--max-high 0`: no high+critical findings allowed.
- `--max-findings 50`: total reported findings must not exceed 50.

## Baseline existing findings

Create a baseline from the current reported findings:

```bash
forge-sentinel scan --path . --no-llm --min-severity medium --write-baseline .forge-sentinel-baseline.json
```

Use the baseline on future scans:

```bash
forge-sentinel scan --path . --no-llm --min-severity medium --baseline .forge-sentinel-baseline.json --fail-on-new high
```

The baseline is keyed with stable `finding_key` values based on relative file path, line, issue type, and CWE. If code moves significantly, regenerate the baseline intentionally.

## Ignore known false positives

Copy `.forge-sentinel-ignore.example` to `.forge-sentinel-ignore` and add entries such as:

```text
# path glob
vendor/**

# exact finding
finding:0123456789abcdef01234567

# issue type glob
issue:*Debug*

# CWE glob
cwe:*CWE-798*

# evidence/rule hint glob
rule:*subprocess*
```

If `.forge-sentinel-ignore` exists in the scanned project root, the CLI uses it automatically.
