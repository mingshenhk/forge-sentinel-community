# GitHub Action usage

This repository ships one active project CI workflow and one security-scan workflow example:

```text
.github/workflows/ci.yml
.github/workflows/forge-sentinel.yml.example
```

`ci.yml` validates ForgeSentinel Community itself. Copy `forge-sentinel.yml.example` into another repository when you want that repository to run ForgeSentinel and upload SARIF to GitHub Code Scanning.

## CI workflow

`ci.yml` validates the project itself:

- installs dependencies
- compiles Python files
- runs unit tests
- runs a local-core smoke scan

## Security workflow example

The example workflow runs the scanner in no-LLM local-first mode and uploads SARIF when permissions are available.

The core command is:

```bash
forge-sentinel scan --path . --no-llm --ci --baseline .forge-sentinel-baseline.json --fail-on-new high --formats md,json,sarif
```

## First run with a baseline

If your project already has findings, create and commit a baseline first:

```bash
forge-sentinel scan --path . --no-llm --min-severity medium --write-baseline .forge-sentinel-baseline.json
```

Then CI can fail only on newly introduced high/critical issues:

```bash
forge-sentinel scan --path . --no-llm --ci --baseline .forge-sentinel-baseline.json --fail-on-new high
```

## SARIF path

The report is copied to:

```text
runs/latest/reports/report.sarif
```

The example workflow uploads that file using:

```yaml
uses: github/codeql-action/upload-sarif@v3
with:
  sarif_file: runs/latest/reports/report.sarif
```

## Permissions

For private repositories, GitHub Code Scanning/SARIF upload may require the right GitHub plan and repository permissions. The scan itself still works locally and stores Markdown/JSON/SARIF artifacts even when SARIF upload is unavailable.
