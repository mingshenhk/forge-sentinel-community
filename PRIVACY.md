# Privacy Model

ForgeSentinel is designed as a **local-first** scanner.

## Modes

| Mode | Network behavior | Intended use |
|---|---|---|
| `--no-llm` | No LLM call. Rules and Semgrep only. | Fast no-LLM triage. Use --ruleset local-core for bundled-only/offline Semgrep rules. |
| `--provider local --privacy local-only` | Uses local llama-server only. Source code does not leave the machine. | Private code, offline review. |
| `--provider deepseek --privacy minimal-cloud` | Sends only candidate-focused context to the configured cloud LLM. | Stronger review with explicit opt-in. |
| `--provider deepseek --privacy redacted-cloud` | Redacts common secrets before sending candidate-focused context. | Cloud review with reduced accidental secret exposure. |

## Guarantees and limits

- Cloud providers are **not used by default**.
- `local-only` rejects cloud providers.
- Rule scanning, Semgrep scanning, profiling, and report generation run locally. Registry presets may download public Semgrep rule definitions; use `--ruleset local-core` for bundled-only/offline rules.
- The scanner writes local run artifacts under `runs/`; these may contain code snippets and should be treated as sensitive.
- Redaction is best-effort. It reduces accidental leakage of common secrets, but it is not a formal DLP system.

## Recommended public-open-source command

```bash
forge-sentinel scan --path . --no-llm --formats md,json,sarif
```

## Recommended private-code command

```bash
forge-sentinel scan --path . --provider local --privacy local-only
```

## Explicit cloud opt-in

```bash
export DEEPSEEK_API_KEY="..."
forge-sentinel scan --path . --provider deepseek --privacy redacted-cloud
```
