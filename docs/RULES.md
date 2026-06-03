# Rule Contribution Guide

ForgeSentinel Community is Semgrep-only. Do not add local regex/heuristic Python rules to the Community edition.

Good Semgrep rules are measured by precision, evidence, and tests, not raw count.

A Community rule should define:

- vulnerability type
- CWE/OWASP mapping when possible
- supported languages
- positive examples
- negative examples
- false-positive conditions
- expected evidence: source, sink, sanitizer, trust boundary

## Semgrep rules only

Semgrep is a required runtime dependency. Install it with:

```bash
python -m pip install -r requirements.txt
```

Packaged Semgrep rules live in:

```text
forge_sentinel/semgrep_rules/
```

The deterministic local Semgrep rules live in:

```text
forge_sentinel/semgrep_rules/local_core/
```

The vendored Semgrep Community snapshot lives in:

```text
forge_sentinel/semgrep_rules/community_snapshot/
```

Use custom local Semgrep rules with:

```bash
forge-sentinel scan --path . --semgrep-rules-dir ./my_rules
```

## Rulesets

The default scan uses `--ruleset community-full`, which means local-core plus a curated, language-aware subset of the vendored Semgrep Community rules snapshot.

Use:

```bash
forge-sentinel scan --path . --ruleset local-core
forge-sentinel scan --path . --ruleset community-full
forge-sentinel scan --path . --ruleset community-paranoid
forge-sentinel scan --path . --ruleset online-registry
```

See `docs/SEMGREP_RULESETS.md` and `docs/OFFLINE_SEMGREP_RULES.md`.

## Test expectation

A new rule should include a small vulnerable and safe example when practical.
