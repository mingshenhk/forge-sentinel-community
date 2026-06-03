# Semgrep rulesets

This project uses Semgrep as a required local SAST engine.

## Recommended release model

Default scans should be offline/local-first:

```text
local-core rules
+ vendored Semgrep Community rules snapshot
```

Populate the vendored snapshot before public release:

```bash
python scripts/vendor_semgrep_rules.py --source ./semgrep-rules-develop.zip
python scripts/validate_semgrep_rules.py
```

## CLI rulesets

| Ruleset | Default? | Network behavior | Use case |
|---|---:|---:|---|
| `local-core` | No | Offline | Fast smoke tests, deterministic core rules. |
| `community-full` | Yes | Offline when snapshot is vendored | Main Community scan; curated language-aware snapshot subset. |
| `community-paranoid` | No | Offline when snapshot is vendored | Runs all active vendored snapshot directories; high recall, slower, more candidates/noise. |
| `online-registry` | No | May fetch Registry configs | Explicit latest Registry rules. |

## Examples

```bash
forge-sentinel scan --path . --no-llm
forge-sentinel scan --path . --no-llm --ruleset local-core
forge-sentinel scan --path . --no-llm --ruleset community-paranoid --max-candidates 3000
forge-sentinel scan --path . --no-llm --ruleset online-registry
```

`--semgrep-config` can add local YAML files or Registry-style configs. Registry-style configs such as `p/python` may require network access by Semgrep.

## Compatibility aliases

`--semgrep-preset local/full/paranoid` remains accepted for users with older scripts, but new documentation should use `--ruleset`.

## Recommended CI mode

Use `community-full` for normal CI because it selects relevant local vendored rule directories by project language. Use `community-paranoid` only for manual audits or scheduled deep scans because it may be slower and noisier.

```bash
forge-sentinel scan --path . --no-llm --ruleset community-full --min-severity medium --fail-on high
```
