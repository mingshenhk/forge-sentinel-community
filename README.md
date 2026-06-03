<div align="center">

# ForgeSentinel Community

**ForgeSentinel Community edition: local-first SAST for private repositories.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Semgrep](https://img.shields.io/badge/semgrep-required-orange)
![Privacy](https://img.shields.io/badge/privacy-local--first-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Semgrep-only scanning with bundled local Semgrep rules, a vendored Semgrep Community Edition rules snapshot, CI gates, SARIF output, baselines, ignores, and optional LLM verification.

</div>

---


## Important for Windows users: enable long paths before cloning

This repository vendors a large Semgrep Community rules snapshot. Some rule paths can be deeply nested, so Windows users should enable long paths **before cloning or extracting** the repository. Without this, Git checkout, zip extraction, or Python package installation may fail with path-length errors.

Recommended Windows setup:

```powershell
# Run PowerShell as Administrator
reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f

# Enable long paths for Git checkouts
git config --global core.longpaths true
```

Then restart your terminal. For best results, clone into a short directory such as:

```powershell
mkdir C:\src
cd C:\src
git clone https://github.com/mingshenhk/forge-sentinel-community.git
cd forge-sentinel-community
```

Alternative GUI path: open **Local Group Policy Editor** → **Computer Configuration** → **Administrative Templates** → **System** → **Filesystem** → enable **Enable Win32 long paths**.

See [docs/WINDOWS_LONG_PATHS.md](docs/WINDOWS_LONG_PATHS.md) for troubleshooting.

---

## Quick start

Windows users: complete the long-path setup above first.

```bash
python -m venv .venv
. .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\activate
python -m pip install -U pip
python -m pip install -r requirements.txt
forge-sentinel scan --path . --no-llm
```

For CI:

```bash
forge-sentinel scan --path . --no-llm --ci --baseline .forge-sentinel-baseline.json --fail-on-new high --formats md,json,sarif
```

Outputs are written under `runs/<run-id>/reports/` and mirrored to `runs/latest/` for CI/SARIF upload.

Default terminal output is product-focused and intentionally quiet. Use `--verbose` or `FORGE_SENTINEL_DEBUG=1` only when you need low-level analyzer details.

---

## What the Community edition includes

- **Offline by default**: `--ruleset community-full` uses bundled local Semgrep rules and the vendored Semgrep Community snapshot.
- **No LLM required**: `--no-llm` makes no model calls and does not send code out.
- **Semgrep required locally**: install with `python -m pip install -r requirements.txt`.
- **Local-first privacy**: `--privacy local-only` rejects cloud LLM providers.
- **CI controls**: `--ci`, `--fail-on`, `--fail-on-new`, `--max-findings`, `--max-high`, `--max-critical`.
- **Noise controls**: `.forge-sentinel-ignore`, `--baseline`, `--write-baseline`, and stable `finding_key` values.
- **Reports**: Markdown, HTML, JSON, and SARIF.
- **Demo coverage**: Python, Java, Node.js, Go, IaC/CI, plus clean sanity-check examples.

ForgeSentinel Community is **Semgrep-only**. The older local regex/heuristic rule engine has been removed to reduce false positives. The vendored rules are a **Semgrep Community Edition rules snapshot**, not Semgrep Pro rules. Rules ending in `.disabled` are quarantined upstream rules kept for traceability and are not executed.

### Community / Pro boundary

Agent/MCP-specific rules, prompt-injection workflow checks, local-tool permission analysis, browser/desktop-agent abuse checks, and private AI-agent policy packs are **not included** in this Community repository. They are reserved for the Pro, Team, Team Plus, and Enterprise editions. See [docs/PRO_AGENT_MCP_SECURITY.md](docs/PRO_AGENT_MCP_SECURITY.md).


---

## Report quality modes

ForgeSentinel keeps the scan engine broad but makes the default report concise.

```text
default   concise product report; high-signal findings only, with nearby duplicates clustered
audit     includes medium audit findings hidden by default
paranoid  shows every structural rule match and switches to the broadest packaged ruleset unless overridden
```

Examples:

```bash
forge-sentinel scan --path . --no-llm
forge-sentinel scan --path . --no-llm --audit
forge-sentinel scan --path . --no-llm --paranoid
```

Default mode hides common low-signal audit matches such as fixed clear-screen commands, broad dynamic-import audits, generic file-path operations, and duplicate eval/exec detections. The raw candidates are still saved under `runs/<run-id>/candidates.jsonl` for traceability.
---

## Rulesets

```text
local-core          bundled project rules only, fastest
community-full      default, local-core + curated language-aware Semgrep CE snapshot
community-paranoid  high recall, runs all active vendored snapshot directories
online-registry     explicit Semgrep Registry mode, may access the network
```

Examples:

```bash
forge-sentinel scan --path . --no-llm --ruleset local-core
forge-sentinel scan --path . --no-llm --ruleset community-full
forge-sentinel scan --path . --no-llm --ruleset community-paranoid --max-candidates 3000
forge-sentinel scan --path . --no-llm --ruleset online-registry
```

---

## Baseline, ignore, and CI gates

Create a baseline for existing findings:

```bash
forge-sentinel scan --path . --no-llm --min-severity medium --write-baseline .forge-sentinel-baseline.json
```

Fail only on new high/critical findings after applying baseline and ignore rules:

```bash
forge-sentinel scan --path . --no-llm --ci --baseline .forge-sentinel-baseline.json --fail-on-new high
```

Additional hard gates:

```bash
forge-sentinel scan --path . --no-llm --ci --max-critical 0 --max-high 0 --max-findings 50
```

Copy `.forge-sentinel-ignore.example` to `.forge-sentinel-ignore` to suppress exact findings, paths, issue types, CWE IDs, or noisy rule/evidence patterns.

See [docs/CI_USAGE.md](docs/CI_USAGE.md) and [docs/GITHUB_ACTION_USAGE.md](docs/GITHUB_ACTION_USAGE.md).

---

## GitHub Actions

This repository includes a runnable CI workflow and a security-scan workflow example:

```text
.github/workflows/ci.yml
.github/workflows/forge-sentinel.yml.example
```

Copy the example workflow into your own repository when you want ForgeSentinel to upload SARIF to GitHub Code Scanning. See [docs/GITHUB_ACTION_USAGE.md](docs/GITHUB_ACTION_USAGE.md).

---

## Demo projects

```text
examples/vulnerable-python/
examples/vulnerable-java/
examples/vulnerable-nodejs/
examples/vulnerable-go/
examples/vulnerable-iac/
examples/clean-python/
```

Each example includes `EXPECTED_FINDINGS.md`, `run_scan.sh`, and `run_scan.bat`.

```bash
forge-sentinel scan --path examples/vulnerable-python --no-llm --ruleset community-full
forge-sentinel scan --path examples/clean-python --no-llm --ruleset community-full
```

The vulnerable examples are intentionally unsafe. Do not deploy them.

---

## Optional LLM verification

Community scanning works without LLMs. For local verification, put `llama-server` under `bin/` and a GGUF model under `models/`, or set `FORGE_SENTINEL_HOME`.

Cloud providers are explicit opt-in and rejected under `--privacy local-only`.

---

## Commercial editions and pricing

The open-source repository is the **Community edition**. Commercial editions are sold separately and can include packaged installers, private support, custom rules, onboarding, team policies, and local/on-prem deployment help.

For purchase or custom deployment, contact: **xinhao601@outlook.com**

### Launch pricing

| Edition | Price | Best for | Includes |
|---|---:|---|---|
| Community | Free | OSS users, students, solo testing | Local CLI, bundled local Semgrep rules, vendored Semgrep Community snapshot, SARIF/JSON/MD reports |
| Pro | **USD $19/month** or **$190/year** per user | Solo developers, indie builders, consultants | Community + packaged setup help, priority email support, commercial use guidance, Pro report templates, Agent/MCP security pack |
| Team | **USD $99/month** or **$990/year** for up to 10 developers | Small teams and startups | Pro + team onboarding, CI baseline setup, private rule tuning, shared Agent/MCP policies, 2 support tickets/month |
| Team Plus | **USD $299/month** or **$2,990/year** for up to 50 developers | Growing engineering teams | Team + custom rules, private workshop, priority fixes, expanded Agent/MCP rules, 6 support tickets/month |
| Enterprise | From **USD $999/month** or **$9,990/year** | Larger teams, on-prem/private repos, compliance | Custom deployment, on-prem/local-first setup, private rulesets, SLA/options, procurement support |

Why this pricing: similar developer-security platforms often price paid team plans around USD $25-30 per contributing developer/month, while some code-quality SaaS plans start around USD $32/month for small private-code tiers. This project uses lower launch pricing to make early adoption easier while keeping Enterprise/custom work sustainable. See [docs/PRICING.md](docs/PRICING.md) for the market notes and feature boundaries.

> Commercial features are not all included in this Community repository. The Community edition remains local-first and free under the repository license.

---

## Project docs

- [PRIVACY.md](PRIVACY.md)
- [SECURITY.md](SECURITY.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [ROADMAP.md](ROADMAP.md)
- [RELEASE_NOTES.md](RELEASE_NOTES.md)
- [docs/OFFLINE_SEMGREP_RULES.md](docs/OFFLINE_SEMGREP_RULES.md)
- [docs/SEMGREP_RULESETS.md](docs/SEMGREP_RULESETS.md)
- [docs/CI_USAGE.md](docs/CI_USAGE.md)
- [docs/REPORT_QUALITY_MODES.md](docs/REPORT_QUALITY_MODES.md)

