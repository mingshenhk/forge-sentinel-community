# Offline Semgrep Community rules

The preferred Community release model is:

```text
Semgrep CLI installed locally
+ bundled local-core rules
+ vendored Semgrep Community rules snapshot
+ optional LLM verification
```

## Why vendor rules?

Runtime Registry downloads are convenient, but they weaken the "offline/local-first" story. Vendoring a Semgrep Community rules snapshot makes the default scan work after installation without intentionally fetching Registry rules at scan time.

## Rulesets

| Ruleset | Network expectation | Description |
|---|---:|---|
| `local-core` | Offline | Only this project's bundled local-core Semgrep YAML files. |
| `community-full` | Offline if snapshot is vendored | `local-core` plus a curated, language-aware subset of the vendored Semgrep Community snapshot. Default. |
| `community-paranoid` | Offline if snapshot is vendored | All active vendored snapshot top-level directories, intended for high-recall scans with larger candidate limits and slower runtime. |
| `online-registry` | May fetch online | Explicitly uses Semgrep Registry configs such as `auto` and `p/security-audit`. |

## How to vendor

```bash
curl -L -o semgrep-rules-develop.zip https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.zip
python scripts/vendor_semgrep_rules.py --source ./semgrep-rules-develop.zip
python scripts/validate_semgrep_rules.py
```

Windows PowerShell:

```powershell
Invoke-WebRequest -Uri "https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.zip" -OutFile "semgrep-rules-develop.zip"
python scripts/vendor_semgrep_rules.py --source .\semgrep-rules-develop.zip
python scripts/validate_semgrep_rules.py
```

## License and attribution

The upstream `semgrep/semgrep-rules` repository describes itself as Semgrep Community Edition rules maintained by Semgrep and the community, free to use under the Semgrep Rules License. Keep `THIRD_PARTY_NOTICES.md` and `semgrep-community-snapshot.json` when publishing a vendored release.

Do not claim upstream Semgrep rules as original project rules.

## One-command maintainer workflow

To build a GitHub-ready package that actually embeds the upstream Semgrep Community rules snapshot, run this on a machine with GitHub network access:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python scripts\pull_semgrep_rules_and_build.py --out ..\forge-sentinel-community-with-semgrep-rules.zip
```

Windows shortcut:

```powershell
.\scripts\pull_semgrep_rules_and_build.ps1
```

or:

```cmd
scripts\pull_semgrep_rules_and_build.bat
```

The workflow performs these steps:

1. Downloads `semgrep/semgrep-rules` from GitHub if `--source` is not provided.
2. Copies all YAML/YML files that look like Semgrep rule files into `forge_sentinel/semgrep_rules/community_snapshot/`.
3. Writes `semgrep-community-snapshot.json` and `THIRD_PARTY_NOTICES.md`.
4. Validates packaged rules with Semgrep.
5. Runs compile/unit checks.
6. Builds a clean release zip.

If GitHub is blocked on your machine, manually download `semgrep-rules-develop.zip` and run:

```powershell
python scripts\pull_semgrep_rules_and_build.py --source .\semgrep-rules-develop.zip --out ..\forge-sentinel-community-with-semgrep-rules.zip
```

## Snapshot traceability

Release packages include `forge_sentinel/semgrep_rules/manifests/semgrep-community-snapshot.json`.

When an upstream commit SHA is unavailable because the package was built from a downloaded archive, the manifest records a deterministic `snapshot_content_sha256` over the active vendored rule files. This allows release-to-release comparison even without a pinned Git commit.
