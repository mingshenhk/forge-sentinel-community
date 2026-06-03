# Full Semgrep Community rules release workflow

This project is designed to ship a local/offline Semgrep Community rules snapshot in the Community edition.

## Required downloads

Install project dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
python -m pip install -U pip
python -m pip install -r requirements.txt
```

This installs Semgrep and the local `forge-sentinel` CLI.

## Pull all upstream Community rules and build release package

Preferred one-command workflow:

```powershell
python scripts\pull_semgrep_rules_and_build.py --out ..\forge-sentinel-community-with-semgrep-rules.zip
```

Windows PowerShell shortcut:

```powershell
.\scripts\pull_semgrep_rules_and_build.ps1
```

CMD shortcut:

```cmd
scripts\pull_semgrep_rules_and_build.bat
```

## Manual offline source option

If GitHub download is blocked, download this archive in a browser:

```text
https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.zip
```

Save it as:

```text
semgrep-rules-develop.zip
```

Then run:

```powershell
python scripts\pull_semgrep_rules_and_build.py --source .\semgrep-rules-develop.zip --out ..\forge-sentinel-community-with-semgrep-rules.zip
```

## Verify final package

After extracting the final zip:

```powershell
python -m pip install -r requirements.txt
python scripts\validate_semgrep_rules.py
python -m unittest discover -s tests -v
forge-sentinel scan --path examples\vulnerable-python --no-llm --ruleset community-full --formats md,html,json,sarif
```

## Upload rules

Upload the final generated zip or push the extracted project folder to GitHub. Do not upload `.venv`, `runs`, `logs`, `.env`, model files, or temporary download zips.
