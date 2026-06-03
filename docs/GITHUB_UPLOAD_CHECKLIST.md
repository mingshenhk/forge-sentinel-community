# GitHub upload checklist

Use this checklist before pushing ForgeSentinel Community to a public repository.

## 1. Windows long-path requirement

The repository contains a vendored Semgrep Community rule snapshot with deeply nested paths. Windows users should enable long paths before cloning or extracting the repository:

```powershell
# Run PowerShell as Administrator
reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f

git config --global core.longpaths true
```

Prefer a short checkout path such as `C:\src\forge-sentinel-community`.

## 2. Local validation

```bash
python -m venv .venv
. .venv/bin/activate  # Windows: .\.venv\Scripts\activate
python -m pip install -U pip
python -m pip install -r requirements.txt

python -m compileall -q forge_sentinel tests scripts
python -m unittest discover -s tests -v
python -m forge_sentinel profile --path examples/vulnerable-python --json
forge-sentinel scan --path examples/vulnerable-python --no-llm --ruleset local-core --formats md,json,sarif --fail-on none
```

## 3. Files to commit

```text
forge_sentinel/
docs/
examples/
scripts/
tests/
.github/
README.md
LICENSE
PRIVACY.md
SECURITY.md
CONTRIBUTING.md
CODE_OF_CONDUCT.md
CHANGELOG.md
RELEASE_NOTES.md
ROADMAP.md
THIRD_PARTY_NOTICES.md
requirements.txt
pyproject.toml
.forge-sentinel-ignore.example
.env.example
.gitignore
```

## 4. Files not to commit

```text
.venv/
runs/
logs/
models/
bin/
build/
dist/
*.egg-info/
__pycache__/
.pytest_cache/
*.pyc
*.log
*.tmp
*.gguf
*.onnx
*.safetensors
semgrep-rules*.zip
real .env files
real customer code or reports
```

## 5. Release zip build

```bash
python scripts/refresh_rule_manifest.py
python scripts/build_release_zip.py --out ../forge-sentinel-community-upload-ready.zip
```

Before uploading, unzip the generated archive and repeat the local validation commands from section 2.
