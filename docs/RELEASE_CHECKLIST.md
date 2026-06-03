# Clean Release Checklist

Before publishing a zip or GitHub release:

- remove `runs/`, `logs/`, cache directories, `__pycache__`, `.pytest_cache`
- do not include local models, browser profiles, tokens, API keys, or scan outputs
- run `python -m unittest discover -s tests`
- run `python -m forge_sentinel profile --path . --json`
- run `python -m forge_sentinel scan --path examples/vulnerable-python --no-llm`
- verify `PRIVACY.md`, `SECURITY.md`, and `README.md` are up to date
