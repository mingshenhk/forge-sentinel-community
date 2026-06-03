# Contributing

Thanks for helping improve ForgeSentinel.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m unittest discover -s tests
```

Semgrep is required and is installed by `requirements.txt`.

## Useful commands

```bash
python -m forge_sentinel profile --path . --json
python -m forge_sentinel scan --path examples/vulnerable-python --no-llm
```

## Contribution areas

- Semgrep rules
- vulnerable/safe examples
- false-positive reduction
- SARIF/report improvements
- privacy/redaction improvements
- docs and tutorials

## Rule quality bar

A rule should include:

- issue type
- CWE/OWASP mapping when practical
- supported languages
- Semgrep pattern(s)
- negative pattern or false-positive notes
- positive example
- safe example

See [docs/RULES.md](docs/RULES.md).

## Pull request checklist

- tests pass with `python -m unittest discover -s tests`
- no `runs/`, `logs/`, `__pycache__`, local models, or secrets are committed
- docs are updated when CLI behavior changes
- privacy behavior is not weakened silently

## Security issues

Do not open a public issue for a vulnerability in this project. Use the process in [SECURITY.md](SECURITY.md).
