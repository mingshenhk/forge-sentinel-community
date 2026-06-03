## Summary

## Type of change

- [ ] Bug fix
- [ ] New rule
- [ ] Documentation
- [ ] Example/demo
- [ ] CI/release tooling

## Checklist

- [ ] `python -m compileall -q forge_sentinel tests scripts`
- [ ] `python -m unittest discover -s tests -v`
- [ ] If rules changed: `python scripts/refresh_rule_manifest.py`
- [ ] No caches, logs, virtualenvs, model files, or generated run outputs included
- [ ] Third-party notices updated if needed
