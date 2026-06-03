# Third-party notices

## Semgrep Community Edition rules snapshot

This project vendors a snapshot of `semgrep/semgrep-rules`, maintained by Semgrep and the community. These vendored rule files are not original work of ForgeSentinel.

Source: https://github.com/semgrep/semgrep-rules
License reference: Semgrep Rules License v1.0, https://semgrep.dev/legal/rules-license

The release package includes:

- Active vendored Semgrep Community rule files under `forge_sentinel/semgrep_rules/community_snapshot/`.
- Quarantined upstream rule files ending in `.disabled` when they are incompatible with the pinned Community runtime validation flow.
- Snapshot metadata under `forge_sentinel/semgrep_rules/manifests/`.
- Additional notice text under `licenses/SEMGREP_RULES_LICENSE_NOTICE.md`.

Do not represent the vendored Semgrep Community rules as original rules authored by this project. Keep this notice and the snapshot manifest when redistributing release packages.
