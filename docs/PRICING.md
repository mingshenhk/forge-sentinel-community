# Pricing notes

This repository is the free Community edition. Commercial editions are sold separately.

Contact: **xinhao601@outlook.com**

## Launch pricing

| Edition | Price | Intended buyer |
|---|---:|---|
| Community | Free | open-source users, students, solo evaluation |
| Pro | USD $19/month or $190/year per user | solo developers, indie builders, consultants |
| Team | USD $99/month or $990/year for up to 10 developers | small teams and startups |
| Team Plus | USD $299/month or $2,990/year for up to 50 developers | growing teams |
| Enterprise | From USD $999/month or $9,990/year | on-prem, private repos, compliance, custom deployment |

## Market rationale

Public pricing changes over time, so validate before changing the README.

- Semgrep Teams pricing is listed as starting at USD $30/month per contributor for Code/SCA and USD $15/month per contributor for Secrets on its pricing page.
- Snyk Team pricing is listed as starting at USD $25/month per contributing developer, with minimum/team constraints, and Snyk Ignite is listed at USD $1,260/year per contributing developer.
- SonarQube Cloud pricing notes say Team pricing starts at USD $32 monthly for analysis up to 100k LOC, with larger LOC increments available.
- GitHub Advanced Security is billed by unique active committers for private/internal repositories and public repositories have some Advanced Security features for free.

The launch pricing is deliberately below common per-developer security-tool pricing to reduce friction for early buyers. Team is flat-priced because small teams usually dislike per-seat billing during early adoption.

## Feature boundary

Commercial editions can include packaging, private support, onboarding, custom rules, local-first/on-prem deployment help, report customization, and Agent/MCP-specific security packs. Agent/MCP rule logic is intentionally not shipped in the Community repository. They do **not** relicense or claim ownership of vendored Semgrep Community rules.


## Agent/MCP commercial boundary

Agent/MCP-specific checks are reserved for Pro and above. This includes rules and heuristics for MCP server configuration, tool permission overreach, prompt/tool-call data leakage, autonomous browser/desktop actions, unsafe local shell tools, and silent cloud fallback. The Community edition may detect the underlying generic vulnerability classes, such as command injection or hardcoded secrets, but it does not ship the specialized Agent/MCP rule pack.
