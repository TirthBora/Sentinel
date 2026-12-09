# Development state

Last updated: 2026-12-09. Update this in every PR that changes what is true here.

| Area | Proposed | Implemented | Tested | Reviewed |
|---|---|---|---|---|
| Product and architecture documents | Yes | n/a | links checked | No |
| Finding model, API v1 | Yes | No | No | Documents only (G1, G4); later additions not |
| Event schema | Yes | schema file | contract tests | G3; later tightening not |
| Fingerprint vectors | Yes | data file | self-consistency only | No |
| Backend, database, CI | Yes | No | No | No |
| Web application | Yes | No | No | No |
| Security controls | Yes | No | No | No |
| Scanners, runtime detection, ML, analyst | Yes | No | No | Research only |

## Open pull requests and branches
- #1 `feature/foundation-docs` and #2 `docs/security-research`, both contained in the documentation
  foundation branch `docs/foundation` (committed locally on 2026-12-09; push and PR pending write access). Merge #1, #2, then its PR.
- `security/regression-tests` (G5) is pushed without a PR. Its tests need repointing at product code
  and the two helper defects fixed ([detail](../security/SECURITY_ARCHITECTURE.md#status-of-geminis-g1-findings)).

## Decisions needed from the maintainer
1. API keys only for Sprint 1 ([ADR 0004](../decisions/0004-authentication.md)).
2. No finding `DELETE`.
3. Secrets correlate within one project only ([ADR 0005](../decisions/0005-pseudonymization.md)).
4. Evidence and event retention ([proposal](../security/SECURITY_POLICIES.md#retention)).
5. Project license.
6. Verify branch protection on `main` and add it to `develop` (the agent token cannot read it).

## Next dependency-ready tasks
1. Gemini: review the documentation foundation, including the contract tightening.
2. Claude: after review and decisions, [roadmap](../product/FEATURE_ROADMAP.md) phase 1 items 1 and 2.
3. Antigravity: confirm the frontend architecture and design system; shell work after merge.

## Environment notes
The development machine has Python, Node 22 and a Docker CLI (daemon not verified). Gitleaks,
OSV-Scanner and Trivy were not installed when last checked (2026-12-08).
