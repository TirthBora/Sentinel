# Sprint 1 tasks

| ID | Owner | Task | Branch | Needs | State |
|---|---|---|---|---|---|
| C0 | claude | Push Sprint 0 branches and `develop`, open PRs, protect `main` | | | Done: PRs #1 and #2, not merged |
| C1 | claude | G1 fixes in finding model and API; authentication and pseudonym ADRs | `feature/foundation-docs` | | Written, awaiting review |
| D1 | claude | Documentation foundation | `docs/foundation` | C1, G3 | Written, awaiting review |
| G3 | gemini | Verify and fix the event schema and research documents | `docs/security-research` | | See PR #2 |
| G4 | gemini | Re-review C1 against all six G1 findings | | C1 | Done: passed as a document review (PR #2) |
| C2 | claude | Backend, migrations, tests, CI, Docker | `feature/backend-foundation` | G4 passed, human decisions | Not started |
| G5 | gemini | Security regression tests, scanner specifications | `security/regression-tests` | G4 | Pushed, no PR; tests helpers, not product code |
| G6 | gemini | Review C2 and run G5 against it | | C2, G5 | Not started |
| C3 | claude | Fix G6 findings, execution report | | G6 | Not started |
| A1 | antigravity | Web application | `feature/web-shell` | C1 merged | Unassigned |

## Human decisions needed before C2
1. Project and tenant API keys are enough for Sprint 1 ([ADR 0004](../decisions/0004-authentication.md)).
2. No `DELETE` for findings, although the request said "Finding CRUD".
3. Secrets correlate within one project only ([ADR 0005](../decisions/0005-pseudonymization.md)).

## Blockers
- Docker was not found on the development machine, so container files cannot be verified there.
- No license has been chosen.
