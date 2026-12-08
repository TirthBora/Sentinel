# Sprint 0 tasks

GitHub issues are not created yet.

| ID | Owner | Task | Branch | Needs | State |
|---|---|---|---|---|---|
| S0 | Meridian / human | Repository access, `develop`, one checkout per agent | | | Partly done: claude checkout only; `develop` not pushed |
| C1 | claude | Agent rules, architecture, ADRs, finding model, API contract | `feature/foundation-docs` | S0 | Written, not pushed or reviewed |
| G1 | gemini | Independent review of the finding model and API contract | PR for C1 | C1 pushed | Not started |
| C2 | claude | FastAPI app, settings, logging, schemas, database, migration, tests, CI, Compose | `feature/backend-foundation` | G1 resolved, C1 merged | Not started |
| G2 | gemini | Research: scanners and licenses, datasets, event normalization, anomaly detection, ML evaluation | `docs/security-research` | S0 | Not started |
| A1 | antigravity | Next.js shell, design system, overview, projects and findings screens | `feature/web-shell` | C1 merged; C2 for live data | Not started |
| I1 | claude | Integration check, branch protection, task board, final report | | C2, G2, A1 | Not started |

## Done when
- **G1:** each finding has a severity and proposed fix, in `docs/security/finding-model-review.md`.
- **G2:** five documents in `docs/research/` and `shared/contracts/event.schema.json` with a test.
  License and dataset claims link a source; unverified claims are labelled. The event has at least
  `event_id`, `source_type`, `asset_id`, `observed_at`, `ingested_at`, `actor`, `action`,
  `outcome`, `attributes`, `raw_ref`.
- **C2:** health, projects and findings endpoints match [API v1](../api/v1.md); tests and CI pass;
  gemini has done a security review.
- **A1:** typed client; loading, empty and error states; responsive; demo data labelled; unbuilt
  controls disabled; lint, type check, build and Playwright results reported.

## Blockers
- The GitHub token cannot write to the repository.
- Docker is not installed on the development machine, so Compose files cannot be verified there.
- Gitleaks, OSV-Scanner and Trivy are not installed there.
- No license has been chosen.
