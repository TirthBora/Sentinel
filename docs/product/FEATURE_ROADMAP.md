# Feature roadmap

Everything below is planned. A phase starts after the previous phase's exit test passes.
Requirement IDs refer to [product requirements](PRODUCT_REQUIREMENTS.md).

| Phase | Outcome | Requirements | Exit test |
|---|---|---|---|
| 0. Foundation | Specifications, contracts, research | | This documentation set is reviewed and merged |
| 1. Code security | Backend, authentication, evidence and redaction, isolated scanning, Semgrep, then other scanners, web shell | P1 to P4, A1 to A6, R1, I4 | End-to-end tests 1 to 6 and 10 |
| 2. Runtime security | Collectors, normalization, rule and statistical detections | R2, R3 | End-to-end test 7 |
| 3. ML detection | Datasets, evaluation, models that beat the baselines | R4 | ML gates pass |
| 4. Intelligence | Assets, correlation, enrichment, incidents | I1 to I3, R5 | End-to-end tests 8 and 9 |
| 5. Investigation | AI analyst, AI code analysis, reports | T1, T2, A7 | Injection test suite passes |

## Phase 1 order

Each item depends on the ones above it.

1. Backend skeleton: settings, logging, health, database, first migration, CI.
2. Identity: tenants, projects, API keys, authorization dependency, isolation tests.
3. Redaction and pseudonyms.
4. Findings and evidence ingestion and reads; audit.
5. Event ingestion (storage only).
6. Web shell: projects and findings (may start after item 2 against the real API).
7. Scan runner and Semgrep.
8. Verification runs, which make `fix_verified` possible.
9. Remaining scanners.

Task assignments are in [Sprint 1](../tasks/sprint-1.md); current position is in
[development state](../operations/DEVELOPMENT_STATE.md).
