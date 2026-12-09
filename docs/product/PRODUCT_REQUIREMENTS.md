# Product requirements

Status: **proposed**. None is implemented. Phase numbers refer to the [roadmap](FEATURE_ROADMAP.md).
"Done" means an automated test demonstrates the acceptance statement.

## Platform

| ID | Requirement | Phase | Acceptance |
|---|---|---|---|
| P1 | API keys with tenant or project scope | 1 | Every data route rejects a missing key (401) and another project's key (404) |
| P2 | Projects: create, list, read | 1 | Duplicate name in a tenant gives 409 |
| P3 | Audit trail of state changes | 1 | Each finding update and key change has a record with actor and old and new values |
| P4 | Backup and restore | 1 | A restore into an empty database passes the integrity checks in the security policies |

## Application security

| ID | Requirement | Phase | Acceptance |
|---|---|---|---|
| A1 | Ingest normalized findings with evidence | 1 | Same detection twice adds an occurrence, not a second finding |
| A2 | Redact secrets before storage and logging | 1 | A planted test secret is absent from database dump, logs and responses |
| A3 | Isolated scanner execution | 1 | A hostile fixture repository cannot reach the network, write its source or read host variables |
| A4 | Semgrep end to end | 1 | Scanning the fixture repository yields the expected rule at the expected file |
| A5 | Gitleaks, OSV-Scanner, Trivy, Bandit adapters | 1 | Each has a recorded-output test and a license review |
| A6 | Remediation verification | 1 | A fixed fixture becomes `fix_verified`; an unfixed one does not |
| A7 | AI-assisted code analysis | 5 | Results are `ai_code` findings, `unverified` until separate evidence exists |

## Runtime security

| ID | Requirement | Phase | Acceptance |
|---|---|---|---|
| R1 | Ingest events matching the event schema | 1 | Invalid batch is rejected whole; repeats counted as duplicates |
| R2 | Collectors for authentication, process, network-flow and file events | 2 | Recorded source samples normalize to schema-valid events |
| R3 | Rule-based and statistical detections | 2 | Labelled replay produces the expected findings and none on the benign replay |
| R4 | ML anomaly detection | 3 | A model is promoted only through the [ML gates](../operations/CONTINUOUS_IMPROVEMENT.md#machine-learning) |
| R5 | Incidents with timeline | 4 | An incident lists its findings and events in time order, each openable |

## Intelligence and analyst

| ID | Requirement | Phase | Acceptance |
|---|---|---|---|
| I1 | Asset inventory | 4 | Findings and events resolve to an asset or are shown as unassigned |
| I2 | CVE, CWE and ATT&CK enrichment from recorded sources | 4 | Each value shows its source and retrieval time |
| I3 | Code-to-runtime correlation | 4 | Each link states which facts matched; unrelated fixtures are not linked |
| I4 | Risk scoring | 1 (v1), 4 | Score is reproducible from stored inputs and its model version |
| T1 | AI analyst with read-only tools | 5 | Answers cite records; injection fixtures cause no action or cross-project read |
| T2 | Reports | 5 | Every number in a report is reproducible by an API query |

## Non-functional

Targets are goals to measure against, not measured results.

| Area | Target |
|---|---|
| API latency | p95 under 300 ms for list reads at 100,000 findings in one project |
| Ingestion | 500-event batch accepted in under 2 s on one developer machine |
| Availability | Restart without data loss; no high-availability promise in 1.0 |
| Accessibility | WCAG 2.2 AA |
| Portability | Runs with Docker Compose on Linux and Windows |
| Privacy | Only synthetic data in the repository; no user data sent to a model provider without explicit configuration |
