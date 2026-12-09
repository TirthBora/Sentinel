# System architecture

Status: **proposed**. Nothing described here is implemented.

## Shape

A modular monolith: one FastAPI application, one PostgreSQL database, one web client
([ADR 0001](../decisions/0001-modular-monolith.md)). Scanners run in separate short-lived containers
for safety, driven by a worker process built from the same code base.

```
browser --> apps/web (Next.js server) --API key, /api/v1--> backend API --> PostgreSQL
collectors --API key--> backend API
                                          worker --> scanner container (no network)
                                          worker --> PostgreSQL
```

## Repository layout

```
apps/web/            Next.js application
backend/             FastAPI app: core/ plus one package per domain module
shared/schemas/      Pydantic contract models (import nothing from backend)
shared/contracts/    event.schema.json, openapi.json (generated), test vectors
database/migrations/ Alembic
collectors/          Event collectors and normalizers (phase 2)
ml/                  Training and evaluation (phase 3)
tests/               Contract and security tests that span packages
docs/                Specifications
```

A directory is created when it receives real code. Module boundaries are in the
[backend architecture](BACKEND_ARCHITECTURE.md).

## Data flow

```
tool or collector output
  -> validate size and shape
  -> redact (before any storage or log)
  -> raw_result (append only)
  -> evidence
  -> finding (deduplicated by fingerprint)       events are stored separately
  -> correlation --> incident                    and may produce findings
```

## Trust boundaries

| Boundary | Rule |
|---|---|
| Browser to web server | Holds no API key. Binds to 127.0.0.1 until user login exists |
| Web server or collector to API | API key, scope and project checks |
| API to database | Parameterized queries, composite project foreign keys |
| Worker to scanner container | Source mounted read-only, no network, no secrets; output is untrusted |
| Analyst to model provider | Redacted data only, opt-in, read-only tools |

See the [security architecture](../security/SECURITY_ARCHITECTURE.md).

## Technology

See [ADR 0003](../decisions/0003-technology-stack.md). Redis is added only when one of these is true:
more than one API process needs a shared rate limit, or the PostgreSQL job table cannot keep up.

## Research reconciliation

Gemini's research (`docs/research/`) predates this specification. Its disposition:

| Proposal | Decision | Reason |
|---|---|---|
| Hybrid OCSF/ECS event schema | **Adopted** as `event.schema.json` | Reviewed and tested |
| Container isolation flags for scanners; refuse to scan without isolation | **Adopted** | Matches the threat model |
| Host subprocess fallback for "pre-approved" code | **Not adopted** for 1.0 | Cannot be enforced reliably; refusal is safer |
| SARIF as an ingestion format | **Adopted where native**; adapters may use native JSON | Some fields exist only in native output |
| Fingerprint formulas in the scanner mapping table | **Superseded** by [finding model v1](finding-model.md#fingerprint-version-1) | They omit project and use ambiguous concatenation |
| Scanner license table | **Input only** | Must be re-verified against upstream licenses and rule licenses before each integration |
| Kafka, TimescaleDB, Rust/Go stream tier, 100,000 events per second | **Deferred** | No measured need; one database and process first |
| Statistical baselines, then Isolation Forest | **Adopted** order for phases 2 and 3 | Simple and explainable first |
| LSTM, VAE, graph networks | **Deferred** | Only if simpler models fall short |
| Time-ordered evaluation, no accuracy as a gate | **Adopted** | |
| Automatic retraining on drift (PSI at or above 0.25) | **Modified** | Drift opens a review; retraining may produce a candidate, never a promotion |
| Fixed production gates (PR-AUC, FPR, FDR together) | **Open** | At an attack rate of 1e-5, 95% recall with 0.05% false positives gives about 2% precision, so the FPR and FDR gates cannot both be assumed. See [ML gates](../operations/CONTINUOUS_IMPROVEMENT.md#machine-learning) |
| Verdict feedback into a training buffer | **Modified** | Needs authorization, review and provenance |
| Public datasets (DARPA TC, CERT, CIC-IDS2018, UNSW-NB15, Falco) | **Candidates** | CIC-IDS2018 is non-commercial per the research; every license is re-checked before use |
