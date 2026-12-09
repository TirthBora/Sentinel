# Backend architecture

Status: **proposed**. No backend code exists. Python, FastAPI, Pydantic, SQLAlchemy 2, Alembic,
PostgreSQL, Pytest, Docker. Redis only under the conditions in the
[system architecture](SYSTEM_ARCHITECTURE.md#technology).

## Layers

```
backend/<module>/router.py      HTTP only: parse, authorize, call a service, shape the response
backend/<module>/service.py     business rules and transactions
backend/<module>/repository.py  queries; every method takes a ProjectContext or TenantContext
backend/<module>/models.py      SQLAlchemy tables owned by the module
backend/core/                   settings, database, logging, errors, request id, rate limit
shared/schemas/                 Pydantic contracts
```

Rules: no business logic or queries in routers; a module never imports another module's models or
repository, only its service; dependencies point downward in the table below; no cycles.

## Modules

| Module | Responsibility | May call | Phase |
|---|---|---|---|
| `audit` | Append-only record of state changes | | 1 |
| `identity` | Tenants, API keys, authentication, authorization dependency | audit | 1 |
| `projects` | Project lifecycle and settings | identity, audit | 1 |
| `evidence` | Redaction, pseudonyms, raw results, evidence storage | | 1 |
| `findings` | Fingerprints, deduplication, state, risk score | evidence, audit | 1 |
| `events` | Validate, redact, store and query events | evidence | 1 |
| `scanners` | Scan jobs, isolated runner, per-tool adapters, verification runs | findings, projects | 1 |
| `assets` | Asset inventory and resolution | | 4 |
| `runtime` | Detections over events, producing findings | events, findings, assets | 2 |
| `ml` | Model registry, inference | events | 3 |
| `intelligence` | CVE, CWE, ATT&CK data and correlation | findings, events, assets | 4 |
| `incidents` | Group findings and events, timeline, state | findings, events, audit | 4 |
| `ai` | Analyst: fixed read-only tools over other services | read methods only | 5 |
| `integrations` | Collector registration and outbound connectors | events, findings | 2 |

A module is created when it gets real code.

## Request path

1. Assign `request_id`. 2. Enforce body size while reading. 3. Authenticate the key.
4. Resolve the project and check scope. 5. Rate limit. 6. Validate with Pydantic
(`extra="forbid"`). 7. Service runs in one transaction. 8. Serialize through a response model.

## Authentication and authorization

[ADR 0004](../decisions/0004-authentication.md). One dependency, `require(scope)`, returns a
`ProjectContext`; a data route without it fails a test that walks the route table.

## Ingestion of findings

Validate, redact every string, compute pseudonyms and fingerprint, then in one transaction:
insert the raw result (skip if its hash exists for the finding), insert evidence, and insert or
update the finding using `INSERT ... ON CONFLICT (project_id, fingerprint)` with a row lock, so
concurrent submissions cannot create duplicates or lose counts.

## Background processing

A `jobs` table claimed with `SELECT ... FOR UPDATE SKIP LOCKED` by a separate worker process.
Jobs are idempotent, have a timeout, at most 3 attempts with backoff, and end as `failed` with a
redacted reason. Nothing slow runs in a request. A job stuck past its lease is requeued.

## Errors

Services raise typed exceptions (`NotFound`, `Forbidden`, `Conflict`, `Invalid`, `TooLarge`,
`RateLimited`). One handler maps them to the [error format](../api/v1.md#shapes). Unknown
exceptions give `internal_error` with the request id; details go to the log, redacted.

## Validation

Contracts in `shared/schemas` are the only input path. Strict types, bounded strings and lists,
timestamps with UTC offset only, IP addresses parsed with `ipaddress`, repository paths relative and
free of `..` after converting backslashes.

## Logging and observability

JSON lines with `timestamp`, `level`, `request_id`, `key_id`, `project_id`, `route`, `status`,
`duration_ms`. Never request bodies, authorization headers or secrets. `GET /health/live` and
`/health/ready`. Metrics and tracing (OpenTelemetry) come after structured logs.

## Configuration

Environment variables only, listed in `.env.example`, validated at start; the process exits on a
missing or weak required value. `shared/contracts/openapi.json` is generated and CI fails on drift.
