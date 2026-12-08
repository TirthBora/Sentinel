# Architecture overview

Status: **proposed** (Sprint 0). Nothing described here is implemented yet.

## Shape
A modular monolith: one FastAPI application, one PostgreSQL database, one web client
([ADR 0001](../decisions/0001-modular-monolith.md)).

```
apps/web --HTTP /api/v1--> backend/api --> backend/services --> PostgreSQL

backend/api, backend/services --> shared/schemas

later: scanners, collectors --> raw results --> evidence --> findings
```

## Dependency rules
- `backend/api` handles HTTP only and calls `backend/services`.
- `backend/services` owns persistence. `backend/core` holds settings, logging and database setup.
- `shared/schemas` imports nothing from `backend`.
- A domain module does not query another module's tables; it calls that module's service.
- Producers write findings only through the findings service, which enforces the evidence rule.

## Modules

| Path | Purpose | Created |
|---|---|---|
| `backend/api`, `backend/core`, `backend/services` | HTTP, settings, persistence | Sprint 0 |
| `shared/schemas`, `shared/contracts` | Finding, project, event and API contracts | Sprint 0 |
| `database/migrations` | Schema history | Sprint 0 |
| `apps/web` | Dashboard | Sprint 0 |
| `backend/auth` | Authentication, authorization | Before any deployment |
| `backend/evidence` | Evidence storage and redaction beyond the basics | With the first scanner |
| `backend/code_security` | SAST, SCA, secrets, IaC, fix verification | Later |
| `collectors/` | Log and network collection, event normalization | Later |
| `backend/runtime_security`, `ml/` | Detection, training, evaluation, inference | Later |
| `backend/threat_intelligence`, `backend/correlation` | Enrichment, linking code to runtime | Later |
| `backend/ai_analyst` | Evidence-grounded assistant | Later |

A module is added when it gets real code, not as an empty placeholder.

## Trust boundaries
See the [threat model](../security/threat-model.md). Scanners will run in isolated containers,
never inside the API process.
