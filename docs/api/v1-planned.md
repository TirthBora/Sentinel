# API v1: planned resources

Status: **proposed and unreviewed**. These extend [API v1](v1.md) and use its authentication, page,
error and limit rules. A route moves into `v1.md` in the PR that implements it, after review.
The frontend must not call a planned route; its screen shows "Not available yet".

All paths are under `/api/v1/projects/{project_id}` and need `read` unless stated.

| Method and path | Returns | Phase | Used by |
|---|---|---|---|
| `GET /summary` | counts of findings by severity, status and category; last ingestion times; `includes_demo` | 1 | Overview |
| `GET /events?category&severity&asset_id&from&to` | page of Event | 2 | Runtime |
| `POST /scans` (`write`) `{tool, ref}`; `GET /scans`, `GET /scans/{id}` | Scan: `{id, tool, tool_version, ref, state, started_at, finished_at, error?, finding_count}` | 1 | Application security |
| `GET /audit?from&to` | page of AuditRecord | 1 | Settings |
| `GET /assets`, `GET /assets/{id}` | Asset | 4 | Assets |
| `GET /incidents`, `POST /incidents` (`write`), `GET /incidents/{id}`, `PATCH /incidents/{id}` (`write`) | Incident | 4 | Incidents |
| `GET /incidents/{id}/timeline` | page of `{at, type: finding or event or note, ref_id, summary}` | 4 | Incidents |
| `GET /findings/{id}/correlations` | page of Correlation | 4 | Findings, Incidents |
| `GET /intel/{kind}/{identifier}` | `{kind, identifier, title, summary, source, retrieved_at}` | 4 | Threat intelligence |
| `GET /integrations`, `POST /integrations` (`write`) | `{id, type, name, state, last_seen_at}`; never returns credentials | 2 | Integrations |
| `POST /analyst/queries` (`read`) `{question}` | `{answer, citations: [{type, id}], insufficient_evidence}` | 5 | AI analyst |
| `POST /reports` (`write`), `GET /reports/{id}` | `{id, period, state, generated_at, sections}` | 5 | Reports |

## Shapes

**Asset:** `{id, type: repository | host | container | service | user, name, identifiers[], first_seen_at, last_seen_at, is_demo}`.

**Incident:** `{id, title, severity, state: open | investigating | contained | resolved | false_positive,
opened_at, closed_at?, summary?, finding_count, event_count, asset_ids[], is_demo}`.
Severity is set by a person or by the highest linked finding; the response says which.

**Event:** the stored [event](../../shared/contracts/event.schema.json) plus `received_at`.

**Correlation:** `{id, source_finding_id, target: {type, id}, matched: [{fact, value}], confidence, method_version, created_at}`.

**AuditRecord:** `{id, actor_key_id, action, target_type, target_id, before, after, created_at}`.

## Open contract gaps

- **Fix verification evidence.** Submitting evidence through finding ingestion means "detected
  again" and reopens a resolved finding, so it cannot prove absence. Until scan runs record a
  verification result (evidence of kind `scanner_record` created by the server), the API must reject
  `fix_verified`.
- **Sorting.** v1 lists are newest first only. Sorting by `risk_score` needs a `sort` parameter and
  an index before the interface offers it.
