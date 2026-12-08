# Finding model

Status: **proposed**, awaiting independent review. No code implements it yet.

One normalized schema covers code and runtime findings. Raw tool output is kept separately.

```
raw_results (1) <-- (n) evidence (n) <--> (n) findings (n) --> (0..1) asset
```

## Finding

| Field | Type | Rules |
|---|---|---|
| `id` | UUID | Server assigned |
| `project_id` | UUID | Required |
| `asset_id` | UUID or null | Null until the asset is identified |
| `source` | `{tool, tool_version, kind}` | `kind`: `code`, `runtime` |
| `category` | enum | Must match `source.kind`, below |
| `title` | string | 1 to 300 characters |
| `severity` | enum | `critical`, `high`, `medium`, `low`, `info` |
| `confidence` | number | 0 to 1 inclusive |
| `evidence_refs` | UUID list | At least one, all in the same project |
| `detected_at` | timestamp | UTC, RFC 3339 |
| `status` | enum | `open`, `triaged`, `in_progress`, `resolved`, `false_positive`, `accepted_risk` |
| `verification_status` | enum | `unverified`, `verified`, `refuted`, `fix_verified` |
| `remediation` | string or null | Recommendation text; never executed |
| `fingerprint` | string | Unique per project |
| `is_demo` | boolean | True for demonstration data |

| `source.kind` | Allowed categories |
|---|---|
| `code` | `sast`, `sca`, `secret`, `iac`, `ai_code` |
| `runtime` | `auth_anomaly`, `behaviour_anomaly`, `network`, `log` |

`ai_code` means a security issue in AI-generated code. The detecting tool is recorded in `source`.

### Defaults and meaning
- New findings are `open` and `unverified`.
- `status` is the human workflow; `verification_status` is what evidence has shown. They are separate.
- `verified`, `refuted` and `fix_verified` require evidence supporting that conclusion.
  An AI statement alone is not evidence.
- `confidence` is the producer's estimate. Scores from different tools are not comparable until calibrated.

### Fingerprint
A SHA-256 over stable identity fields chosen per category (for code: tool, rule, path and a
normalized snippet; not the line number). A repeat detection attaches new evidence to the existing
finding instead of creating a duplicate. The exact recipe is defined with each integration.

## Evidence

| Field | Type |
|---|---|
| `id`, `project_id` | UUID |
| `raw_result_id` | UUID, required |
| `kind` | `code_location`, `dependency`, `log_excerpt`, `network_flow`, `scanner_record` |
| `summary` | string, redacted |
| `locator` | object, for example `{path, start_line, end_line}` |
| `created_at` | UTC timestamp |

## Raw result

| Field | Type |
|---|---|
| `id`, `project_id` | UUID |
| `tool`, `tool_version` | string |
| `content` | JSON, redacted |
| `sha256` | hash of the stored content |
| `received_at` | UTC timestamp |

Raw results are append-only. They are redacted **before** storage, so they are not byte-identical
to tool output. Sprint 0 stores them in PostgreSQL; object storage comes when size requires it.

## Invariants
1. No finding without evidence; no evidence without a raw result.
2. Evidence, findings and raw results never cross projects.
3. Secret values are never stored. Keep the type, location and a non-reversible fingerprint.
4. Demo records are flagged and never mixed into real metrics.

## Open questions for review
- Is an `assets` table needed in Sprint 0, or only the nullable `asset_id`?
- Are CWE, CVE and rule identifiers needed as first-class fields now?
- Does `severity` need the tool's original value stored beside the normalized one?
