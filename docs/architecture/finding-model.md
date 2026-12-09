# Finding model

Status: **proposed**. Passed document review G4; the path and IP rules and test vectors were
tightened afterwards and are unreviewed. No code implements it yet.

One normalized schema covers code and runtime findings. Raw tool output is kept separately.

```
raw_results (1) <-- (n) evidence (n) <--> (n) findings (n) --> (0..1) asset
```

## Finding

"Server" fields are never accepted from a client.

| Field | Type | Rules |
|---|---|---|
| `id` | UUID | Server |
| `project_id` | UUID | Server, taken from the request path |
| `asset_id` | UUID or null | Null until the asset is identified. No `assets` table in Sprint 1 |
| `asset_context` | object or null | Descriptive only, at most 4 KiB, redacted |
| `source` | `{tool, tool_version, kind}` | `kind`: `code`, `runtime` |
| `category` | enum | Must match `source.kind`, below |
| `title` | string | 1 to 300 characters, redacted |
| `rule_id` | string or null | 1 to 200 characters; the tool's rule or advisory identifier |
| `cwe_ids` | string list | Default empty, at most 20, unique, `^CWE-[1-9][0-9]{0,6}$` |
| `cve_id` | string or null | `^CVE-[0-9]{4}-[0-9]{4,}$` |
| `mitre_attack` | string list | Default empty, at most 20, unique, `^(TA[0-9]{4}\|T[0-9]{4}(\.[0-9]{3})?)$` |
| `raw_severity` | string or null | The tool's value, unchanged, at most 200 characters. Null if the tool gave none |
| `severity` | enum | `critical`, `high`, `medium`, `low`, `info` |
| `confidence` | number | 0 to 1 inclusive |
| `risk_score` | number | Server, 0.0 to 100.0, see below |
| `risk_model_version` | integer | Server |
| `evidence_count` | integer | Server, at least 1 |
| `occurrence_count` | integer | Server, at least 1 |
| `first_detected_at`, `last_detected_at` | timestamp | Server, from submitted `detected_at` values |
| `status` | enum | `open`, `triaged`, `in_progress`, `resolved`, `false_positive`, `accepted_risk` |
| `verification_status` | enum | `unverified`, `verified`, `refuted`, `fix_verified` |
| `remediation` | string or null | At most 10,000 characters; recommendation text, never executed |
| `fingerprint` | string | Server, 64 hex characters, unique per project |
| `fingerprint_version` | integer | Server |
| `is_demo` | boolean | Default false; true for demonstration data |

A finding carries no list of evidence identifiers, because that list grows without limit.

| `source.kind` | Allowed categories |
|---|---|
| `code` | `sast`, `sca`, `secret`, `iac`, `ai_code` |
| `runtime` | `auth_anomaly`, `behaviour_anomaly`, `network`, `log` |

`ai_code` means a security issue in AI-generated code. The detecting tool is recorded in `source`.

Taxonomy fields are optional because not every finding has them. They are what code and runtime
findings are correlated on. A non-CVE advisory (for example GHSA) goes in `rule_id`.

### Defaults and meaning
- New findings are `open` and `unverified`.
- `status` is the human workflow; `verification_status` is what evidence has shown. They are separate.
- `verified`, `refuted` and `fix_verified` require evidence supporting that conclusion.
  An AI statement alone is not evidence.
- `confidence` is the producer's estimate. Scores from different tools are not comparable until calibrated.

## Severity and risk score

`raw_severity` is always kept next to the normalized `severity`. Each integration documents its
mapping. Events use `informational`; it maps to the finding value `info`.

`risk_score` version 1 is `base(severity) * (0.5 + 0.5 * confidence)`, rounded half up to one decimal.

| Severity | `critical` | `high` | `medium` | `low` | `info` |
|---|---|---|---|---|---|
| Base | 90 | 70 | 45 | 20 | 5 |

It is a ranking heuristic for ordering work. It is **not** a probability, a CVSS score or a
calibrated estimate, and the weights have not been validated against data. A change to the formula
increments `risk_model_version`.

## Fingerprint (version 1)

SHA-256, lowercase hex, over the UTF-8 bytes of this JSON array, serialized with no whitespace and
with non-ASCII characters unescaped:

```
["sentinel-fingerprint", 1, project_id, tool, category, entity_type, entity_id, signature_id]
```

A JSON array keeps field boundaries unambiguous, so `("ab", "c")` and `("a", "bc")` differ.

| Field | Normalization |
|---|---|
| all strings | Unicode NFC, surrounding whitespace removed |
| `project_id` | Lowercase hyphenated UUID |
| `tool`, `category`, `entity_type` | Lowercase |
| `entity_id`, `signature_id` | Case preserved, except the entity rules below |

`entity_type` is one of:

| `entity_type` | `entity_id` | Normalization |
|---|---|---|
| `file` | Repository-relative path | Convert to `/` separators first, then reject absolute paths, drive letters and `..`; remove leading `./` |
| `package` | `ecosystem/name@manifest_path` | Ecosystem lowercase |
| `host` | Hostname | Lowercase, no trailing dot |
| `ip` | IP address | Canonical form (RFC 5952 for IPv6) |
| `user` | Account identifier, with domain if known | None |
| `service` | Service or endpoint name | None |
| `container` | Stable workload or image name, not an ephemeral container ID | None |

| Category | `signature_id` |
|---|---|
| `sast`, `iac`, `ai_code` | `rule_id:sha256(normalized snippet):n`, where `n` counts identical matches in that file, from 1 |
| `secret` | `rule_id:` followed by an HMAC of the secret ([ADR 0005](../decisions/0005-pseudonymization.md)), added by the server |
| `sca` | Advisory identifier |
| runtime categories | Detection rule or model signature identifier |

A normalized snippet has line endings converted to `\n`, each line trimmed and blank lines removed.
Line numbers, timestamps, process IDs, ephemeral ports and session IDs never enter a fingerprint.
The tool version does not either, so upgrading a tool does not duplicate findings.

An `ip` value that does not parse is rejected. Implementations must reproduce
[`fingerprint-vectors.json`](../../shared/contracts/fingerprint-vectors.json).

If `entity_type`, `entity_id` or `signature_id` is missing or empty, the request is rejected.
There is no placeholder value, because that would merge unrelated findings.

### Repeat detections
- A matching fingerprint adds evidence to the existing finding.
- `occurrence_count` rises by one for each accepted detection with new raw content. Resubmitting
  identical raw content changes nothing, so retries are safe.
- `first_detected_at` is the earliest and `last_detected_at` the latest `detected_at` seen.
- A `resolved` finding returns to `open`, and its `verification_status` to `unverified`.
  `false_positive` and `accepted_risk` stay as they are.
- `severity`, `raw_severity`, `confidence`, `title` and taxonomy take the newest detection's values,
  and `risk_score` is recalculated.

A different signature or entity gives a different finding. A later fingerprint version needs a
migration that recomputes or keeps old values; versions are never compared with each other.
Renaming or moving a file creates a new finding (known limitation).

## Evidence

| Field | Type |
|---|---|
| `id`, `project_id` | UUID |
| `raw_result_id` | UUID, required |
| `kind` | `code_location`, `dependency`, `log_excerpt`, `network_flow`, `scanner_record` |
| `summary` | string, 1 to 2,000 characters, redacted |
| `locator` | object, at most 4 KiB, redacted, for example `{path, start_line, end_line}` |
| `created_at` | UTC timestamp |

Evidence is read newest first (`created_at`, then `id`) and only in bounded pages.

## Raw result

| Field | Type |
|---|---|
| `id`, `project_id` | UUID |
| `tool`, `tool_version` | string |
| `content` | JSON, redacted, at most 256 KiB |
| `sha256` | hash of the stored (redacted) content |
| `received_at` | UTC timestamp |

Raw results are append-only. They are redacted **before** storage, so they are not byte-identical
to tool output.

## Invariants
1. No finding without evidence; no evidence without a raw result.
2. Evidence, findings and raw results never cross projects. Composite foreign keys on
   `(project_id, id)` enforce this in the database.
3. Secret values are never stored or logged ([ADR 0005](../decisions/0005-pseudonymization.md)).
4. Demo records are flagged and never mixed into real metrics.

## Open questions
- Retention: how long are evidence and raw results kept? Nothing is deleted in Sprint 1, so a noisy
  runtime source grows the database even though it creates only one finding.
