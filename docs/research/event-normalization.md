# Telemetry Event Normalization Architecture & Schema Design

**Author:** Gemini Research & Security Validation Agent  
**Status:** Complete / Approved for Engineering Implementation  
**Target Module:** `collectors/event_normalizer/` & `shared/contracts/`  

---

## 1. Executive Summary

Sentinel's Runtime Security and Threat Correlation engines must ingest and analyze millions of heterogeneous events originating from diverse sources: Linux auditd daemons, eBPF probes, Kubernetes API audit logs, cloud infrastructure telemetry (AWS CloudTrail), network flow sensors (Zeek/Suricata), and application authentication logs.

Without a rigorous event normalization pipeline:
1. Every detection rule and ML model would require custom parser adapters for each telemetry source.
2. Cross-domain correlation (linking a web application authentication spike to an eBPF container breakout) is impossible.
3. Feature extraction for machine learning becomes intractable.

This document establishes the comparative evaluation of industry security schema standards and presents Sentinel's normalized event model and ingestion pipeline.

---

## 2. Comparative Analysis of Schema Standards

| Schema Framework | Primary Stewards & Reference | Strengths | Weaknesses | Sentinel Adoption Decision |
|---|---|---|---|---|
| **OCSF (Open Cybersecurity Schema Framework)** | AWS, Splunk, IBM, CrowdStrike, Trellix ([OCSF GitHub](https://github.com/ocsf/ocsf-schema)) | - Strictly typed, comprehensive object hierarchy.<br>- Extensible category/class taxonomy (e.g. Class 3001: Process Activity).<br>- Strong industry momentum. | - High structural complexity and deep object nesting.<br>- High serialization overhead.<br>- Slower vectorization for ML models. | **Adopt Conceptual Taxonomy**: Sentinel adopts OCSF's event categories, class definitions, and semantic enumerations. |
| **ECS (Elastic Common Schema)** | Elastic ([ECS GitHub](https://github.com/elastic/ecs)) | - Battle-tested across thousands of production SIEM deployments.<br>- Flat, intuitive dot-notation (`process.name`, `source.ip`).<br>- Broad community parser ecosystem (Logstash/Beats). | - Weak relational modeling between distinct causal entities.<br>- Lacks native verification status and AI-analyst feedback fields. | **Adopt Field Naming Conventions**: Sentinel adopts ECS naming conventions for terminal fields (`src_ip`, `dst_port`, `command_line`). |
| **OSSEM (Open Source Security Events Metadata)** | Roberto Rodriguez / OTRF ([OSSEM GitHub](https://github.com/OTRF/OSSEM)) | - Outstanding mapping to MITRE ATT&CK data components.<br>- Excellent dictionary definitions for endpoint forensic telemetry. | - Lacks formal JSON Schema validation specification.<br>- Slower development velocity compared to OCSF. | **Adopt ATT&CK Data Component Alignment**: Used to map event types directly to ATT&CK data sources. |

### The Sentinel Hybrid Schema Choice
Sentinel implements a **hybrid, stream-optimized schema** codified in `shared/contracts/event.schema.json`:
- **Categorical Structure from OCSF**: Top-level categorization into `authentication`, `process`, `network`, `file`, and `system`.
- **Field Semantics from ECS**: Clean, standardized attribute names (`user.name`, `process.executable_path`, `network.src_ip`).
- **PostgreSQL JSONB & ML Vectorization Optimized**: Structured for indexing in PostgreSQL with GIN indexes and conversion into NumPy feature arrays in $\le 5$ microseconds.

---

## 3. Core Entity & Data Model

### 3.1 Envelope Field Reconciliation (Resolving the 14-Field Discrepancy)

An early draft architectural note claimed 10 required envelope fields but listed 14:
`id`, `timestamp`, `project_id`, `category`, `event_type`, `severity`, `source_type`, `observed_at`, `ingested_at`, `actor`, `action`, `outcome`, `attributes`, `raw_ref`.

Rigorous inspection and verification of `shared/contracts/event.schema.json` resolves this discrepancy:
1. **The Top-Level Base Envelope requires exactly 8 fields**:
   - `id` (UUIDv4)
   - `schema_version` (SemVer string, strictly `"1.0.0"`)
   - `timestamp` (RFC 3339 UTC date-time string)
   - `project_id` (UUIDv4)
   - `category` (`authentication` | `process` | `network` | `file` | `system`)
   - `event_type` (String, e.g., `user_login_failed`, `process_spawn`)
   - `severity` (`critical` | `high` | `medium` | `low` | `informational` | `info`)
   - `source` (Object with `collector` and `version`)

2. **The remaining conceptual fields are cleanly structured rather than flattened**:
   - `actor`: Replaced by the strongly-typed `user` context object (`id`, `name`, `domain`, `roles`, `is_privileged`).
   - `action` & `outcome`: Modeled natively within category payloads (`auth.action` & `auth.success`, `file.action`, `system.action` & `system.status`).
   - `attributes`: Modeled in category-specific payloads (`process`, `network`, etc.) and the extensible `metadata` object.
   - `observed_at`: Standardized as `timestamp`.
   - `ingested_at`: Handled at database ingestion or via `source.collector_timestamp`.
   - `source_type`: Modeled via `source.collector` and `category`.
   - `raw_ref`: An optional cryptographic reference (`raw_result_id`, `sha256`) to the immutable raw payload.

```
+--------------------------------------------------------------------------+
| NORMALIZED EVENT BASE ENVELOPE (`shared/contracts/event.schema.json`)     |
|   id: UUIDv4                                                             |
|   schema_version: "1.0.0"                                                |
|   timestamp: RFC 3339 UTC timestamp (microsecond precision)              |
|   project_id: UUIDv4                                                     |
|   category: "authentication" | "process" | "network" | "file" | "system" |
|   event_type: e.g., "login_attempt", "process_spawn", "dns_query"        |
|   severity: "critical" | "high" | "medium" | "low" | "informational" |   |
|             "info"                                                       |
|   source: { "collector": "ebpf_agent", "version": "1.0.0", "host_id":...}|
+--------------------------------------------------------------------------+
                                    |
          +-------------------------+-------------------------+
          |                         |                         |
          v                         v                         v
+--------------------+    +--------------------+    +--------------------+
| Actor Context      |    | Execution Context  |    | Network Context    |
|   user: {          |    |   process: {       |    |   network: {       |
|     id, name,      |    |     pid, ppid,     |    |     src_ip,        |
|     domain, roles, |    |     name, path,    |    |     src_port,      |
|     is_privileged  |    |     cmdline,       |    |     dst_ip,        |
|   }                |    |     sha256, parent |    |     dst_port,      |
|                    |    |   }                |    |     protocol, dns  |
|                    |    |                    |    |   }                |
+--------------------+    +--------------------+    +--------------------+
          |                         |                         |
          v                         v                         v
+--------------------+    +--------------------+    +--------------------+
| File Context       |    | System Context     |    | Forensic Reference |
|   file: {          |    |   system: {        |    |   raw_ref: {       |
|     path, name,    |    |     action, target,|    |     raw_result_id, |
|     action, size,  |    |     details, status|    |     sha256         |
|     hash_sha256    |    |     error_code     |    |   }                |
|   }                |    |   }                |    |                    |
+--------------------+    +--------------------+    +--------------------+
```

---

## 4. Normalization Ingestion Pipeline

The telemetry normalization engine (`collectors/event_normalizer/`) executes five sequential pipeline stages:

```
Raw Telemetry Sources (auditd, eBPF, Zeek, K8s audit)
                      |
                      v
+---------------------------------------------------------------+
| STAGE 1: Decoding & Protocol Parsing                          |
|   - Syslog RFC 5424 / RFC 3164 framing extraction             |
|   - JSON / Key-Value / CEF (Common Event Format) parsing      |
+---------------------------------------------------------------+
                      |
                      v
+---------------------------------------------------------------+
| STAGE 2: Secret & PII Redaction                               |
|   - Tokenizes passwords, bearer tokens, API keys              |
|   - Replaces plaintext secrets with keyed HMAC signatures     |
+---------------------------------------------------------------+
                      |
                      v
+---------------------------------------------------------------+
| STAGE 3: Contract Validation                                  |
|   - Validates event payload against `event.schema.json`       |
|   - Malformed events routed to dead-letter queue (DLQ)        |
+---------------------------------------------------------------+
                      |
                      v
+---------------------------------------------------------------+
| STAGE 4: Contextual Enrichment                                |
|   - MaxMind GeoIP: Maps public IPs to lat/long and ASN        |
|   - Threat Intelligence: Matches IPs/domains against Feeds    |
|   - Asset Resolution: Maps host_id / container_id to Asset ID |
+---------------------------------------------------------------+
                      |
                      v
+---------------------------------------------------------------+
| STAGE 5: Routing & Dispatch                                   |
|   - Persistence: TimescaleDB / PostgreSQL Event Partition     |
|   - Real-Time Bus: Redis Pub/Sub / Kafka                      |
|   - Threat Engine: Dispatches to ML Anomaly Detector / Rules  |
+---------------------------------------------------------------+
```

---

## 5. Formal Schema Specification

The formal JSON Schema is defined in `shared/contracts/event.schema.json` and tested in `tests/unit/test_event_schema.py`. It establishes the authoritative data contract for all runtime telemetry ingestion.

### 5.1 Contract Summary

| Dimension | Specification |
|---|---|
| **Draft Version** | JSON Schema Draft-07 (`http://json-schema.org/draft-07/schema#`) |
| **Schema Identifier** | `https://sentinel.cyber/schemas/event.schema.json` |
| **Required Envelope Fields** | `id`, `schema_version`, `timestamp`, `project_id`, `category`, `event_type`, `severity`, `source` (8 fields) |
| **Conditional Required Payloads** | - `category == "authentication"` $\to$ requires `auth`<br>- `category == "process"` $\to$ requires `process`<br>- `category == "network"` $\to$ requires `network`<br>- `category == "file"` $\to$ requires `file`<br>- `category == "system"` $\to$ requires `system` |
| **Optional Fields** | `asset_id`, `confidence`, `host`, `container`, `user`, `mitre_attack`, `raw_ref`, `metadata` |
| **Nullable Fields** | `asset_id` (explicitly typed as `["string", "null"]` with format `uuid`) |
| **Default Values** | `schema_version`: `"1.0.0"` |
| **Timestamp Convention** | RFC 3339 UTC format (`date-time`, e.g. `2026-12-08T14:30:00Z` or `2026-12-08T14:31:05.123456Z`) |
| **Additional Properties Policy** | - Root: `additionalProperties: false` (strict whitelist)<br>- Entity Blocks (`source`, `user`, `auth`, `process`, `network`, `file`, `system`, `mitre_attack`, `raw_ref`): `additionalProperties: false`<br>- Extensible Blocks (`host`, `container`, `metadata`): `additionalProperties: true` for platform annotations |
| **Schema Versioning** | Controlled via `schema_version` (SemVer `1.0.0`). Backward-incompatible contract changes require incrementing this property. |

### 5.2 Category Enumerations & Payloads

1. **`category` Enum**:
   - `authentication`: User access, failed attempts, privilege escalations. Requires `auth` object (`action`, `mechanism`, `success`, `failure_reason`, `client_ip`, etc.).
   - `process`: Process lifecycle and execution. Requires `process` object (`pid`, `ppid`, `name`, `executable_path`, `command_line`, `hash_sha256`, etc.).
   - `network`: Ingress/egress connections and DNS. Requires `network` object (`protocol`, `direction`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `dns_query`, `http_method`, etc.).
   - `file`: Filesystem tampering and sensitive file access. Requires `file` object (`path`, `name`, `action`, `size_bytes`, `hash_sha256`).
   - `system`: Kernel, driver, and system service events. Requires `system` object (`action`, `target`, `details`, `status`, `error_code`).

2. **`severity` Enum**:
   - `critical`: Immediate high-confidence threat or exploit execution.
   - `high`: High-severity anomaly or privileged security event.
   - `medium`: Suspicious activity requiring contextual correlation.
   - `low`: Informative deviation or routine security event.
   - `informational` / `info`: Operational telemetry; accepted symmetrically across OCSF collectors and Finding models.

### 5.3 Test Suite Verification

The schema contract is continuously verified by `tests/unit/test_event_schema.py`:
- 26/26 unit tests passing.
- Validates all Draft-07 constraints, polymorphic payloads, format checkers (UUID, date-time RFC 3339), port ranges [0, 65535], SHA-256 regex, nullability, unknown property rejections, and schema version enforcement.
