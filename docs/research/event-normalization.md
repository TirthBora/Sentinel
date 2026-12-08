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

Every normalized runtime event contains an immutable base envelope combined with domain-specific entity contexts:

```
+--------------------------------------------------------------------------+
| NORMALIZED EVENT BASE ENVELOPE (`shared/contracts/event.schema.json`)     |
|   id: UUIDv4                                                             |
|   timestamp: RFC 3339 UTC timestamp (microsecond precision)              |
|   project_id: UUIDv4                                                     |
|   category: "authentication" | "process" | "network" | "file" | "system" |
|   event_type: e.g., "login_attempt", "process_spawn", "dns_query"        |
|   severity: "critical" | "high" | "medium" | "low" | "informational"     |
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

The formal JSON Schema is defined in `shared/contracts/event.schema.json` and tested in `tests/unit/test_event_schema.py`. It guarantees:
1. Strict schema validation without silent data corruption.
2. Polymorphic payload validation for `authentication`, `process`, `network`, `file`, and `system` events.
3. RFC 3339 timestamp validation and IPv4/IPv6 formatting.
4. Comprehensive field coverage matching MITRE ATT&CK Enterprise telemetry matrices.
