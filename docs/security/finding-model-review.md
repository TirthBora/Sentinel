# Independent Security & Architecture Review: Finding Model and API v1 Contract

**Reviewer:** Gemini Research & Security Validation Agent  
**Target Artifacts:** `docs/architecture/finding-model.md`, `docs/api/v1.md`, `docs/decisions/0002-finding-and-evidence-model.md`, `docs/security/threat-model.md`  
**Target PR:** PR 1 (`feature/foundation-docs`)  
**Status:** Complete — Recommended Changes Required  

---

## Executive Summary

The proposed architecture establishes a clean, modular foundation for Sprint 0. Decoupling raw scanner output, evidence records, and normalized findings via append-only, redacted evidence structures (`raw_results (1) <-- (n) evidence (n) <--> (n) findings (n) --> (0..1) asset`) is sound and adheres to defensive security principles.

However, an independent security and architectural evaluation reveals **several critical gaps** that must be addressed before the schema is codified into database migrations and API implementations in Sprint 0 / PR 2:
1. **Omission of Industry Taxonomy Identifiers (CWE, CVE, MITRE ATT&CK)**: Precludes cross-domain correlation between static code vulnerabilities and runtime exploits.
2. **Fingerprint Definition Deficit for Runtime Findings**: Current fingerprinting logic works only for static code; applying it to runtime events without temporal/entity boundaries will lead to catastrophic alert flooding or improper aggregation.
3. **Denial of Service / Memory Exhaustion via Unpaginated Evidence in Finding Details**: `FindingDetail` embeds an unbounded `evidence` array.
4. **Forensic Integrity vs. Ingestion Redaction**: Ingestion-time redaction without structured cryptographic tokenization destroys forensics and breaks cross-event correlation.
5. **Loss of Native Tool Severity & Quantitative Scoring**: Lack of raw severity and numeric score limits risk tuning.
6. **API IDOR Vulnerability Surface in Project Scoping**: Single-item endpoints lack project boundary enforcement.

---

## Detailed Findings and Proposed Fixes

### Finding 1: Lack of Standard Vulnerability Taxonomies (CWE, CVE, MITRE ATT&CK)
- **Severity:** HIGH
- **Location:** `docs/architecture/finding-model.md:82`, `Finding` table
- **Category:** Architecture / Security Intelligence
- **Defect:** Section "Open questions for review" asks *"Are CWE, CVE and rule identifiers needed as first-class fields now?"*. They are omitted from the primary `Finding` table.
- **Security Consequence:** 
  The primary objective of Sentinel is connecting code vulnerabilities with actual runtime security observations. Without standardized vulnerability classifiers:
  - A SAST finding (e.g. SQL Injection) cannot be correlated with a runtime WAF/log event (e.g. SQL injection probe against `/api/login`).
  - Threat intelligence enrichment (EPSS, CISA KEV, MITRE ATT&CK mapping) cannot function deterministically.
  - Adding these fields later requires expensive database schema migrations on high-volume tables.
- **Proposed Fix:**
  Add the following first-class fields to the `Finding` schema:
  ```yaml
  cwe_ids: list[str]       # e.g., ["CWE-89"]
  cve_id: str | null        # e.g., "CVE-2023-38606" (primarily for SCA/OSV)
  rule_id: str             # e.g., "python.lang.security.audit.sqli"
  mitre_attack: list[str]  # e.g., ["T1190", "TA0001"] (for runtime events)
  ```

---

### Finding 2: Inadequate Fingerprint Specification for Runtime Findings
- **Severity:** HIGH
- **Location:** `docs/architecture/finding-model.md:46-49`
- **Category:** Correctness / Deduplication Logic
- **Defect:** 
  The specification states: *"A SHA-256 over stable identity fields chosen per category (for code: tool, rule, path and a normalized snippet; not the line number). A repeat detection attaches new evidence to the existing finding instead of creating a duplicate."*
  No definition is provided for runtime categories (`auth_anomaly`, `behaviour_anomaly`, `network`, `log`).
- **Failure Scenario:**
  - If runtime fingerprints include dynamic fields (timestamp, ephemeral port, process PID, session ID), repeat attacks create millions of duplicate findings, causing alert fatigue and database exhaustion.
  - If runtime fingerprints exclude the target entity (host/user/asset), attacks across different servers collapse into a single finding, hiding lateral movement.
- **Proposed Fix:**
  Explicitly formalize fingerprint formulas for both domains in `docs/architecture/finding-model.md`:
  - **Code Finding Fingerprint:**
    $$\text{SHA256}(\text{project\_id} \parallel \text{source.tool} \parallel \text{rule\_id} \parallel \text{normalized\_relative\_path} \parallel \text{structural\_ast\_token})$$
  - **Runtime Finding Fingerprint:**
    $$\text{SHA256}(\text{project\_id} \parallel \text{source.tool} \parallel \text{category} \parallel \text{entity\_type} \parallel \text{entity\_id} \parallel \text{rule\_or\_signature\_id})$$
  - Add tracking counters to `Finding`:
    - `occurrence_count: int` (default 1, incremented on repeat match)
    - `first_detected_at: timestamp`
    - `last_detected_at: timestamp`

---

### Finding 3: Denial of Service / Memory Exhaustion via Unbounded Evidence Embedding
- **Severity:** HIGH
- **Location:** `docs/api/v1.md:34`
- **Category:** API Security / Availability
- **Defect:** 
  `GET /findings/{id}` returns `FindingDetail`, defined as: *"Finding plus evidence, a list of Evidence records"*.
- **Failure Scenario:**
  In high-throughput environments (e.g., continuous log or network monitoring, or a recurring daily scan of a large monorepo), an open finding can accumulate thousands of linked evidence records over its lifetime. Calling `GET /findings/{id}` will trigger massive database reads, serialization overhead, JSON payload bloat (>50MB), and browser crashes in the Next.js frontend.
- **Proposed Fix:**
  1. Restrict inline evidence in `FindingDetail` to the most recent 10 records (`recent_evidence: list[Evidence]`).
  2. Introduce a dedicated paginated sub-resource endpoint in `docs/api/v1.md`:
     ```
     GET /findings/{id}/evidence?limit=50&offset=0
     ```

---

### Finding 4: Reversible Forensics vs. Ingestion-Time Redaction
- **Severity:** MEDIUM
- **Location:** `docs/architecture/finding-model.md:71-73`, `docs/decisions/0002-finding-and-evidence-model.md:18`
- **Category:** Forensics / Cryptographic Integrity
- **Defect:**
  *"Raw results are append-only. They are redacted before storage, so they are not byte-identical to tool output... Redaction limits forensic fidelity."*
- **Security Consequence:**
  If a regex blindly replaces secrets with a static string (e.g. `[REDACTED]`), analysts cannot determine whether two occurrences across different repositories or logs involve the **same** compromised credential (e.g. same AWS secret key leaked in multiple microservices).
- **Proposed Fix:**
  Specify a keyed Pseudonymous Hash Redaction standard:
  - Secrets must be replaced with a keyed HMAC or salted token: `REDACTED:sha256(secret + project_salt)[:12]`.
  - This guarantees:
    1. The raw secret is never stored in plaintext or recoverable.
    2. Exact-match correlation remains possible across projects, repositories, and logs.
    3. The hash of the raw record remains verifiable against an ingest checksum.

---

### Finding 5: Missing Raw Tool Severity and Quantitative Risk Score
- **Severity:** MEDIUM
- **Location:** `docs/architecture/finding-model.md:21, 83`
- **Category:** Data Model / Extensibility
- **Defect:**
  Open question 83 asks: *"Does severity need the tool's original value stored beside the normalized one?"*. Currently, only normalized `severity: enum(critical, high, medium, low, info)` is retained.
- **Security Consequence:**
  Scanners use fundamentally different severity conventions (Semgrep uses `ERROR`/`WARNING`/`INFO`; Bandit uses `HIGH`/`MEDIUM`/`LOW`; Trivy uses CVSS v3.1 base score 0.0–10.0; ML anomaly detectors produce anomaly probability $p \in [0.0, 1.0]$). Mapping all of these lossy-compressed to five categorical buckets prevents fine-grained triage, ML training calibration, and verification of scanner mapping logic.
- **Proposed Fix:**
  Add to `Finding`:
  ```yaml
  raw_severity: str           # Original value from scanner (e.g. "ERROR", "CVSS:3.1/AV:N/...")
  risk_score: float | null    # Normalized 0.0 - 100.0 continuous risk score
  ```

---

### Finding 6: Missing Project Scoping on Single-Item Endpoints (IDOR Prevention)
- **Severity:** MEDIUM
- **Location:** `docs/api/v1.md:18`
- **Category:** API Security / Multi-Tenancy
- **Defect:**
  The endpoint for finding retrieval is defined as `GET /findings/{id}`. `project_id` is required on the collection endpoint `GET /findings?project_id=...`, but absent from the resource endpoint.
- **Security Consequence:**
  When authentication and multi-tenancy are introduced in Sprint 1, global lookup by UUID without mandatory project verification introduces Insecure Direct Object Reference (IDOR) risks or requires redundant cross-tenant database joins on every query.
- **Proposed Fix:**
  Bind resource retrieval to project hierarchy:
  ```
  GET /projects/{project_id}/findings/{id}
  ```
  Or document in `docs/api/v1.md` that the authorization layer must validate tenant ownership of the parent project before resolving `finding_id`.

---

### Finding 7: Asset Representation in Sprint 0
- **Severity:** LOW / Architectural Clarification
- **Location:** `docs/architecture/finding-model.md:81`
- **Category:** Data Modeling
- **Analysis of Open Question:** *"Is an assets table needed in Sprint 0, or only the nullable asset_id?"*
- **Recommendation:**
  Do **not** build a complex `assets` table in Sprint 0. Keep `asset_id: UUID | null` in the relational schema, but add an inline `asset_context: dict[str, Any]` (JSONB in PostgreSQL) to `Finding`.
  - For Code Findings: `{"type": "repo", "url": "https://github.com/...", "ref": "refs/heads/main", "commit": "5085d34"}`
  - For Runtime Findings: `{"type": "host", "hostname": "prod-api-01", "ip": "10.0.1.15", "container_id": "c7a8b9e0f"}`
  This provides immediate operational context without imposing premature schema constraints on asset inventory.

---

## Verdict and Recommended Action for Claude CLI (PR 1 / PR 2)

| Review Target | Verdict | Action Required |
|---|---|---|
| Architecture Concept (`docs/architecture/overview.md`) | **APPROVED** | Solid separation of concerns. |
| Finding Model (`docs/architecture/finding-model.md`) | **CONDITIONAL APPROVAL** | Incorporate taxonomy fields (`cwe_ids`, `cve_id`, `rule_id`, `mitre_attack`), runtime fingerprint definition, occurrence counters, and `asset_context`. |
| API Contract (`docs/api/v1.md`) | **CONDITIONAL APPROVAL** | Paginate evidence retrieval, document project-level IDOR controls, and document rate limits. |
| Threat Model (`docs/security/threat-model.md`) | **APPROVED** | Accurately identifies core threat vectors (untrusted scanning, prompt injection, data exfiltration). |

These modifications require no external dependencies and can be incorporated cleanly into PR 1 documentation and the upcoming PR 2 Pydantic schemas.
