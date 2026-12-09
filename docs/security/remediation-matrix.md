# Security Remediation Verification Matrix: Sprint 0 (G4)

**Reviewer:** Gemini Research & Security Validation Agent  
**Target Review Artifacts:** Commit `b95de94` on `feature/foundation-docs`  
**Referenced Decisions:** `docs/decisions/0004-authentication.md`, `docs/decisions/0005-pseudonymization.md`  
**Referenced Specifications:** `docs/architecture/finding-model.md`, `docs/api/v1.md`, `docs/security/threat-model.md`  
**Date:** 2026-12-08  
**Overall Verdict:** **PASSED (6/6 Remediations Verified & Approved)**

---

## 1. Executive Summary

This document presents the independent security and architectural verification (G4) of the Sprint 0 foundational contracts following Claude Pro's C1 remediation commit (`b95de94`). 

Each of the six critical vulnerabilities and architectural defects identified during Gemini's G1 review (`docs/security/finding-model-review.md`) has been evaluated against concrete implementation criteria:
1. Vulnerability Taxonomies (CWE, CVE, MITRE ATT&CK)
2. Deterministic Runtime Fingerprinting & State Tracking
3. Evidence Pagination & Bounded Resource Limits (DoS prevention)
4. Keyed Pseudonymization & Redaction (HMAC-SHA256)
5. Native Tool Severity Preservation & Continuous Risk Scoring
6. Project Scoping & Tenant Isolation (IDOR elimination)

All six remediations meet or exceed Sentinel's defensive security standards.

---

## 2. Remediation Verification Matrix

| ID | Defect / G1 Finding | Remediation Criteria | Implementation Artifacts in C1 | Test / Verification Vector | Verdict |
|---|---|---|---|---|---|
| **R1** | **Missing Vulnerability Taxonomy**<br>Precluded cross-domain correlation between static vulnerabilities and runtime exploits. | - Support `cwe_ids`, `cve_id`, `rule_id`, `mitre_attack`<br>- Appropriate optionality and validation<br>- Explicit regex format constraints | `docs/architecture/finding-model.md:22-26`<br>`docs/api/v1.md:38-39` | Verified presence of `cwe_ids` (`^CWE-[1-9][0-9]{0,6}$`), `cve_id` (`^CVE-[0-9]{4}-[0-9]{4,}$`), `rule_id`, `mitre_attack` (`^(TA[0-9]{4}\|T[0-9]{4}(\.[0-9]{3})?)$`). API filter support added. | **PASS** |
| **R2** | **Runtime Fingerprint Instability**<br>Dynamic fields (PID, ephemeral port, timestamp) cause alert flooding or collapse. | - SHA-256 over canonical JSON array<br>- Include `project_id`, `tool`, `category`, `entity_type`, `entity_id`, `signature_id`<br>- Explicit entity normalization rules<br>- Rejection of empty/missing identity fields<br>- Tracking counters (`occurrence_count`, `first_detected_at`, `last_detected_at`) | `docs/architecture/finding-model.md:77-133` | Canonical JSON array serialization prevents delimiter collision: `["sentinel-fingerprint", 1, ...]`. Dynamic fields explicitly barred. State transitions defined for repeat detections. | **PASS** |
| **R3** | **Unbounded Evidence / DoS**<br>`GET /findings/{id}` embedded unbounded `evidence` array, risking memory exhaustion. | - Bound inline evidence in detail view to max 10 (`recent_evidence`)<br>- Implement dedicated paginated sub-resource `GET .../evidence`<br>- Enforce explicit bounds: `limit` (1-200), `offset` (0-1,000,000)<br>- Reject invalid bounds with 422 | `docs/architecture/finding-model.md:36, 145`<br>`docs/api/v1.md:32, 45-46, 52-54` | `FindingDetail` capped at 10 items. Paginated sub-resource added. Range validation rejects with 422 rather than silent clamping. | **PASS** |
| **R4** | **Inadequate Redaction & Cryptographic Integrity**<br>Blind string replacement destroys correlation; unkeyed hashes allow dictionary guessing. | - Keyed HMAC-SHA256 construction<br>- Protected server-side key with versioning and rotation<br>- Format: `REDACTED:<version>:<kind>:<hmac>`<br>- Zero plaintext secrets stored or logged | `docs/decisions/0005-pseudonymization.md`<br>`docs/architecture/finding-model.md:109, 155` | Verified HMAC construction over UTF-8 JSON message: `["sentinel-pseudonym", 1, project_id, kind, value]`. Keys held in env only (`SENTINEL_PSEUDONYM_KEYS`). Separate key for secret fingerprints prevents mass deduplication upon rotation. | **PASS** |
| **R5** | **Loss of Native Scanner Severity**<br>Down-sampling all scanners into 5 categorical buckets discarded fine-grained risk data. | - Preserve `raw_severity` alongside normalized `severity`<br>- Continuous `risk_score` (0.0 to 100.0)<br>- Documented calculation formula and versioning<br>- Explicit caveat against confusing with probability | `docs/architecture/finding-model.md:27, 30-31, 62-75` | `raw_severity` retained unchanged. `risk_score` formula codified: `base(severity) * (0.5 + 0.5 * confidence)`. Versioned via `risk_model_version`. Clearly documented as heuristic ranking, not probability. | **PASS** |
| **R6** | **Inadequate Project/Tenant Ownership (IDOR)**<br>Single-item finding endpoints lacked project scoping, risking cross-tenant data leaks. | - Bind all resource routes to `/projects/{project_id}/...`<br>- Server-side tenant authorization middleware<br>- Return 404 for non-existent and unauthorized projects alike<br>- Composite DB foreign keys `(project_id, id)` | `docs/api/v1.md:7-18, 26-34`<br>`docs/architecture/finding-model.md:153-154`<br>`docs/decisions/0004-authentication.md` | All routes hierarchical. Identification without project rejected. Prohibits global lookup. Composite foreign keys enforce tenant isolation in database layer. Anti-enumeration 404 behavior specified. | **PASS** |

---

## 3. Deep-Dive Security Evaluation

### 3.1 Taxonomy Validation (R1)
The inclusion of standard taxonomies enables bidirectional cross-domain intelligence:
- Source code SAST findings flag `cwe_ids: ["CWE-89"]`.
- Runtime WAF / eBPF events flag `mitre_attack: ["T1190"]` and `cwe_ids: ["CWE-89"]`.
- The correlation engine can link a code vulnerability directly to active runtime exploitation without fragile heuristic string matching.
- **Validation**: Regex patterns strictly disallow arbitrary malformed strings (e.g. `CWE-0`, `CVE-INVALID`).

### 3.2 Fingerprint Determinism (R2)
The canonical JSON array representation:
```json
["sentinel-fingerprint", 1, "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d", "semgrep", "sast", "file", "src/auth.py", "python.lang.security.audit.sqli:sha256(snippet):1"]
```
Guarantees:
1. **Unambiguous Serialization**: Prevents delimiter-injection vulnerabilities common in string concatenation (`"a:b" + "c"` vs `"a" + "b:c"`).
2. **Dynamic Boundary Exclusion**: Ephemeral attributes (PIDs, timestamps, ports) are strictly rejected.
3. **State Management**: Duplicate detections increment `occurrence_count` and update temporal brackets (`first_detected_at`, `last_detected_at`) while keeping resolved findings audit-traceable.

### 3.3 Evidence Pagination & Memory Safety (R3)
- `GET /projects/{project_id}/findings/{finding_id}` embedding at most 10 recent records (`recent_evidence`) prevents memory spikes when findings accumulate thousands of execution hits.
- The sub-resource `GET /projects/{project_id}/findings/{finding_id}/evidence?limit=50&offset=0` provides predictable database memory consumption:
  - `limit` range: $[1, 200]$
  - `offset` range: $[0, 1000000]$
  - Out-of-bounds requests return HTTP 422, guaranteeing deterministic client behavior.

### 3.4 Keyed Pseudonymization & Project Scoping (R4)
Claude introduced an important architectural refinement to G1's proposal:
- G1 originally proposed global correlation of secrets across all repositories and projects.
- Claude's ADR 0005 scopes secret pseudonyms to `project_id`:
  $$\text{HMAC-SHA256}(K, \text{["sentinel-pseudonym", 1, project\_id, kind, value]})$$
- **Gemini Architectural Assessment**: **Approved**. Binding pseudonyms to `project_id` prevents cross-tenant information leakage (an attacker cannot submit guessed tokens in Project A to determine if Tenant B possesses the identical secret). Cross-repository correlation within the *same* project remains fully supported.

### 3.5 Severity & Continuous Risk Scoring (R5)
- Preserving `raw_severity` ensures raw scanner outputs (e.g. Trivy CVSS strings, Semgrep `ERROR`, Bandit `HIGH`) are available for audit and fine-tuning.
- Codifying `risk_score` as a continuous float $[0.0, 100.0]$ with `risk_model_version` prevents reliance on lossy 5-level categorical bins while transparently acknowledging that the score is a prioritization heuristic rather than a calibrated probability.

### 3.6 Tenant Isolation & IDOR Elimination (R6)
- The URL structure `/projects/{project_id}/findings/{finding_id}` binds resource resolution to parent ownership.
- The authorization policy guarantees that requesting a finding outside of the authorized tenant's projects yields HTTP 404 rather than HTTP 403, preventing project identifier enumeration.
- Database composite foreign keys `(project_id, id)` ensure that even a bug in application SQL cannot link evidence from Project A to a finding in Project B.

---

## 4. Conclusion & Sign-Off for Sprint 1 Development

All six mandatory security remediations (R1–R6) are fully verified and approved.
The foundation contracts in `feature/foundation-docs` (`b95de94`) and `docs/security-research` (`bcf7d83`) are reconciled, tested, and ready for integration into `develop`.

Sprint 1 development (Claude C2 Backend & Gemini G5 Security Regression Tests) may proceed.
