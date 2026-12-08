# Security Scanner Integrations & Execution Isolation Architecture

**Author:** Gemini Research & Security Validation Agent  
**Status:** Complete / Approved for Engineering Implementation  
**Target Module:** `backend/code_security/`  

---

## 1. Executive Summary & Scanner Landscape

Sentinel's Pre-Deployment Security engine requires automated execution of specialized static analyzers, secret detectors, software composition analyzers (SCA), and infrastructure-as-code (IaC) scanners.

To preserve architectural integrity and legal compliance, Sentinel must rigorously evaluate:
1. **Open source licenses and commercial distribution boundaries**.
2. **Containerized execution isolation to prevent arbitrary code execution from untrusted repositories**.
3. **Output format interoperability (SARIF vs. native JSON)**.
4. **Deterministic normalization into Sentinel's unified Finding schema**.

---

## 2. Scanner Evaluation & License Matrix

| Scanner | Primary Capability | Upstream Repository & License | License Classification | Sentinel Integration Pattern | Commercial / Distribution Risk |
|---|---|---|---|---|---|
| **Semgrep** | SAST & Pattern Matching | [semgrep/semgrep](https://github.com/semgrep/semgrep/blob/develop/LICENSE.txt) — **LGPL-2.1** (CLI core); Proprietary (Pro engine & Registry) | Copyleft (weak) / Commercial split | CLI execution via isolated sub-process or container. **Strict boundary**: Sentinel does not statically link or import Semgrep as a Python module. | **Medium**. Semgrep CE rules are LGPL-2.1 / Commons Clause. Pro rules require paid API keys. Sentinel will execute default OSS community rulesets (`p/ci`, `p/security-audit`). |
| **Gitleaks** | Secret & Credential Detection | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks/blob/master/LICENSE) — **MIT License** | Highly Permissive | Standalone Go binary executed in container or sub-process; outputs JSON. | **Zero**. Free for commercial and open-source embedding. Regex-based pattern matching with entropy calculation. |
| **OSV-Scanner** | SCA & Dependency Vulnerabilities | [google/osv-scanner](https://github.com/google/osv-scanner/blob/main/LICENSE) — **Apache License 2.0** | Permissive with Patent Grant | Standalone Go CLI or REST API query to Google OSV database (`https://api.osv.dev/v1/query`). | **Low**. Apache 2.0 allows embedding and redistribution. Upstream API has rate limits for offline/air-gapped scanning; can use local database export. |
| **Trivy** | Container, Filesystem, IaC Security | [aquasecurity/trivy](https://github.com/aquasecurity/trivy/blob/main/LICENSE) — **Apache License 2.0** | Permissive with Patent Grant | Standalone Go CLI executing container image, filesystem, and IaC scans; outputs SARIF or JSON. | **Low**. Completely open-source under Apache 2.0 (Aqua Security). Requires local vulnerability DB download (~50MB) on first run. |
| **Bandit** | Python AST Security Scanner | [PyCQA/bandit](https://github.com/PyCQA/bandit/blob/main/LICENSE) — **Apache License 2.0** | Permissive with Patent Grant | Python CLI / library invoked in isolated worker container; outputs JSON / SARIF. | **Low**. PyCQA official project. Fast AST inspection for Python-specific vulnerabilities (SQLi, deserialization, weak crypto). |

---

## 3. Threat Model of Scanning Untrusted Code

Running security scanners directly on untrusted repositories is an acute security hazard. Modern build systems and repositories can execute arbitrary code during checkout or analysis via:
1. **Build Hook Hijacking**: `.git/hooks/`, `setup.py`, `package.json` (`preinstall`, `postinstall`), `Makefile`, or CMake scripts triggered automatically by scanners that attempt dependency resolution.
2. **Parser Vulnerabilities**: Buffer overflows or memory corruption in parser libraries (e.g., C/C++ AST parsers, regex ReDoS in secret scanning).
3. **Environment & Credential Theft**: Untrusted code or malicious scanner plugins accessing host environment variables (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, database credentials).
4. **Host Filesystem Tampering**: Malicious symlinks (`../../etc/shadow`) aimed at tricking scanners into leaking arbitrary host files.

---

## 4. Execution Isolation & Sandboxing Architecture

To mitigate all threats above, Sentinel mandates a **Three-Tier Isolation Model**:

```
+------------------------------------------------------------------------+
| Sentinel Host / Backend Service (FastAPI / Celery Worker)              |
|   - Holds database credentials, API keys, and queue state               |
+------------------------------------------------------------------------+
                                  |
                        Docker / Podman Socket
                                  |
                                  v
+------------------------------------------------------------------------+
| Isolated Scanning Container (Ephemeral)                                |
|   Flags:                                                               |
|   --network none                  (No outbound/inbound network)        |
|   --read-only                     (Root filesystem mounted read-only)  |
|   --security-opt=no-new-privileges:true (Prevent privilege escalation) |
|   --cap-drop=ALL                  (Drop all Linux capabilities)        |
|   --user 10001:10001              (Non-root unprivileged execution)    |
|   --pids-limit 128                (Prevent fork bombs)                 |
|   --memory 1536m --cpus 1.5       (Prevent CPU/memory DoS)             |
|   --volume /tmp/scans/{id}:/src:ro (Source mounted strictly read-only) |
|   --tmpfs /tmp:rw,noexec,nosuid   (Ephemeral scratchpad for cache)     |
+------------------------------------------------------------------------+
                                  |
                        Standard Out (JSON / SARIF)
                                  |
                                  v
+------------------------------------------------------------------------+
| Sentinel Parser & Redaction Pipeline                                   |
|   - Ingests raw JSON/SARIF stream                                      |
|   - Redacts detected secret values with keyed HMAC                     |
|   - Normalizes into unified Finding and Evidence schema               |
+------------------------------------------------------------------------+
```

### Untrusted Code Scanning Policy & Fallback Boundaries
1. **Mandatory Container Isolation for Untrusted Code**: Sentinel strictly mandates containerized sandboxing (`--network none`, `--read-only`, non-root, dropped capabilities) for any untrusted or external source repository.
2. **Refusal without Isolation**: If Docker/Podman or rootless OCI sandboxing is unavailable, Sentinel **refuses** to scan untrusted repositories rather than degrading to an unconfined host execution.
3. **Restricted Local Development Fallback**: For pre-approved, locally authored code on developer workstations where Docker is absent:
   - **Subprocess Isolation**: Use Python `subprocess.Popen` with explicit sandboxing:
     - Linux: `unshare` or `bubblewrap` (bwrap) with filesystem namespaces and dropped network.
     - Windows: Restricted Token (`CreateRestrictedToken`) with Job Object memory and CPU limits (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
   - **Strict Timeouts**: Every scanner execution is wrapped with an immutable timeout (default: 300 seconds; killed with `SIGKILL` on expiration).
   - **Environment Sanitization**: Clean environment dictionary (`env={}`) passing only required minimal paths (`PATH=/usr/bin`, `TMPDIR=/tmp`). Never inherit parent process environment variables.

---

## 5. Standard Formats & Normalization Pipeline

### 5.1 The SARIF Standard
Sentinel adopts **OASIS SARIF v2.1.0** ([OASIS SARIF Specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)) as the universal ingestion format for static analysis:
- **Semgrep**: Supports native SARIF via `--sarif --output report.sarif`.
- **Trivy**: Supports native SARIF via `--format sarif --output report.sarif`.
- **Bandit**: Supports native SARIF via `bandit -f custom --formatter bandit_sarif_formatter.formatter:SarifFormatter` or native JSON conversion.

### 5.2 Mapping Matrix to Sentinel Finding Schema

| Sentinel Finding Field | Semgrep Mapping (JSON / SARIF) | Gitleaks Mapping (JSON) | OSV-Scanner Mapping (JSON) | Trivy Mapping (SARIF / JSON) |
|---|---|---|---|---|
| `category` | `sast` | `secret` | `sca` | `iac` or `sca` |
| `rule_id` | `check_id` / `rule.id` | `RuleID` | `vulns[].id` | `RuleID` / `VulnerabilityID` |
| `title` | `extra.message` / `rule.name` | `Description` | `vulns[].summary` | `Title` / `Description` |
| `severity` | `extra.severity` (`ERROR` $\to$ `high`, `WARNING` $\to$ `medium`, `INFO` $\to$ `low`) | Always `high` or `critical` | Derived from CVSS score | `Severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) |
| `cwe_ids` | `extra.metadata.cwe` | `["CWE-798"]` (Hard-coded credentials) | `vulns[].database_specific.cwe_ids` | `Vulnerability.CweIDs` |
| `cve_id` | `extra.metadata.cve` | `null` | `vulns[].aliases` (matches `CVE-*`) | `Vulnerability.VulnerabilityID` |
| `evidence.locator` | `{"path": path, "start_line": start.line, "end_line": end.line}` | `{"path": File, "start_line": StartLine, "end_line": EndLine}` | `{"path": source.path, "package": package.name, "version": package.version}` | `{"path": Target, "start_line": ..., "end_line": ...}` |
| `fingerprint` | $\text{SHA256}(\text{tool} \parallel \text{rule\_id} \parallel \text{path} \parallel \text{code\_snippet})$ | $\text{SHA256}(\text{tool} \parallel \text{rule\_id} \parallel \text{path} \parallel \text{hmac(Secret)})$ | $\text{SHA256}(\text{package} \parallel \text{version} \parallel \text{vuln\_id})$ | $\text{SHA256}(\text{target} \parallel \text{rule\_id} \parallel \text{resource\_id})$ |

---

## 6. Implementation Roadmap for Sprint 0 and Sprint 1

1. **Sprint 0 Deliverables**:
   - Schema validation for finding adapters.
   - Mock scanner outputs verifying the mapping logic.
   - Pydantic models for raw scanner payload ingestion.
2. **Sprint 1 Deliverables**:
   - `DockerScannerRunner` implementation with security flags.
   - Semgrep and Bandit runners with SARIF parsing.
   - Keyed HMAC secret redaction pipeline.
