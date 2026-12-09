# Threat model (initial)

Controls are detailed in the [security architecture](SECURITY_ARCHITECTURE.md).

Status: **proposed**. "Control" describes a requirement, not something already built.

## Assets
Source code under assessment, logs, findings and evidence, credentials, audit trail.

## Untrusted inputs
Scanned repositories, logs, network data, scanner output, threat intelligence feeds and all model output.

| Threat | Control | When |
|---|---|---|
| Malicious repository executes code during a scan | Isolated container, non-root, read-only source, no network, resource limits | Before first scanner |
| Prompt injection through code or logs reaches the AI analyst | Treat content as data; fixed read-only tools; no shell; human approval for actions | Before AI analyst |
| Secrets stored or logged | Redact before storage; keyed pseudonyms; log redaction; detectors can miss values | Sprint 1 |
| Unauthenticated access | API keys on all data routes ([ADR 0004](../decisions/0004-authentication.md)); bind to localhost | Sprint 1 |
| Cross-project data access (IDOR) | Project in every path and query; 404 for inaccessible projects; composite foreign keys; negative tests on every route | Sprint 1 |
| Stolen API key | Hashed at rest, scoped, revocable, expiry, never in browser code | Sprint 1 |
| Evidence or ingestion exhausts memory or disk | Body, field and page limits; 10 inline evidence records; rate limits. Retention is not yet decided | Sprint 1 |
| Alert flooding | Stable fingerprints; occurrence counting | Sprint 1 |
| Pseudonym key or database disclosure enables guessing | Keys outside the database; HMAC; rotation ([ADR 0005](../decisions/0005-pseudonymization.md)) | Sprint 1 |
| Stored XSS from findings or evidence | Render as text; no raw HTML | Sprint 0 web |
| SQL injection | Parameterized queries through the ORM | Sprint 0 |
| SSRF through user-supplied URLs | Server does not fetch them | Sprint 0 |
| Secret committed to this public repository | Ignore rules, review, secret scanning in CI | Sprint 0 |
| Poisoned training data or feeds | Record provenance and hashes; evaluate before use | Before ML |
| Unsupported AI recommendation | Cite evidence; unverified until checked | Before AI analyst |
| Untraceable changes | Audit trail of state changes | Before multi-user use |
