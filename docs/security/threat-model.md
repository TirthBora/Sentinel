# Threat model (initial)

Status: **proposed**. "Control" describes a requirement, not something already built.

## Assets
Source code under assessment, logs, findings and evidence, credentials, audit trail.

## Untrusted inputs
Scanned repositories, logs, network data, scanner output, threat intelligence feeds and all model output.

| Threat | Control | When |
|---|---|---|
| Malicious repository executes code during a scan | Isolated container, non-root, read-only source, no network, resource limits | Before first scanner |
| Prompt injection through code or logs reaches the AI analyst | Treat content as data; fixed read-only tools; no shell; human approval for actions | Before AI analyst |
| Secrets stored or logged | Redact before storage; log redaction | Sprint 0 basics |
| Unauthenticated access | Bind to localhost; no deployment until authentication exists | Sprint 0 |
| Cross-project data access | Project scoping in services and database constraints | Sprint 0 model; enforced with auth |
| Stored XSS from findings or evidence | Render as text; no raw HTML | Sprint 0 web |
| SQL injection | Parameterized queries through the ORM | Sprint 0 |
| SSRF through user-supplied URLs | Server does not fetch them | Sprint 0 |
| Secret committed to this public repository | Ignore rules, review, secret scanning in CI | Sprint 0 |
| Poisoned training data or feeds | Record provenance and hashes; evaluate before use | Before ML |
| Unsupported AI recommendation | Cite evidence; unverified until checked | Before AI analyst |
| Untraceable changes | Audit trail of state changes | Before multi-user use |
