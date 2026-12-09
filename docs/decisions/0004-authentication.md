# 0004: API keys scoped to a tenant or a project

Status: **proposed**, needs human approval. Date: 2026-12-08.

## Context
Findings and evidence describe weaknesses, so no data route may be open. Sprint 1 has no user
accounts, browser login or identity provider.

## Decision
- A **tenant** owns projects. An **API key** belongs to one tenant and may be restricted to one
  project. Scopes: `read`, `write`, `ingest`.
- A tenant key reaches every project of its tenant and may create projects. A project key reaches
  only its project.
- Format `snt_<key id>_<secret>`; the secret is 32 random bytes. The database stores the key id and
  SHA-256 of the secret, compared in constant time. A fast hash is adequate only because the secret
  is random with high entropy; this must not be reused for passwords.
- Keys are created and revoked with a command line tool run by an operator, and shown once. There
  is no key management route. Keys can carry an expiry. Creation and revocation are audited.
- Authorization is one server-side dependency that resolves the project for the caller before any
  handler runs.

## Browser access
An API key must not be shipped in browser code (`NEXT_PUBLIC_*`). The web app calls the API from
its server side with a key held in a server-only variable. Until the web app authenticates its own
users, anyone who can reach it acts with that key, so it stays bound to `127.0.0.1`.

## Alternatives
User accounts with sessions or OIDC: needed later, too large for this sprint.
One global key: rejected because it gives no isolation.

## Consequences
No per-person attribution; the audit trail records keys. Deployment beyond one machine also needs
TLS and a shared rate limit store.
