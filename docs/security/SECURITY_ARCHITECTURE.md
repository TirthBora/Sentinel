# Security architecture

Status: **proposed**, awaiting Gemini's independent review. **No control here is implemented.**
Threats are listed in the [threat model](threat-model.md); rules people and agents follow are in
[security policies](SECURITY_POLICIES.md).

## Identity and access

| Topic | Design |
|---|---|
| Isolation | Tenant owns projects. Project id in every data path and query; composite foreign keys |
| API keys | `snt_<key id>_<secret>`, 32 random bytes, SHA-256 of the secret stored, constant-time compare ([ADR 0004](../decisions/0004-authentication.md)) |
| Scopes | `read`, `write`, `ingest`. Collectors get `ingest` only, bound to one project |
| Rotation | Create the new key, switch the client, revoke the old. Recommended yearly and on suspicion; expiry supported |
| Revocation | Immediate; checked on every request, no cache |
| Authorization | One server dependency; a route-table test fails if a data route lacks it; 404 for inaccessible projects |
| Rate limits | Per key on ingestion (60 per minute default); per client address on failed authentication; in memory for one process, shared store before a second |
| Audit | Append-only: key creation and revocation, finding updates, scan requests, incident changes, analyst queries. No secrets or bodies |

User accounts, sessions and per-person attribution are needed before any multi-user or remote
deployment and are not designed yet.

## Data protection

| Topic | Design |
|---|---|
| Pseudonyms and key rotation | Project-scoped HMAC-SHA256 ([ADR 0005](../decisions/0005-pseudonymization.md)) |
| Fingerprints | [Finding model v1](../architecture/finding-model.md#fingerprint-version-1) with [test vectors](../../shared/contracts/fingerprint-vectors.json) |
| Redaction | Before storage, logging, job payloads and model calls. Detectors can miss secrets |
| Secrets | From environment or a secret store; never in the database, repository, logs or images |
| Evidence retention | Undecided; see [policies](SECURITY_POLICIES.md#retention) |
| Transport | Localhost only until TLS is in front of API and web |
| At rest | Rely on disk or database encryption provided by the host; state this to operators |

## Input handling

Size limits while reading; strict schemas that reject unknown fields; bounded pages; parameterized
queries; paths normalized then checked; the server never fetches user-supplied URLs; output encoded
by the framework and never rendered as HTML.

## Scanner isolation

Each scan runs in a new container: `--network none`, `--read-only`, `--cap-drop=ALL`,
`no-new-privileges`, non-root user, memory, CPU and process limits, 300 s default timeout, source
mounted read-only, `noexec` scratch space, empty environment, output size capped. Rules and
vulnerability databases are fetched by a separate trusted step and mounted read-only, because the
scan container has no network. No build, install or dependency resolution on scanned code. Symlinks
leaving the source tree are removed before mounting. **Without a working container runtime Sentinel
refuses to scan.**

The worker's access to the container runtime is equivalent to host control: it runs apart from the
API, takes no free-form arguments, and uses rootless mode where available.

Fetching a repository happens outside the scan container with a read-only credential, hooks and
submodules disabled, and an operator-approved list of sources.

## Container security

Images pinned by digest, minimal base, non-root, no secrets baked in, scanned in CI. Compose
publishes ports on 127.0.0.1 only.

## AI analyst

- Content from code, logs and feeds is delimited data; instructions inside it are ignored by design:
  the model has no tool that can act.
- Tools are a fixed, read-only list calling services with the **caller's** project context. No
  shell, filesystem, network fetch, raw SQL or write tools.
- Only redacted data is sent, and only if the operator configured a provider.
- Output is untrusted text: no HTML, no automatic links or actions.
- Limits on tool calls, tokens and time per query; queries and tools used are audited.
- Injection fixtures are part of CI before the analyst ships.

## Status of Gemini's G1 findings

G4 ([matrix](remediation-matrix.md)) verified the **documents** at `b95de94`. Nothing is implemented.

| G1 finding | Specification | Document review | Implemented | Tested against product |
|---|---|---|---|---|
| 1 Taxonomy fields | finding model | Passed (R1) | No | No |
| 2 Runtime fingerprint | finding model | Passed (R2); IP and path rules tightened since | No | No |
| 3 Unbounded evidence | API v1 | Passed (R3) | No | No |
| 4 Redaction and correlation | ADR 0005; project-only correlation, no raw checksum | Passed (R4); awaits human approval | No | No |
| 5 Raw severity and score | finding model | Passed (R5) | No | No |
| 6 Project scoping | API v1, ADR 0004 | Passed (R6) | No | No |

G1 also had a seventh, low-severity clarification (asset representation), addressed by
`asset_context`.

The G5 suites on `security/regression-tests` pass but exercise helper functions defined inside the
tests, so they are **not** evidence about the product. Two defects in those helpers must not be
copied into it: IPv6 is expanded instead of RFC 5952 compressed, and the `..` check runs before
backslashes are converted, so `..\..\x` passes. The test vectors cover both.
