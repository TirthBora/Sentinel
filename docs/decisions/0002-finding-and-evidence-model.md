# 0002: One finding model, evidence required, raw output separate

Status: proposed. Date: 2026-12-08.

## Context
Correlating code and runtime observations needs comparable records that can be audited.

## Decision
Normalize both into one `Finding`. Each finding references at least one `Evidence` record, which
references an append-only, redacted raw result. See the
[finding model](../architecture/finding-model.md).

## Amendments after review G1
Taxonomy fields, a versioned fingerprint with occurrence tracking, the tool's own severity, a
heuristic `risk_score`, bounded evidence reads and keyed pseudonyms
([ADR 0005](0005-pseudonymization.md)). Findings are addressed only within their project.

## Alternatives
Separate code and runtime models: rejected because every consumer would need two paths.
Raw output inside the finding: rejected because it couples consumers to tool formats.

## Consequences
Each integration must write an adapter and a fingerprint rule. Redaction limits forensic fidelity.
