# 0005: Keyed pseudonyms for redacted secrets

Status: **proposed**, needs human approval. Date: 2026-12-08.

## Context
Secrets must not be stored, but analysts need to see that two records involve the same one. A plain
or concatenated SHA-256 allows offline guessing of low-entropy values.

## Decision
A detected value is replaced before storage and logging with:

```
REDACTED:<key version>:<kind>:<first 32 hex of HMAC-SHA256(key, message)>
message = ["sentinel-pseudonym", 1, project_id, kind, value]   (JSON array, UTF-8, no whitespace)
```

- Keys come from `SENTINEL_PSEUDONYM_KEYS` (`version:base64`, comma separated) with
  `SENTINEL_PSEUDONYM_ACTIVE_VERSION`. Each key is at least 32 random bytes, is never stored in the
  database or repository, and the application refuses to start without a valid one.
- `project_id` is in the message, so the same value gives unrelated tokens in different projects.
- Secret finding fingerprints use the same construction under a separate key,
  `SENTINEL_FINGERPRINT_KEY`, with the domain label `sentinel-secret-fingerprint`, so that routine
  pseudonym rotation does not duplicate every secret finding.

## Rotation
- Pseudonym key: add a new version and make it active. New records use it; old tokens keep their
  version label. Originals are not stored, so old tokens cannot be recomputed and values do not
  correlate across versions. Rotate yearly and on suspected compromise.
- Fingerprint key: rotate only on compromise. Existing secret findings will then be reported again
  as new findings.

## Differs from the G1 review
- **No correlation across projects.** G1 asked for it; it would let one project learn that another
  holds the same secret. Needs human approval.
- **No checksum of the unredacted record.** It would permit offline guessing of the secret.

## Limits
Redaction relies on detectors (known token formats, key names, private key blocks and the value
given as `identity.secret`). It can miss secrets. Anyone holding a key and the database can test
guesses against tokens.
