# Changelog

Notable changes, newest first. No version has been released.

## Unreleased

### Added
- Master specification, requirements, architecture, design, security, testing and operations documents.
- Planned API resources; fingerprint test vectors; contract tests.
- Security research and normalized event schema (Gemini).
- Finding model, API v1, threat model and decisions 0001 to 0005.

### Changed
- Event schema: UTC timestamps enforced, IP addresses validated, metadata bounded.
- Fingerprints: backslashes converted before path checks; unparsable IP addresses rejected.
- API v1: `fix_verified` rejected until verification runs exist.
- Architecture overview and roadmap moved to `SYSTEM_ARCHITECTURE.md` and `FEATURE_ROADMAP.md`.
