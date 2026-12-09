# Security policy

## Reporting a vulnerability
Private vulnerability reporting is not yet enabled on this repository. Until it is, open an issue
that asks the maintainer for a private channel. **Do not put vulnerability details, proof of
concept code or secrets in a public issue.**

## Supported versions
There is no release yet. Sentinel must not be deployed: there is no backend yet, and authentication is only designed (docs/decisions/0004-authentication.md).

## Authorized use
Assess only systems and repositories you own or have explicit permission to test.

## Secrets
Engineering rules are in [security policies](docs/security/SECURITY_POLICIES.md).
Never commit secrets. If one is committed, revoke it first; removing it from history is not enough.
