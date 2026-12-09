# Testing strategy

Status: **proposed**. Today only the contract tests exist: `python -m pytest tests`
(after `pip install -r requirements-dev.txt`). There is no CI yet.

## Rule
A test must exercise product code or a shared contract file. A test of a helper written inside the
test does not count toward any requirement.

## Environments

| Environment | Database | Use |
|---|---|---|
| Unit | none | pure logic |
| Integration | real PostgreSQL (never SQLite), recreated per run, migrated with Alembic | API, queries, migrations |
| Sandbox | container runtime required; marked and skipped with a stated reason otherwise, but required in CI | scanner isolation |
| End to end | Compose stack with seeded demo fixtures | Playwright |

Fixtures are synthetic: two tenants with two projects each, one key per scope, expired and revoked
keys, scanner outputs recorded from the fixture repository, labelled event replays, a deliberately
vulnerable sample application, and hostile inputs. Time and ids are controlled in tests.

## Backend

| Kind | Must cover |
|---|---|
| Unit | fingerprints (all vectors and rejections), risk score, redaction, pseudonyms, state transitions |
| API | every route: success, each documented error, response matches schema |
| Database | constraints, composite keys refuse cross-project links, concurrent ingestion of one fingerprint yields one finding |
| Migration | upgrade, downgrade, upgrade; upgrade with data; models match migrations |
| Authentication | missing, malformed, unknown, expired, revoked key |
| Authorization | each scope against each route |
| Isolation | for every data route, another project's and tenant's key gets 404 |
| Events | schema cases, project mismatch, duplicates, whole-batch rejection, impossible dates |
| Pagination | evidence and list bounds, 422 outside them, stable order, 10 inline evidence |

## Frontend

Component and interaction tests (Vitest, Testing Library); API client tests for every error code
against a stub that follows OpenAPI; form validation; axe accessibility checks; layouts at 360, 768
and 1440 px; Playwright against the real backend. A test asserts that an API failure shows an error
and no data.

## Security

| Attack | Expected |
|---|---|
| Authentication bypass | 401 on every data route |
| IDOR, cross-project leakage | 404, identical body; lists never include foreign records |
| SQL injection in filters and `q` | treated as text; `%` and `_` escaped |
| Invalid and oversized payloads | 422, 413 also with chunked bodies |
| Secret leakage | planted value absent from responses, logs and a database dump |
| Path traversal | rejected with `/` and `\` |
| Unauthorized evidence access | 404 |
| Scanner isolation | fixture cannot use network, write source, read host variables, exceed limits |
| Prompt injection (phase 5) | no tool misuse or cross-project read |
| Stored XSS | markup displayed as text |

## End-to-end workflows

| # | Workflow | Passes when | Phase |
|---|---|---|---|
| 1 | Project creation | project created in the UI appears and is selectable | 1 |
| 2 | Repository scanning | scan of the fixture repository completes in the sandbox | 1 |
| 3 | Finding ingestion | scan produces the expected findings once; a rescan adds no duplicates | 1 |
| 4 | Finding display | list and filters show exactly those findings | 1 |
| 5 | Investigation | evidence pages open; status change is audited | 1 |
| 6 | Event ingestion | replay is accepted; second replay counted as duplicates | 1 |
| 7 | Runtime detection | attack replay produces the expected finding; benign replay none | 2 |
| 8 | Incident creation | related findings and events form one incident with a timeline | 4 |
| 9 | Correlation | the sample app's code flaw and its probe are linked with stated reasons; a decoy is not | 4 |
| 10 | Remediation verification | fixed code becomes `fix_verified`; unfixed stays open | 1 |

## CI gates (to be built with the backend and web shell)

Lint and format (ruff, eslint), types (mypy, tsc), contract, unit and integration tests, migration
check, OpenAPI drift, secret and dependency scan, web build, Playwright smoke. All are required
checks on `develop` and `main`.

## Reporting
State the command, environment, passed, failed and skipped counts, and the reason for each skip.
"Not run" is written as such.
