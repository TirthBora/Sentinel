# Git workflow

## Branches

| Branch | Purpose | Merges into |
|---|---|---|
| `main` | stable, approved product | |
| `develop` | integration | `main` through a release PR |
| `feature/<name>` | features | `develop` |
| `security/<name>` | security changes | `develop` |
| `docs/<name>` | documentation | `develop` |
| `fix/<name>` | defects | `develop` |

An urgent fix to `main` branches from `main`, merges by PR and is then merged back to `develop`.
Each agent works in its own clone or worktree, never in another's.

## Commits
One identifiable, working change per commit: a function with its tests, a component, a
configuration or a document change. Use `type(scope): summary` (`feat`, `fix`, `test`, `docs`,
`refactor`, `chore`, `security`). No "wip" commits on shared branches, no unrelated changes together,
no history rewrite on a shared branch, no force push.

## Pull requests
Use the [template](../../.github/pull_request_template.md): purpose, changes, tests with results,
security implications, documentation updates, screenshots for interface changes. Open against
`develop`. If a PR contains another PR's commits, say so and state the merge order.

## After opening
Meridian watches CI and review feedback and assigns follow-up to the author. The author fixes
legitimate findings with new commits on the same branch, pushes, and reruns tests. Disagreements are
answered in the thread.

## Merging
1. Required checks pass. 2. A different agent's review has no unresolved blocking finding.
3. Documentation is current. 4. The branch is up to date.

Automated merging into `develop` is allowed only when **configured** branch protection with required
checks enforces points 1, 2 and 4. Until CI and protection exist and are verified, **a human
merges**. A human approves every release PR to `main`. Never bypass protection or merge failing code.

## Release
`develop` passes integration and end-to-end tests, then a release PR to `main` updates the
[changelog](CHANGELOG.md); the merge is tagged `vX.Y.Z`. Rollback is a revert PR; database changes
follow the [migration rules](../architecture/DATABASE_DESIGN.md#migrations).
