# Agent responsibilities

This is the only ownership table. Rules of conduct are in [AGENTS.md](../../AGENTS.md).

## Roles

| Agent | Responsible for | Environment and instructions |
|---|---|---|
| Claude Pro | Architecture, backend, database, API, integration, backend tests | Claude Code; `CLAUDE.md` |
| Antigravity Pro | Frontend architecture, design system, UI/UX, pages, components, frontend tests | Antigravity CLI (`agy`); `.agents/rules/sentinel.md` |
| Gemini-backed Claude | Security architecture review, independent reviews, research, ML evaluation, event validation, security tests | Claude Code routed to Gemini by Meridian; `CLAUDE.md`, section "If you are the Gemini agent" |
| Meridian | Orchestration, roadmap, task allocation, branch and PR coordination, CI monitoring, project state, continuous improvement | Coordinator; reads this folder |
| Human maintainer | Architecture and release approval, merges until automation is verified, credentials, licensing | |

## File ownership

| Paths | Owner | Reviewer |
|---|---|---|
| Root files, `.claude/`, `.github/` (except web workflow), `docs/product/`, `docs/architecture/` (except frontend), `docs/api/`, `docs/decisions/`, `docs/tasks/`, `docs/operations/`, `docs/testing/`, `backend/`, `database/`, `infrastructure/`, `shared/` (except below) | Claude | Gemini |
| `docs/security/SECURITY_ARCHITECTURE.md`, `SECURITY_POLICIES.md`, `threat-model.md` | Claude drafts | Gemini |
| `docs/research/`, `docs/security/finding-model-review.md`, `remediation-matrix.md`, `shared/contracts/event.schema.json`, `tests/unit/test_event_schema.py`, `tests/security/`, `ml/evaluation/` | Gemini | Claude |
| `apps/web/`, `.github/workflows/web.yml`, `docs/design/`, `docs/architecture/FRONTEND_ARCHITECTURE.md` | Antigravity | Claude for contracts, Gemini for security |

A contract change needs its owner's commit and a consumer's review. Do not edit another agent's
files; ask in the PR or issue. One recorded exception: the documentation foundation PR tightened
`event.schema.json` at the user's direction, for Gemini to review.

## Handoff
Context goes in the issue or PR: task, branch, what was done, status words, commands run, open
questions. Agents do not share memory.
