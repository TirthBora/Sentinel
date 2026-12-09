# Quality standards

## Status words
Use exactly these, in documents, PRs and reports:

| Word | Meaning |
|---|---|
| Proposed | written, not built |
| Implemented | code exists |
| Tested | tests of that code were run and passed; command stated |
| Reviewed | a different agent or person examined it; say whether documents or code |

None implies another.

## Definition of done
Requirement and contract met; tests written and passing; negative and isolation cases for data
routes; errors, logging and limits handled; documentation, `.env.example`, changelog and development
state updated; reviewed by someone other than the author; CI green.

## Code
- Python: ruff, mypy on `backend/` and `shared/`, type hints on public functions.
- TypeScript: strict, no `any` without a comment saying why, eslint clean.
- No dead code, commented-out blocks or empty placeholder modules.
- Comments explain why. Public behaviour is documented where it is defined.

## Thresholds
| Measure | Gate |
|---|---|
| Backend line coverage | 85%; 100% of branches in authorization and redaction |
| Frontend component coverage | 70% |
| Accessibility | no serious or critical axe violations |
| Known vulnerable dependencies | no critical or high without a recorded exception |
| Flaky tests | fixed or quarantined with an issue within a week; never silently retried or weakened |

## Review expectations
A finding states file and line, severity, failure scenario and fix. The reviewer says what was not
checked. Authors fix legitimate findings or explain why not.
