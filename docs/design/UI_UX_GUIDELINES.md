# UI and UX guidelines

Status: **proposed**. Tokens and components are in the [design system](DESIGN_SYSTEM.md); sections
are in the [frontend architecture](../architecture/FRONTEND_ARCHITECTURE.md).

## Honesty rules (release blocking)
1. Every control does something. An unbuilt feature has no control, only a "Not available yet" note.
2. No fabricated numbers, trends, scores or activity.
3. No fallback to mock data when a request fails. Demo data comes only from records with
   `is_demo = true` and is labelled on every screen and export that includes it.
4. "No data", "not scanned", "failed" and "clean" are different states with different words.
5. Show when data was last updated.

## Presenting security information
- Order by what needs action: severity, then recency.
- Always pair a conclusion with its evidence and its `verification_status`.
- Label estimates: `confidence` is the tool's, `risk_score` is a heuristic.
- AI text is marked as AI-generated and is never styled like verified fact.
- Secrets appear only as their `REDACTED:` token, shortened with a copy control for the token.

## Interaction
- Filters, sort and page are in the URL so views can be shared; Back works.
- Changes wait for the server before showing success.
- Confirm actions that change state for others; there are no destructive actions in the 1.0 UI.
- Time: UTC in tables, relative age beside it, local time on hover.
- Long values truncate in the middle for paths and hashes, with the full value available.

## Responsive behaviour
Desktop first, usable at 360 px: tables become stacked rows showing severity, title and status;
filters move into a sheet; no horizontal page scroll (code blocks scroll inside themselves).

## Writing
Plain, specific, no alarmism. Errors say what happened and what to do. Use the same words as the
API (`finding`, `evidence`, `event`, `incident`, `asset`).

## Review checklist for a screen
Loading, empty, error and success states; keyboard path; 360 px; demo label; no dead control;
request ids shown on errors; screenshots in the PR.
