# Frontend architecture

Status: **proposed**, written by Claude for Antigravity, who owns it from now on. No frontend code
exists. Next.js (App Router), React, TypeScript strict, Tailwind CSS, shadcn/ui, Playwright.
Appearance is in the [design system](../design/DESIGN_SYSTEM.md); behaviour common to all screens is
in [UI/UX guidelines](../design/UI_UX_GUIDELINES.md).

## Structure

```
apps/web/src/app/(shell)/<section>/    routes
apps/web/src/features/<section>/       section components and hooks
apps/web/src/components/ui/            shared primitives
apps/web/src/lib/api/                  typed client, server only
apps/web/src/lib/api/types.gen.ts      generated from shared/contracts/openapi.json
apps/web/tests/                        component tests; e2e/ for Playwright
```

## Data access

- Only server components, server actions and route handlers call the API. The key is
  `SENTINEL_API_KEY`, never `NEXT_PUBLIC_*` ([ADR 0004](../decisions/0004-authentication.md)).
  The server module imports `server-only`.
- The app binds to `127.0.0.1` until user login exists.
- Types are generated, never hand-written. Before the backend produces OpenAPI, write them from
  [API v1](../api/v1.md) in one file marked for replacement.
- The client maps the error format to a typed `ApiError`; no catch returns sample data.
- Filters, page and selected project live in the URL. No global state library until needed.
- Findings, evidence and event strings are untrusted: render as text, never `dangerouslySetInnerHTML`;
  show URLs from data as text, not links.

## Shell

Left navigation with the 12 sections below, a project switcher at the top, and a content area with
page title, primary action and body. Every section is scoped to the selected project except
Projects and Settings. A section whose API is not implemented stays in navigation and shows
"Not available yet" with the phase; it has no inactive-looking buttons.

## Common behaviour

Unless a section says otherwise: loading shows a skeleton shaped like the content; empty says what
is absent and the next step; 401 shows "API key missing or rejected" with setup instructions; 404
shows "Not found in this project"; 429 shows the retry time; other errors show the message, the
request id and Retry. Common acceptance: those states are tested, keyboard use works, no
accessibility violations, usable at 360 px.

## Sections

### 1. Overview (`/`, phase 1)
- **Purpose:** current posture of the project.
- **Workflows:** see open findings by severity; jump to a filtered list; see when data last arrived.
- **Screens:** one dashboard.
- **Components:** severity count tiles, status breakdown, recent findings table, last-ingestion line.
- **Data and API:** `GET /summary` (planned), `GET /findings?limit=10`. Until summary exists, show
  only the recent findings table; do not compute totals from one page.
- **Interactions:** a tile opens Findings with that filter.
- **Errors:** each panel fails on its own.
- **Acceptance:** every number matches the API; a "Demo data" label appears when demo records count.

### 2. Projects (`/projects`, phase 1)
- **Purpose:** manage and choose projects. **Workflows:** create, open, switch.
- **Screens:** list, create dialog, detail.
- **Components:** table, form, empty state.
- **Data and API:** `GET /projects`, `POST /projects`, `GET /projects/{id}`.
- **Interactions:** name required, 1 to 120 characters; 409 shown on the name field; repository URL
  stored as text. A 403 on create explains that a tenant key is needed.
- **Acceptance:** a created project appears and becomes selectable; no edit or delete controls (no API).

### 3. Application security (`/application-security`, phase 1)
- **Purpose:** code, dependency, secret and IaC results and the scans that produced them.
- **Workflows:** review by category; start a scan; see why a scan failed.
- **Screens:** category summary, findings list pre-filtered to code categories, scan history, scan detail.
- **Components:** category tabs (SAST, SCA, secrets, IaC, AI code), findings table, scan status.
- **Data and API:** `GET /findings?category=`; `GET/POST /scans` (planned).
- **Interactions:** "Run scan" exists only once the scan API does; running scans are polled every 5 s.
- **Errors:** a failed scan shows its redacted reason and is never shown as "no findings".
- **Acceptance:** zero findings from a failed or absent scan is not presented as clean.

### 4. Runtime security (`/runtime-security`, phase 2)
- **Purpose:** what is happening now. **Workflows:** browse events; filter; open related findings.
- **Screens:** event stream, event detail drawer, collector health.
- **Components:** time range picker, category filter, event table, field viewer.
- **Data and API:** `GET /events` (planned), `GET /findings?category=` runtime, `GET /integrations`.
- **Interactions:** manual refresh and optional 15 s refresh that pauses when a row is open.
- **Errors:** "no events received since <time>" is distinct from "no suspicious activity".
- **Acceptance:** times show UTC with local on hover; command lines render as inert text.

### 5. Findings (`/findings`, `/findings/[id]`, phase 1)
- **Purpose:** the central triage queue.
- **Workflows:** filter, open, read evidence, change status, record remediation.
- **Screens:** list, detail.
- **Components:** filter bar, table (severity, title, category, source, status, verification,
  occurrences, last seen), detail header, evidence list, taxonomy chips, status form.
- **Data and API:** list, detail, evidence pages and `PATCH` from [API v1](../api/v1.md).
- **Interactions:** filters match API parameters exactly; status change shows pending then the server
  result (no optimistic success); verification changes require choosing evidence.
- **Errors:** 422 on update is shown next to the field; evidence failure leaves the header usable.
- **Acceptance:** `risk_score` is labelled "heuristic"; `status` and `verification_status` are shown
  separately; `fix_verified` is not offered until the API accepts it.

### 6. Incidents (`/incidents`, phase 4)
- **Purpose:** investigate related activity. **Workflows:** open, add findings and events, note, close.
- **Screens:** list, detail with timeline. **Components:** state badge, timeline, linked tables, notes.
- **Data and API:** incident routes (planned). **Interactions:** closing requires an outcome note.
- **Errors:** a timeline entry whose record cannot load is shown as unavailable, not dropped.
- **Acceptance:** every timeline entry opens its source record.

### 7. Assets (`/assets`, phase 4)
- **Purpose:** what is protected and what affects it. **Workflows:** find an asset, see its findings.
- **Screens:** inventory, detail. **Components:** type filter, table, related findings.
- **Data and API:** asset routes (planned). **Interactions:** open related items.
- **Errors:** common. **Acceptance:** unassigned findings are visible, not silently excluded.

### 8. Threat intelligence (`/threat-intelligence`, phase 4)
- **Purpose:** explain CVE, CWE and ATT&CK identifiers seen in this project.
- **Workflows:** look up an identifier; see which findings carry it.
- **Screens:** identifier list, identifier detail. **Components:** source and date, matching findings.
- **Data and API:** `GET /intel/{kind}/{identifier}` (planned), findings filters (available).
- **Interactions:** identifier chips elsewhere link here.
- **Errors:** "no intelligence recorded" when the source lacks it.
- **Acceptance:** every statement shows source and retrieval time.

### 9. AI security analyst (`/analyst`, phase 5)
- **Purpose:** ask evidence-grounded questions. **Workflows:** ask, follow citations.
- **Screens:** question and answer view. **Components:** input, answer, citation list, limits notice.
- **Data and API:** `POST /analyst/queries` (planned).
- **Interactions:** answers are plain text with citations; no action buttons generated from model output.
- **Errors:** provider unavailable or insufficient evidence are shown as such.
- **Acceptance:** every answer is marked AI-generated and unverified; each citation opens a record.

### 10. Integrations (`/integrations`, phase 2)
- **Purpose:** connect collectors and tools. **Workflows:** register, check health.
- **Screens:** list, setup instructions. **Components:** status, last seen.
- **Data and API:** integration routes (planned). **Interactions:** credentials are never displayed back.
- **Errors:** stale integrations are marked with the last-seen time.
- **Acceptance:** "connected" appears only after data was received.

### 11. Reports (`/reports`, phase 5)
- **Purpose:** shareable posture summary. **Workflows:** choose period, generate, download.
- **Screens:** list, preview. **Components:** period form, generation state, preview.
- **Data and API:** report routes (planned). **Interactions:** download after completion.
- **Errors:** a failed generation shows why. **Acceptance:** numbers match API queries; demo data is
  excluded or the report is labelled.

### 12. Settings (`/settings`, phase 1)
- **Purpose:** show connection and configuration state.
- **Workflows:** check API health and version; read how to create and revoke keys; view audit trail.
- **Screens:** status, key instructions, audit log.
- **Components:** health indicators, command snippets, audit table.
- **Data and API:** `GET /health/ready`, `GET /audit` (planned).
- **Interactions:** read only; key management is a command line tool by design.
- **Errors:** API unreachable is stated plainly. **Acceptance:** no secret value is ever rendered.
