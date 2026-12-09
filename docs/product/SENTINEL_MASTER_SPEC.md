# Sentinel master specification

Status: **proposed**. This is the authoritative statement of what Sentinel is. Where another
document disagrees with it, this one wins and the other is a defect.

## 1. What Sentinel is

Sentinel is an AI-assisted, unified cybersecurity platform for people who build and run software.
It finds weaknesses before deployment, observes behaviour after deployment, and connects the two.

**The differentiator:** a vulnerability found in source code is linked to runtime observations of
the same asset, so a team knows which weaknesses are being probed or used, not only which exist.

Sentinel is defensive. It assesses only systems and repositories its operator is authorized to assess.

## 2. Capabilities

| Pillar | Capabilities |
|---|---|
| Application security | SAST, SCA and dependency vulnerabilities, secret detection, container and IaC scanning, AI-assisted code analysis, remediation guidance, remediation verification. First integrations: Semgrep, Gitleaks, OSV-Scanner, Trivy, Bandit |
| Runtime security | Event ingestion, authentication, process, network-flow metadata and file activity monitoring, behavioural anomaly detection, threat classification, incidents, evidence collection |
| Unified intelligence | One finding model, one event model, asset inventory, vulnerability correlation, CVE/CWE intelligence, MITRE ATT&CK mapping, risk scoring, evidence correlation, investigation |
| AI security analyst | Explain vulnerabilities and risk, investigate incidents, correlate findings with events, recommend remediation, summarize posture, report verification results |

## 3. Users

| User | Needs |
|---|---|
| Developer | See what is wrong in their code, why, how to fix it, and whether the fix worked |
| Security analyst | Triage findings and incidents with evidence they can check |
| Operator | Install, configure keys and collectors, back up, upgrade |
| Lead | Understand current posture without invented numbers |

Until user accounts exist, these are roles of one trusted operator holding an API key
([ADR 0004](../decisions/0004-authentication.md)).

## 4. Principles

1. **Evidence first.** No finding without evidence; no conclusion without something that can be checked.
2. **Honest interface.** No invented metrics, no silent mock data, no controls that do nothing.
3. **Untrusted input.** Code, logs, scanner output, feeds and model output are data, never instructions.
4. **Isolation.** Projects never see each other's data. Scanned code never runs unconfined.
5. **Human authority.** Destructive, external and production actions need a person's approval.
6. **Simple until measured.** A modular monolith and rules before distributed systems and deep models.

## 5. Core workflows

| # | Workflow | Steps | Result |
|---|---|---|---|
| W1 | Onboard a project | Operator issues a key; user creates the project and names its repository | Project with no data, shown as empty |
| W2 | Scan code | A scan runs in an isolated container; output is redacted and normalized | Findings with evidence |
| W3 | Triage a finding | Open it, read evidence, set status, record remediation | Audited state change |
| W4 | Verify a fix | Rescan; the system records whether the signature is still present | `fix_verified` backed by scan evidence |
| W5 | Observe runtime | Collector sends events; detections create runtime findings | Findings linked to assets |
| W6 | Investigate an incident | Related findings and events are grouped; analyst builds a timeline | Incident with evidence and outcome |
| W7 | Correlate code and runtime | A code finding and a runtime finding share an asset and a taxonomy or location | Explained link with its reasons and confidence |
| W8 | Ask the analyst | Question about a project; the analyst reads through fixed read-only tools | Answer citing record identifiers, or "not enough evidence" |
| W9 | Report posture | Export counts and open items for a period | Report generated only from stored records |

## 6. What "finished" looks like (version 1.0)

A user can run Sentinel on their own infrastructure, create a project, scan a repository with the
five scanners, send runtime events from a collector, see both as findings, see at least one explained
code-to-runtime link on a prepared test application, investigate it as an incident, ask the analyst
about it, fix the code and see the fix verified. The web application covers the twelve sections in
the [frontend architecture](../architecture/FRONTEND_ARCHITECTURE.md), and every test in the
[testing strategy](../testing/TESTING_STRATEGY.md) end-to-end list passes.

## 7. Out of scope for 1.0

Offensive testing or exploitation, automatic blocking or remediation of live systems, a hosted
multi-customer service, kernel or endpoint agents written by this project (existing collectors are
integrated instead), and compliance certification.

## 8. Documentation map

| Question | Document |
|---|---|
| What must it do? | [Product requirements](PRODUCT_REQUIREMENTS.md) |
| In what order? | [Feature roadmap](FEATURE_ROADMAP.md) |
| How is it built? | [System](../architecture/SYSTEM_ARCHITECTURE.md), [backend](../architecture/BACKEND_ARCHITECTURE.md), [frontend](../architecture/FRONTEND_ARCHITECTURE.md), [database](../architecture/DATABASE_DESIGN.md) |
| What are the contracts? | [API v1](../api/v1.md), [planned API](../api/v1-planned.md), [finding model](../architecture/finding-model.md), [event schema](../../shared/contracts/event.schema.json) |
| How does it look? | [Design system](../design/DESIGN_SYSTEM.md), [UI/UX](../design/UI_UX_GUIDELINES.md) |
| How is it secured? | [Security architecture](../security/SECURITY_ARCHITECTURE.md), [policies](../security/SECURITY_POLICIES.md), [threat model](../security/threat-model.md) |
| How is it verified? | [Testing](../testing/TESTING_STRATEGY.md), [quality](../testing/QUALITY_STANDARDS.md) |
| How do we work? | [Git](../operations/GIT_WORKFLOW.md), [agents](../operations/AGENT_RESPONSIBILITIES.md), [improvement](../operations/CONTINUOUS_IMPROVEMENT.md) |
| Where are we? | [Development state](../operations/DEVELOPMENT_STATE.md), [changelog](../operations/CHANGELOG.md) |

Files in `docs/research/` are **research input**, not specification. A proposal there is binding only
once a specification adopts it ([system architecture](../architecture/SYSTEM_ARCHITECTURE.md#research-reconciliation)).

## 9. Changing this specification

1. Propose the change in an issue or PR. 2. State the reason. 3. Review security and compatibility
effects. 4. Update every affected specification. 5. Commit. 6. Include it in the related PR, with an
ADR in `docs/decisions/` for architectural choices. No agent silently contradicts a specification.
