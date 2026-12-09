# Continuous improvement

OBSERVE → MEASURE → ANALYZE → PRIORITIZE → IMPLEMENT → TEST → REVIEW → RELEASE → MONITOR → repeat.

## Inputs and measures

| Signal | Measure |
|---|---|
| Defects | open by severity, age, escapes found after merge |
| Tests | failures, flakes, coverage against [gates](../testing/QUALITY_STANDARDS.md) |
| Security findings | review and scan results by severity and age |
| Performance | p95 latency and ingestion time against [targets](../product/PRODUCT_REQUIREMENTS.md#non-functional) |
| Reliability | failed jobs, crashes, restore drill result |
| Feedback | developer and user reports |
| Detection quality | confirmed findings against `false_positive`, missed cases from replays |
| Model health | precision, recall, false-positive rate, drift |
| Completeness | requirements met per phase |

A measure that is not collected is written as "not measured", never estimated.

## Backlog
Kept as GitHub issues (not created yet; until then, [development state](DEVELOPMENT_STATE.md)).
Each item has evidence, requirement or severity, owner, dependencies and acceptance test.
Order: critical security, broken `main` or `develop`, items blocking others, current phase, rest.

## Working loop
After a task: record the result in development state, then take the highest-priority item whose
dependencies are merged and that you own. If none is ready, say what is blocking and stop. Do not
invent work or rebuild unchanged functionality. Meridian reviews the backlog at each phase end.

State must survive interruption: it lives in the repository and PRs, not in an agent's memory.

## Machine learning

Model changes are separate from software releases.

1. Record dataset source, license, hash and collection time; record labels and who made them.
2. Version datasets, feature code and training code; a run is reproducible from those and a seed.
3. Split by time with an embargo gap; also test on unseen entities.
4. Report precision, recall, PR-AUC, false-positive rate and alerts per day at an **assumed attack
   rate stated with the result**.
5. Compare with the current model and with the rule or statistical baseline on the same data.
6. Register the version with metrics and stage: candidate, shadow, production, retired.
7. Run in shadow before promotion. Promotion needs a person's approval and a recorded rollback target.
8. Monitor drift (PSI, error rate on labelled samples). Drift opens a review. It may start a
   training run; it never promotes a model.

**Gates:** proposed starting points from [research](../research/ml-evaluation.md) are PR-AUC at
least 0.85 and false discovery rate at most 0.15. Precision depends on the attack rate, so a final
gate is set per detector from an analyst's alert budget before phase 3.

Never train on unverified or sensitive user data without written authorization. Analyst verdicts are
reviewed before becoming labels, and the influence of new labels is limited to resist poisoning.
