# Implementation plan — MARS Blue Team

**Status: execution plan based on 104 confirmed product decisions.** Follow `todo.md` dependency order, one task at a time under explicit authorization. Preserve existing Red plan and checklist; do not modify their completion flags. Reference actual branch before editing. Plan is not a permission grant.

**Current status.** The owner [signed off B07](qualification-results.md#final-signoff) on 2026-12-03. Phase 0 is complete, including B05 benign verifier feasibility and provisioning qualification for Linux AMD64. B10–B13 are complete under the [offline foundation exception](todo.md#offline-foundation-sequencing-exception), and B14–B17 are complete. B30–B33 are complete within their recorded scopes. B18, G8 and B19 remain open. Actual candidate acceptance still requires all G1–G12.

## Strategy

**Owner-approved sequencing correction (2026-12-05).** The [B14/B15 protected confirmation provenance follow-up](todo.md#b14b15-follow-up--protected-confirmation-provenance) is a prerequisite for B18 operational acceptance. It brings forward one protected association between a genuine Red receipt and its exact authorized Blue baseline. Full B34 and B35 retain their downstream dependencies. The owner approved [independent source verification and externally observed behavioral regression for the first Store G8 measurement](todo.md#g8-measurement-protocol--first-store-sqlalchemy-case). Operational confirmation and behavioral verification require separate authorization and evidence under the existing G1–G12 policy.

**Interim FYP milestone (owner approved 2026-12-05).** Freeze B18 infrastructure expansion and follow the [fixture-backed demo sequence](todo.md#fixture-backed-demo-sequencing) for separately authorized offline slices. The current authorization covers only B19 read-only projection and server-side acceptance denial tests. The phase exits below govern operational acceptance.

Deliver vertical slices through authenticated application seam, durable state, real role behavior and read model/UI, starting with one genuine remediation path. Select first family after qualification (provisional preference: SQL injection if driver pattern qualifies); no hardcoded file answer. Security and tests included from first slice, not bolted on later. Keep five logical roles, local deterministic tooling, one central coordinator, one heavy candidate runtime, independent target Git and trusted verification. Reuse existing interfaces where proven; do not generalize Red-specific queue or rewrite Red for convenience.

| Phase | Tasks | Exit gate |
|---|---|---|
| 0 Readiness/qualification | B00–B07 | Owner signoff, actual branch and baseline checked, local tools, provenance, isolation and benign verifier feasibility qualified, explicit unresolved blockers and approved fallbacks |
| 1 Foundation | B10–B13 | Authorized Blue session, persistent typed work, data-only import, minimal authenticated UI/read path, no Red behavior change |
| 2 First remediation slice | B14–B23 | Exact baseline→localization→candidate→protected verification→risk→approval→isolated commit works for one class, with UI/status and denials |
| 3 Coverage | B24–B26 | Remaining two classes, unsupported/ambiguous and bounded retry behavior |
| 4 Monitoring/triage | B30–B35 | Authorized application/server and qualified passive CRS observation, grouping, independent confirmation, degraded state and standalone path |
| 5 Integrated orchestration | B40–B46 | Linked workflow, Manual/Autonomous, admission/recovery/cancel, combined candidate, cleanup and history links |
| 6 Product completion | B50–B55 | Complete professional responsive interface and real read models; light/dark, accessibility, state tests |
| 7 Security/reliability | B60–B63 | Mandatory denial, crash and actual isolated workflow acceptance; Red regressions checked |
| 8 Evaluation | B70–B72 | Frozen cases, reproducible metrics/export and matched runs with honest limitations |
| 9 Final delivery | B73 | Evidence-backed definition of done; owner review; deferred Red backlog separate |

## Risk and control register
| Risk | Impact | Control / gate |
|---|---|---|
| CRS visibility requires Red routing | monitoring coverage / compatibility | B06 prove traffic visibility and response equivalence; Q99 fallback and owner approval for changed scope |
| Source provenance ambiguous | false patch/verification attribution | B04/B14 exact source/runtime identity; fresh authorized baseline confirmation |
| Existing verifier fixed host/broad image | unsafe or invalid replay | B04/B05 target-only build, protected independent verifier and exact internal binding |
| Pattern repair overfits known source | weak FYP validity | B03/B17 reusable patterns, held-out cases; protected ground truth |
| Candidate test manipulates acceptance | false success | B18/B19 independent oracle and clean runtime, deny writes |
| Git/SQLite partial failure | duplicate or lost commit | B23/B42 durable intent and reconciliation |
| Red and Blue share resources | existing functionality disrupted | B40 admission seam; single heavy verification, separate lab; owner approval if Red behavior must change |
| History deletion breaks references | evidence loss | B13/B46 protected copies, active dependency gate and minimal boundary integration |
| Combined conflicts/limits | false integrated success | B43/B44 compatible only, aggregate scope, full verification |
| Scope creep | delayed completion | no new frameworks, optional Red backlog separate; stop at blockers |
| Unqualified numbers/dependencies | unreliable policy | B02–B07 evidence-based pins/budgets/retention/thresholds; no silent policy weakening |
| Existing case-sensitive instruction collision | checkout or authority ambiguity | B00/B01 owner clarify and preserve both files; no unauthorized instruction edits |

## Working protocol
Read root instructions, actual branch, applicable specs/task and callers. Record assumptions and deviations. Use focused failing test first for nontrivial logic, denial/edge case, minimal passing implementation, refactor only necessary; run focused checks and relevant regression at each task, `git diff --check`, record actual command/result and skips. No auto commits/pushes or next task unless authorized. Use existing `.venv` and scripts where available. Live scans, privileged Docker actions, dependency installs, destructive resets and migrations require separate task-specific consent, even after plan approval. If scope or Red behavior change needed, present smallest proposal and stop. Record qualification evidence before subsequent phases; do not mark phase complete from documentation alone. Tasks are proposed small slices; split larger tasks into sequential verifiable substeps if actual diff grows (do not change requirements). Checkpoints every 2–3 tasks and phase exits; use actual evidence and review. UI/backend interfaces tested through app factory/commands; role internals use focused tests. Separate temporary fixtures and candidate data from user's actual files. No historical research data modification.

## Existing verification commands (recheck in actual checkout)
```
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/python -B -m pytest -q -p no:cacheprovider tests dummy_apps/vulnerable_store/tests
.venv/bin/ruff check agents backend dashboard/api orchestrator schemas services infrastructure verification tests scripts
npm --prefix dashboard/frontend test
npm --prefix dashboard/frontend run build
git diff --check
```
Use relevant focused paths from task/test names after creation; Windows equivalent as needed. `docs/TESTING.md` documents live flags `MARS_RUN_T34_E2E`, `MARS_RUN_T35_OPERATIONAL`, `MARS_RUN_LIVE_RED_RECEIPT`; don't enable by default. Add explicit Blue live opt-in gates; no live execution without owner authorization and confirmed isolated readiness. Do not count skips as passes. Browser QA synthetic is not live evidence. Report actual environment/limitations.

## Signoff sequence
1. Owner reviews package and authorizes B00 only. B00 confirms project instructions and working branch; no source modification unless separately requested.
2. Qualify Phase 0 under individually authorized offline/live operations. Record measured evidence and exact versions, policies and limits in a dated qualification report (proposed `tasks/blue-team/qualification-results.md`). Update planning references with owner-visible rationale; if requirement changes, obtain explicit approval.
3. B10–B13 were individually authorized and completed under the offline foundation exception. Authorize remaining tasks individually in dependency order, subject to the [fixture-backed demo sequence](todo.md#fixture-backed-demo-sequencing). Fixture work grants zero operational execution authority. Final acceptance follows evaluation.md and all mandatory gates in remediation-policy.md.
