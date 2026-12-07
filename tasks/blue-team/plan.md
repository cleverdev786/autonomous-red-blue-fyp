# Implementation plan — MARS Blue Team

**Status: execution plan based on 104 confirmed product decisions.** Follow `todo.md` dependency order, one task at a time under explicit authorization. Preserve existing Red plan and checklist; do not modify their completion flags. Reference actual branch before editing. Plan is not a permission grant.

**Current status (2026-12-07).** The owner accepted the [offline feasibility finding and parked B18/G8](todo.md#post-g8-roadmap-checkpoint). B19 remains blocked on B18. The core fixture sequence reached the [B63 fixture checkpoint](todo.md#b63--application-regression-and-ui-acceptance). Full B63 remains open and B62 remains deferred. The owner [signed off B07](qualification-results.md#final-signoff) on 2026-12-03, including B05 benign verifier feasibility and Linux AMD64 provisioning qualification. B10–B13 are complete under the [offline foundation exception](todo.md#offline-foundation-sequencing-exception). B14–B17 and B30–B33 are complete within their recorded scopes.

## Strategy

**Owner-approved sequencing correction (2026-12-05).** The [B14/B15 protected confirmation provenance follow-up](todo.md#b14b15-follow-up--protected-confirmation-provenance) is a prerequisite for B18 operational acceptance. It brings forward one protected association between a genuine Red receipt and its exact authorized Blue baseline. Full B34 and B35 retain their downstream dependencies. The owner approved [independent source verification and externally observed behavioral regression for the first Store G8 measurement](todo.md#g8-measurement-protocol--first-store-sqlalchemy-case). Operational confirmation and behavioral verification require separate authorization and evidence under the existing G1–G12 policy.

**Interim FYP milestone (owner approved 2026-12-05).** The [fixture-backed demo sequence](todo.md#fixture-backed-demo-sequencing) defined the exceptions used through the [B63 fixture checkpoint](todo.md#b63--application-regression-and-ui-acceptance). B18 infrastructure expansion remains frozen. Fixture outcomes confer zero candidate gate credit. The 104 accepted decisions, operational dependencies, and all [G1–G12 gates](remediation-policy.md#mandatory-gates) continue to govern acceptance.

**Verified fixture slice.** The [read-only Red-to-Blue Overview example](todo.md#post-g8-roadmap-checkpoint) uses the existing owner-scoped Blue session read. The demo and normal console retain separate app modes. Any further fixture handoff or workflow-state preview requires separate authorization. This slice contributes fixture navigation evidence only.

**Operational sequence.** Once the owner reopens B18/G8, the first operational Blue vertical slice remains the Store SQLAlchemy case through B18 → B19 → B20–B23. B24–B26 precede full B34/B35, followed by B40–B46 and their dependent product, release and evaluation work. Keep five logical roles, local deterministic tooling, one central coordinator, one heavy candidate runtime, independent target Git and trusted verification. Reuse Red and Blue interfaces within their existing authority. The [stabilization checklist](todo.md#stabilization-checklist) still governs its listed verification and release boundaries, including open S03. Defer major UI/UX redesign until functional integration. The required functional, responsive and accessibility work in B50–B55 and B63 remains in scope.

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

Run offline Python selections through the qualification wrapper. It clears inherited live opt-ins and redirects mutable fixture paths before collection. Run it inside caller-provided process isolation with a private network and host service sockets masked. Select only cases permitted for the current task. [S01](todo.md#s01--p1-offline-verification-boundary) records the wrapper checks, and the [B04 incident](qualification/b04-incident.md) records the import-time reset risk.

```
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_qualification_wrapper.py
.venv/bin/ruff check agents backend dashboard/api orchestrator schemas services infrastructure verification tests scripts
npm --prefix dashboard/frontend test
npm --prefix dashboard/frontend run build
git diff --check
```
Use relevant focused paths from task/test names after creation. Live checks require separate owner authorization and confirmed isolated readiness. Record the revision, environment, selected cases, passes, skips and deselections. Label synthetic browser evidence as fixture evidence.

## Signoff sequence
1. B00, Phase 0 and the offline foundation have their historical signoffs. The [task ledger](todo.md) records the scope and evidence of later slices.
2. Review the post-B63 documentation. Authorize each stabilization and remaining implementation slice separately in dependency order. Obtain explicit approval for any change to retained Red behavior under Q103.
3. Confirm operational phase exits from actual evidence. Final acceptance follows [evaluation.md](evaluation.md) and the mandatory gates in [remediation-policy.md](remediation-policy.md).
