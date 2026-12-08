# Implementation plan — MARS Blue Team

**Status: execution plan based on 104 confirmed product decisions.** Follow `todo.md` dependency order, one task at a time under explicit authorization. Preserve existing Red plan and checklist; do not modify their completion flags. Reference actual branch before editing. Plan is not a permission grant.

**Current status (2026-12-08, reviewed through `ad84ed0`).** B18/G8 is parked by [owner decision](todo.md#post-g8-roadmap-checkpoint). B19 remains blocked on B18, B62 is deferred, and full B63 remains open. [B07](qualification-results.md#final-signoff) covers benign verifier feasibility and qualified Linux AMD64 provisioning. B10–B13 are complete under the [offline foundation exception](todo.md#offline-foundation-sequencing-exception). B14–B17 and B30–B33 are complete within their recorded scopes. The [current evidence ledger](todo.md#december-8-implementation-checkpoint) distinguishes normal-console behavior, offline qualification, and the existing fixture demo.

## Strategy

**Owner-approved sequencing correction (2026-12-05).** The [B14/B15 protected confirmation provenance follow-up](todo.md#b14b15-follow-up--protected-confirmation-provenance) is a prerequisite for B18 operational acceptance. It brings forward one protected association between a genuine Red receipt and its exact authorized Blue baseline. Full B34 and B35 retain their downstream dependencies. The owner approved [independent source verification and externally observed behavioral regression for the first Store G8 measurement](todo.md#g8-measurement-protocol--first-store-sqlalchemy-case). Operational confirmation and behavioral verification require separate authorization and evidence under the existing G1–G12 policy.

**Interim FYP milestone (owner approved 2026-12-05).** The [fixture-backed demo sequence](todo.md#fixture-backed-demo-sequencing) defined the exceptions used through the [B63 fixture checkpoint](todo.md#b63--application-regression-and-ui-acceptance). B18 infrastructure expansion remains frozen. Fixture outcomes confer zero candidate gate credit. The 104 accepted decisions, operational dependencies, and all [G1–G12 gates](remediation-policy.md#mandatory-gates) continue to govern acceptance.

**Interim walkthrough.** Use the existing paired [fixture demo](todo.md#post-g8-roadmap-checkpoint) and separately review the existing normal-console defensive features. Keep fixture sessions in their separate console. Further fixture expansion is outside this roadmap.

## Completion roadmap

Full FYP acceptance remains blocked while B18/G8 is parked. Each item below requires its own authorization. The retained Red contract, the 104 accepted Blue decisions, the [release acceptance matrix](evaluation.md#release-acceptance-matrix), and all G1–G12 still apply.

| Priority | Mandatory work that can advance independently of B18/G8 | Acceptance boundary |
|---|---|---|
| 1 | **S03 Red restart and durable evidence.** Build on the committed offline reconciliation. Assess the smallest way to prove abandonment and external quiescence and retain the verification input needed for correct reconciliation. Verify the separately authorized startup boundary with an inert runner against durable disposable state. | Q103 applies to retained Red behavior changes. Preserve active leases, attributable evidence and inconclusive outcomes where proof is missing. Require zero duplicate effects and separate operational restart acceptance. [S03 criteria](todo.md#s03--p1-red-restart-and-durable-evidence) |
| 2 | **Current Red compatibility evidence.** Reconcile approved source and build provenance, then scope the existing Red-only compatibility checks against the registered lab. | Live evidence requires separate authorization and isolation readiness. Restart coverage depends on S03. Red-only evidence can contribute to the retained contract and B63. Full integrated B63 still requires B55 and B62. [Retained Red contract](../plan.md#lab-and-delivery) · [Red verification](../../docs/TESTING.md#explicit-live-docker-acceptance) |
| 3 | **Existing-console accessibility and responsive acceptance.** Recheck confirmed issues on current routes using the real shell and existing evidence. Scope a minimal correction only where a reproduced issue blocks a mandatory criterion. | Full B55 and B63 remain downstream. Q103 applies where retained Red behavior changes. Keep the deferred redesign and optional backlog separate. [B55 criteria](todo.md#b55--responsive-and-accessibility-polish) · [Recorded UI findings](../post-blue-improvements.md) |

**Critical path after explicit reopening.** B18/G8 → B19 → B20–B23 for one accepted, isolated Store SQLAlchemy fix. Genuine protected confirmation and a qualified defect-specific behavioral pair through a protected observation path remain prerequisites, alongside independent source review. B19 requires the protected exact-candidate report, separate G6/G7 evidence and all eight G9 checks. Then complete B24–B26 for the remaining families and bounded attempts, full B34/B35, and B40–B46 for integrated orchestration, combined verification, cleanup and history. Finish dependent B50–B55 and B60–B63 before B70–B73 evaluation and final acceptance. Follow each task's explicit prerequisites.

Reuse the qualified B07 artifacts, existing deterministic roles, SQLite and Git seams, one central coordinator and one heavy candidate runtime. Defer major UI/UX redesign and new infrastructure. The existing monitoring cap and qualified CRS visibility remain documented limits. Address lifecycle requirements in their operational slices.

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
