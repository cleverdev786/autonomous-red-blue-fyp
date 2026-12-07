# Codex handoff — MARS Blue Team

The original Blue planning package was an additive overlay. The retained Red contract remains in [plan.md](plan.md) and [todo.md](todo.md).

## Historical B00 preflight prompt

> Read the actual repository AGENTS.md and agents.md if present, check `git status -sb` and the current commit. Read `tasks/blue-team/README.md`, then requirements, plan and todo. Treat the 104 confirmed decisions as the Blue product baseline; do not reintroduce abandoned alternatives. Preserve existing Red behavior and its planning records. I authorize **B00 read-only preflight only**. Reconcile current repo facts and any conflicting instructions with the planning package. Identify blockers, actual changes needed to start Phase 0 and the exact next task; do not implement, install tools, launch Docker, run live security tests, edit instructions, modify existing files, commit or push. Report what you inspected and stop for my approval.

## Current handoff

On 2026-12-06 the owner accepted the [post-B63 audit](blue-team/todo.md#post-b63-audit-checkpoint) as a planning checkpoint at `fe89cbe`. The core fixture sequence reached B63. Full B63 remains open and B62 remains deferred. The normal launcher serves Red, and the authenticated Blue demo uses a separate fixture store. The [B63 record](blue-team/todo.md#b63--application-regression-and-ui-acceptance) is the source for test counts and evidence scope.

The owner [signed off B07](blue-team/qualification-results.md#final-signoff) on 2026-12-03. B10–B13 are complete under the [offline foundation exception](blue-team/todo.md#offline-foundation-sequencing-exception). B14–B17 and B30–B33 are complete within their recorded scopes. The [fixture sequencing decision](blue-team/todo.md#fixture-backed-demo-sequencing) froze B18 infrastructure expansion and preserved operational prerequisites and gate criteria.

Authorize each remaining task explicitly, with separate permission for live local tests, Docker, package provisioning or data operations when needed. If Codex finds a blocker, require a minimal proposal, evidence, impact on Red, and owner approval before altering existing behavior. For each authorized coding task use TDD and focused code review. Preserve the working tree and existing evidence, and check off tasks only when their acceptance evidence exists.

The [B14/B15 offline producer](blue-team/todo.md#b14b15-follow-up--protected-confirmation-provenance) landed in `afed0ee`. Operational collection, genuine protected confirmation, independent source review and a defect-specific behavioral pair remain pending under the [approved G8 protocol](blue-team/todo.md#g8-measurement-protocol--first-store-sqlalchemy-case). On 2026-12-07 the owner accepted the [offline feasibility finding](blue-team/todo.md#post-g8-roadmap-checkpoint) and parked B18/G8. B19 remains blocked on B18.

## What remains

The [verified fixture integration slice](blue-team/todo.md#post-g8-roadmap-checkpoint) links one synthetic Red assessment summary to a paired, persisted Blue fixture session inside the authenticated fixture console. Any further fixture handoff or workflow-state preview requires separate authorization. [S03](blue-team/todo.md#s03--p1-red-restart-and-durable-evidence) remains open at its Red recovery and release boundaries. All G1–G12 and the operational dependencies in the [Blue plan](blue-team/plan.md) remain mandatory. Defer major UI/UX redesign until functional integration.
