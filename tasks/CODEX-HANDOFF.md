# Codex handoff — MARS Blue Team

Copy the additive `tasks/blue-team/` folder and `tasks/post-blue-improvements.md` into the existing MARS checkout. Keep root Red `tasks/plan.md` and `tasks/todo.md` unchanged. The package contains no application code and no tool installation scripts.

## Historical B00 preflight prompt

> Read the actual repository AGENTS.md and agents.md if present, check `git status -sb` and the current commit. Read `tasks/blue-team/README.md`, then requirements, plan and todo. Treat the 104 confirmed decisions as the Blue product baseline; do not reintroduce abandoned alternatives. Preserve existing Red behavior and its planning records. I authorize **B00 read-only preflight only**. Reconcile current repo facts and any conflicting instructions with the planning package. Identify blockers, actual changes needed to start Phase 0 and the exact next task; do not implement, install tools, launch Docker, run live security tests, edit instructions, modify existing files, commit or push. Report what you inspected and stop for my approval.

## Current handoff

The owner [signed off B07](blue-team/qualification-results.md#final-signoff) on 2026-12-03. Phase 0 is complete. B10–B13 are complete under the [offline foundation exception](blue-team/todo.md#offline-foundation-sequencing-exception), and B14–B17 are complete. The approved [B19 offline sequencing exception](blue-team/todo.md#b19-offline-sequencing-exception) allows separately authorized fixture-only report work before B18 closes. B18, G8 and B19 remain open. Actual candidate acceptance still requires all G1–G12, and B30 requires separate authorization.

Authorize each remaining task explicitly, with separate permission for live local tests, Docker, package provisioning or data operations when needed. If Codex finds a blocker, require a minimal proposal, evidence, impact on Red, and owner approval before altering existing behavior. For each authorized coding task use TDD and focused code review. Preserve the working tree and existing evidence, and check off tasks only when their acceptance evidence exists.

B18 operational acceptance requires the [B14/B15 protected confirmation provenance follow-up](blue-team/todo.md#b14b15-follow-up--protected-confirmation-provenance). The validation and immutable association are exercised with inert evidence. The owner approved [independent source verification and externally observed behavioral regression for G8](blue-team/todo.md#g8-measurement-protocol--first-store-sqlalchemy-case). The protected confirmation producer, genuine confirmation and independently observed, defect-specific behavioral pair remain pending. B34 and B35 retain their downstream order.

Suggested subsequent prompt: “Implement only Bxx according to its prerequisites and the relevant specifications. Read actual callers/tests first. Write a failing test for nontrivial behavior, implement minimally, run focused tests and relevant regressions, report actual outcomes and remaining risks. Do not commit/push or start another task. Stop for my review.”

## What remains
Implementation beyond the fixture foundation, mandatory negative-path and actual candidate acceptance, UI validation and frozen experiments remain. The [signoff record](blue-team/qualification-results.md#final-signoff) lists the limits of the existing evidence.
