# Codex handoff — MARS Blue Team

Copy the additive `tasks/blue-team/` folder and `tasks/post-blue-improvements.md` into the existing MARS checkout. Keep root Red `tasks/plan.md` and `tasks/todo.md` unchanged. The package contains no application code and no tool installation scripts.

## Suggested first Codex prompt (copy/paste after reviewing package)

> Read the actual repository AGENTS.md and agents.md if present, check `git status -sb` and the current commit. Read `tasks/blue-team/README.md`, then requirements, plan and todo. Treat the 104 confirmed decisions as the Blue product baseline; do not reintroduce abandoned alternatives. Preserve existing Red behavior and its planning records. I authorize **B00 read-only preflight only**. Reconcile current repo facts and any conflicting instructions with the planning package. Identify blockers, actual changes needed to start Phase 0 and the exact next task; do not implement, install tools, launch Docker, run live security tests, edit instructions, modify existing files, commit or push. Report what you inspected and stop for my approval.

## After B00
Authorize B01 and each qualification task explicitly, with separate permission for live local tests, Docker, package provisioning or data operations when needed. Before authorizing B10, review full B07 signoff or the [owner-approved offline foundation exception](blue-team/todo.md#offline-foundation-sequencing-exception). The exception limits B10–B13 to fixture-only work, denies operational execution, and requires separate authorization for each task. B14 and B30 still need full B07 signoff. A plan or checklist is not implementation permission. If Codex finds a blocker, require a minimal proposal, evidence, impact on Red, and owner approval before altering existing behavior. For each authorized coding task use TDD and focused code review; do not blindly execute the whole checklist. Preserve your current working tree and existing evidence. Do not check off a task unless its acceptance evidence exists.

Suggested subsequent prompt: “Implement only Bxx according to its prerequisites and the relevant specifications. Read actual callers/tests first. Write a failing test for nontrivial behavior, implement minimally, run focused tests and relevant regressions, report actual outcomes and remaining risks. Do not commit/push or start another task. Stop for my review.”

## What remains
No further broad grilling is required. Owner review, actual checkout reconciliation, tool and environment qualification, implementation, mandatory negative-path/live acceptance, UI validation and frozen experiments remain. Optional external architecture review can be conducted manually before coding, but is not a substitute for qualification.
