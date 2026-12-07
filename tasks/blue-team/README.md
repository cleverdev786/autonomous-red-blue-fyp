# MARS Blue Team — planning handoff

**Status:** [Phase 0 signed off](qualification-results.md#final-signoff) on 2026-12-03. B10–B13 are complete under the [offline foundation exception](todo.md#offline-foundation-sequencing-exception). B14–B17 and B30–B33 are complete within their recorded scopes. The owner parked B18/G8 and B19 remains blocked on B18. See the [current roadmap checkpoint and verified fixture integration](todo.md#post-g8-roadmap-checkpoint) and the [approved fixture-backed demo sequence](todo.md#fixture-backed-demo-sequencing). The 104 confirmed decisions remain the Blue Team baseline. The historical planning reference is `audit/improve-code` at `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f`. Recheck the active checkout before work.

## Start here
1. [requirements.md](requirements.md) — authority for Q1–Q104 and acceptance scope.
2. [architecture.md](architecture.md), [app-flow.md](app-flow.md), [code-structure.md](code-structure.md) — design, state, interfaces, file ownership.
3. [threat-model.md](threat-model.md), [security-design.md](security-design.md), [remediation-policy.md](remediation-policy.md) — non-bypassable constraints.
4. [research.md](research.md) — original tool shortlist and qualification gates. [B07 qualification review](qualification-results.md) — verified results, decisions and open gates.
5. [ui-design.md](ui-design.md), [evaluation.md](evaluation.md) — product and research acceptance.
6. [plan.md](plan.md), [todo.md](todo.md) — order of implementation and small verifiable tasks.
7. [../post-blue-improvements.md](../post-blue-improvements.md) — separate deferred backlog.

## Authority and change control
The owner's latest explicit instructions and selected decisions govern this package. Prior abandoned alternatives, historical plans and example UI data are not requirements. The approved Red plan/checklist and current repo instructions remain authoritative for Red; do not overwrite them. This package adds only Blue and necessary integration. If a source fact differs on the actual checkout, record it and reconcile before editing. Do not silently change a confirmed decision. Technical defaults marked **provisional** are delegated choices subject to qualification; any scope change requires approval. Security gates take precedence over convenience. No task may be checked off based on mocks, old reports, documentation alone or presumed success. No automatic installs, scans, privileged Docker operations, resets, migrations, commits or pushes during planning. Runtime Git automation inside the approved lab is distinct from Codex committing MARS development code.

## Status and constraints
- All 104 decision IDs appear once in requirements; each maps to specification and task group.
- Repo read-only inspection and official documentation research performed; no Docker, security replay, dependency installation, browser acceptance, code change, external review or actual experiment performed during package generation.
- Exact tool pins, thresholds, budgets, retention and verified monitoring coverage are Phase 0 outputs. If a mandatory capability cannot be qualified, stop at its checkpoint, report evidence and seek scope approval rather than claim completion.
- Package is an additive overlay: copy `tasks/blue-team/` and `tasks/post-blue-improvements.md` into your actual checkout, do not replace existing `tasks/plan.md` or `tasks/todo.md`. The root handoff file is optional to copy. Do not copy over an existing Blue package without reviewing differences.

## Glossary (canonical domain words)
Observation: individual runtime/security event. Alert: suspicious observation(s), not proof. Investigation: grouped evidence under examination. Confirmed finding: vulnerability supported by independent evidence. Root cause: source defect responsible for one or more findings. Source snapshot: immutable authorized source tree with provenance. Remediation strategy: qualified deterministic transformation. Attempt: bounded effort to create/verify one candidate. Candidate: exact proposed changes with immutable identity. Verification report: independently collected outcomes. Verified: all mandatory gates pass. Accepted: verified and authorized under risk policy. Committed: accepted changes recorded on dedicated Git branch. Deployed: running in active lab/production (out of scope). Unresolved: confirmed finding without accepted remediation. Integrated workflow: optional coordination record connecting Red assessment and Blue session. Authorization: bounded grant, never inferred from a finding or UI preference. Quarantined: affected work blocked because trust boundary is suspect.

**Authorization:** The owner authorizes work one task at a time. See the [implementation checklist](todo.md) for prerequisites, approved sequencing exceptions and evidence.
