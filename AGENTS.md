# MARS — Repository Instructions

Deliver the smallest correct, secure, maintainable solution.

## Project Context

- `README.md` and `PROGRESS.md` are outdated.
- Red Team: follow `tasks/plan.md` and `tasks/todo.md`.
- Blue Team: follow `tasks/blue-team/README.md`, `todo.md` and relevant specifications.
- Preserve existing Red Team behavior unless explicitly authorized.
- Respect approved requirements, architecture and subsystem boundaries.

## Workflow

- Check `git status -sb`; preserve existing changes.
- Inspect relevant code, callers, tests and configuration.
- State material assumptions; resolve consequential ambiguities.
- Define verifiable goals and a brief plan for nontrivial tasks.
- Execute only the authorized task.

## Engineering Standards

- Prefer reuse, standard libraries and installed dependencies.
- Fix root causes; keep changes surgical.
- Maintain separation of concerns and existing conventions.
- Avoid speculative features, premature abstractions and unnecessary dependencies.
- Preserve contracts, validation and legitimate behavior.
- Remove newly orphaned code; report unrelated issues separately.
- Comment why, not what. No placeholder implementations.

## Security and Authorization

- Validate untrusted inputs; enforce authorization and scope before side effects.
- Protect secrets, private data, evidence, datasets and verification assets.
- Restrict security operations to authorized, isolated targets.
- Require explicit approval for installations, live security tests, privileged Docker operations, destructive actions, migrations, commits and pushes.

## Verification

- Use TDD for nontrivial behavior and bug fixes; cover failure paths.
- Run focused tests and required regressions.
- Prefer `.venv`, Ruff and existing project scripts.
- Validate frontend builds, Compose configuration and Docker isolation when affected.
- Run `git diff --check`.
- Distinguish actual results from mocks, assumptions and skipped checks.
- Never claim completion without evidence.

## Context and Usage

- Load only relevant EngineeringSuite skills; reuse loaded instructions.
- Apply Ponytail principles to minimize unnecessary complexity.
- Read task-specific documents on demand.
- Avoid repeated scans, redundant reviews and verbose output.
- Prefer single-agent execution; allow one subagent when justified, without nested delegation.
- Model and reasoning selection are owner-controlled. Request escalation only when necessary.
- Never sacrifice correctness, security or accessibility to conserve tokens.

## Delivery

- Update the applicable `todo.md` after verification.
- Report changes, test results, blockers and remaining risks.
- Stop before the next unauthorized task.