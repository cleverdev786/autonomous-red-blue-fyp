# Deferred Red Team and Overview improvement backlog

**Not in approved Blue implementation scope.** Owner requested identification of potential improvements for consideration after Blue completion. Read-only observations and prior interview findings, not verified current defects or permission to change Red. Re-audit actual branch and prioritize after integrated acceptance. Required integration blockers are handled separately under Q103 with owner approval for minimal change.

| ID | Candidate | Rationale / verification before implementation | Priority (provisional) |
|---|---|---|---|
| R01 | ZAP runtime integration | `services/zap_adapter.py` exists; previous inspection indicated runtime reconnaissance did not invoke it. Recheck callers and Red contract; prove constrained actual tool use or document scope. No automatic external scan. | High |
| R02 | Durable Red execution results/restart | Investigate earlier in-memory result-cache concern in `services/red_runtime.py` and recovery path; reproduce interruption, preserve receipts and existing semantics. | High |
| R03 | Repeat Red live acceptance | Historical reports are not fresh evidence. Run existing opt-in isolated Red tests only with specific authorization, record coverage/skips. | High |
| R04 | Overview refinement | After Blue results exist, audit hierarchy, real aggregate counts, actionable links, empty/degraded states; distinguish required integrated entry from optional visual refresh. | Medium |
| R05 | Red UI consistency | Compare actual completed Blue with Red workspace; reuse theme/primitives, inspect keyboard/mobile, no unnecessary redesign. | Medium |
| R06 | Code quality and duplication | Use focused evidence-backed review of Red interfaces/dead paths; no blanket refactor. | Medium |
| R07 | Shared UI performance/accessibility | Measure actual render/interaction, contrast, focus, viewport/zoom, network errors; prioritize verified issues. | Medium |
| R08 | Dependency/security audit | Inspect locks and known advisories, reachability, build reproducibility; no forced upgrades. | High |
| R09 | Documentation consistency | Update outdated README/PROGRESS/architecture only after actual behavior verified; preserve historical reports and Red plans. | High |

If any item blocks the approved integrated acceptance before Blue completion, document concrete failure, smallest compatibility fix and impact, obtain owner approval; do not convert backlog into automatic Red redesign. No tasks checked off here.
