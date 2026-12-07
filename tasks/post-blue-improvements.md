# Deferred Red Team and Overview improvement backlog

**Not in approved Blue implementation scope.** Owner requested identification of potential improvements for consideration after Blue completion. The backlog includes prior observations and explicitly documented fixture findings. Re-audit the actual branch and prioritize after integrated acceptance. Required integration blockers are handled separately under Q103 with owner approval for minimal change.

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
| R10 | Red assessment history target ID overlap | During the application-wide UI/UX improvement phase, reproduce the [B63 fixture finding](blue-team/todo.md#b63--application-regression-and-ui-acceptance) in the existing `dashboard/qa.html?surface=dashboard` QA view. At 1440 CSS pixels in both themes, `fixture-target-with-a-long-registered-name` overlaps the adjacent Mode text by about 50 pixels. Keep both values readable and verify both themes and representative viewport widths with a long ID. | Medium |
| R11 | Shared mobile shell horizontal overflow | The [B50 normal-console check](blue-team/todo.md#b50--professional-blue-workspace-and-setup) found page-level horizontal scrolling at 320 CSS pixels with classic scrollbars. The shared body minimum exceeds the available width when a vertical scrollbar is present. The Blue history cards fit within the visible width. During the application-wide UI/UX phase, verify that the shell fits the available width across Overview, Red and Blue with classic scrollbars in both themes. | Medium |
| R12 | Shared sidebar subtitle contrast | The [B51 normal-console check](blue-team/todo.md#b51--monitoring-and-investigation-workspace) measured 2.3:1 contrast for the light-theme “Security workspace” subtitle (`#91a1ba` on `#edf1f5`). During the application-wide UI/UX phase, verify at least 4.5:1 for the subtitle in both themes on the desktop sidebar and mobile drawer across Overview, Red and Blue. | Medium |

If any item blocks the approved integrated acceptance before Blue completion, document concrete failure, smallest compatibility fix and impact, obtain owner approval; do not convert backlog into automatic Red redesign. No tasks checked off here.
