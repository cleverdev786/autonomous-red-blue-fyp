# MARS simplification

Approved scope: authentication, Overview, tool-driven Red and its controlled lab.
All three phases completed in order; no commits, pushes, live scans, Docker builds or destructive runtime changes performed. The pre-existing deletion of `agents.md` remains untouched.

- [x] Phase 1: remove retired UI/API surfaces and model/research startup coupling.
- [x] Phase 2: extract retained contracts; remove obsolete Python and dependencies.
- [x] Phase 3: consolidate retained tests, documentation and frontend code; verify and recount.

## Measured result

Physical lines include comments/blanks. Counts cover existing tracked files plus newly added source/docs, excluding ignored/generated artifacts, environments, dependencies and binary media. Baseline is the pre-implementation audit (103,023 lines); both counts include lab tests and frontend fixtures. Preserved archival datasets/results are outside these source/test/documentation categories.

| Category | Before | After | Removed |
|---|---:|---:|---:|
| Python implementation/scripts | 44,466 | 13,141 | 31,325 |
| Python tests/helpers including lab | 32,632 | 10,651 | 21,981 |
| Frontend implementation/fixtures | 6,528 | 3,512 | 3,016 |
| Frontend checks/shared loader | 1,181 | 772 | 409 |
| Markdown documentation | 18,216 | 891 | 17,325 |
| **Total** | **103,023** | **28,967** | **74,056** |

Reduction: **71.9%**. Direct Python dependencies: 6 → 5. Isolated runtime lock: 33 → 30 packages (GitPython/gitdb/smmap removed). No replacement dependency or test framework added; SQLAlchemy remains for the lab.

## Verification actually run

- Phase 1: frontend tests/build; 94 affected Python cases across focused runs and the standalone SPA boundary test passed. Startup and health no longer need models/research state.
- Phase 2: full Python/lab suite 505 passed, three live Docker cases skipped; Ruff and all three Compose configurations passed. Build-input positive/negative tests passed. A focused API → durable queue → actual runtime regression uses an injected synthetic command runner and checks pre-authorization denial, confirmation/receipts and tool failure.
- Final Phase 3: **504 Python/lab tests passed, 3 skipped** (135.99 seconds). One redundant forwarding test was removed during consolidation. Unique authorization, tampering, budgets, stale plans, concurrency, cancellation, recovery and history-deletion cases remain.
- Final Ruff, frontend's 10 npm checks, TypeScript/production Vite build and `git diff --check` passed. Default, standalone isolated and ZAP-overlay Compose configuration validation passed; shell syntax checks passed.
- Offline wheel built successfully with the host's installed setuptools/wheel (the project venv lacks setuptools). Inspected wheel: retired packages absent; frontend assets and target registry present. No package was downloaded or installed to perform this check.
- Compared current target JSON serialization with the pre-change `TargetDefinition`: identical. Target configuration, stored DTO schema modules and lab source/scenario bytes remain unchanged; no data migration performed. Store restart/read and evidence tests passed. Existing user runtime databases were not opened or modified.
- Remaining Markdown local links resolve. No imports of removed model/research/storage/Git packages and no imports between test modules remain.

## Browser verification

Used a disposable local app with synthetic login/assessment/evidence state and its security worker disabled, plus the existing Vite-only write-blocking fixture harness. No real assessment ran.

Verified login → Overview → Red history → saved assessment workspace → finding dialog; only Overview/Red navigation remains. At 390px, mobile Menu opens with keyboard focus on Close, Escape returns focus to Menu and releases main-content inertness; navigation reaches the saved workspace. Evidence dialog opens by keyboard and Escape returns focus to the finding. Desktop and narrow screenshots were inspected. Logout returned to the login form. Browser console for the seeded application contained no errors/warnings.

Axe checks reported zero violations across nine desktop light states and narrow dark states (workspace, setup, dashboard, autonomous, empty, error, loading, overview and login), plus evidence/history dialogs. Some narrow table and dialog contrast checks remained incomplete because of overlapping layers; token contrast checks passed and screenshots/computed colors were inspected. This is not a claim that every accessibility check was automatically decidable. Historical Firefox zoom/forced-colors matrices were not rerun.

The audit surfaced a synthetic-harness defect: rendering its audit result recreated history rows and dismissed confirmation. Memoizing fixture history rows fixed it. Rechecked keyboard opening, initial Cancel focus, Escape focus return, active-record selection denial and deleting only an in-memory completed fixture. Shared optional Firefox startup now lives in `verification/browser_support.py`; those optional Marionette scripts were not executed in this run.

Screenshots/audit output were saved outside runtime data under the Codex visualization directory and `/tmp/mars-final-browser-audits.json`.

## Compatibility retained and limits

Legacy target source/patch fields and `PatchLimits` remain as inert serialized metadata because existing target/authorization fingerprints include them. Legacy reason-code values and pending-handoff DTOs remain readable data contracts; no model, patch or Blue execution remains. The old independently pinned 33-wheel provenance evidence is still verified in full; the runtime lock is its exact 30-wheel subset. External evidence was not rewritten. A stale Compose source fingerprint was updated only after checking isolation-only configuration deltas.

Preserved datasets, recorded results, non-Python experimental assets, runtime databases/evidence, external model files and useful historical Red UI evidence. Documentation now points to the retained [acceptance criteria](plan.md), [setup](../README.md), [architecture](../docs/ARCHITECTURE.md), [safety](../docs/SAFETY.md) and [operating guide](../docs/RED_TEAM_RUNBOOK.md).

**Skipped:** the three opt-in live Docker acceptance cases (T34, T35, live receipt), actual image build/runtime admission and live lab reset/isolation operations. A modified checkout requires newly authorized source/build provenance before those live gates. Offline success does not certify a new live security run.
