# Code structure and separation of concerns

Reference checkout 5d9c5d4. Paths below distinguish inspected existing seams from proposed additions. Recheck branch and callers before editing. Do not create every suggested file up front; split only for meaningful responsibilities and test seams. Follow root AGENTS.md. No new architecture framework.

## Existing seam inventory
| Existing file or area | Reuse / restriction |
|---|---|
| `backend/app.py`, `dashboard/api/console.py` | Existing app factory/lifecycle; register Blue coordinator/router additively; preserve Red-only behavior |
| `dashboard/api/local_auth.py`, `red_operator.py` | Reuse auth and request security; do not change Red endpoint semantics; inspect deletion/admission integration |
| `orchestrator/red_team_flow.py`, `policy_engine.py`, `limits.py` | Existing Red stage/policy/limits; reuse concepts and safe common types; no rewriting or expanding Red scope |
| `services/red_runtime.py`, `red_assessment_supervisor.py`, `red_assessment_queue.py`, `red_assessment_recovery.py` | Existing Red implementation; read or invoke supported interfaces; do not force Blue into Red job schemas |
| `services/red_assessment_store.py`, `red_evidence_store.py`, `red_read_service.py` | Read existing persisted handoffs and receipts through interface; no mutation of append-only records |
| `services/target_registry.py`, `schemas/targets.py`, `config/targets/vulnerable-store.json` | Registration and allowed source/roots/tests; legacy limits/fingerprint unchanged |
| `services/controlled_executor.py`, `security_tests/registry.py`, `infrastructure/executor/run_verification_test.py` | Qualify registered test reuse through Blue-bound candidate host identity; no arbitrary network endpoints |
| `services/isolated_compose_executor.py`, `lab_isolation.py`, `compose.isolated.yaml` | Reuse provenance and isolation behavior if compatible; fixed resource names not suitable unchanged |
| `verification/functional.py`, `schemas/verification.py` | Fixed eight legitimate behavior checks and result types; fixed address must be qualified or isolated alias used; no Red behavior change |
| `dummy_apps/vulnerable_store/app/structured_logging.py`, `reset.py`, `seed.py`, `scenario_routes.py` | Read source, baseline reset and log schema; protect reset/seed/oracles; runtime patch only isolated copies |
| `dummy_apps/vulnerable_store/scenarios/`, trusted baseline tests | Protected evaluator assets; do not expose answer-bearing manifests to agents |
| `dashboard/frontend/src/App.tsx`, `routes.ts`, `api.ts`, `overview/OverviewPanel.tsx` | Minimal shell/route/API/Overview integration; Red screens untouched |
| `dashboard/frontend/src/tokens.css`, `ui.tsx`, `components/ui/`, `verification-ui.tsx`, CSS | Reuse visual tokens and compatible UI primitives; avoid global changes affecting Red |
| `dashboard/frontend/check-*.cjs`, `test-support.cjs`, `tests/*_support.py` | Existing test conventions, regression suite; add targeted Blue checks |

## Proposed file map (only create when task needs it)
| Path / module | Owns | Task group |
|---|---|---|
| `agents/blue/monitoring.py` | source reading, normalization and coverage | B30–B32 |
| `agents/blue/triage.py` | classification, grouping, confirmation eligibility | B33–B35 |
| `agents/blue/code_analysis.py` | localization, evidence and applicability candidates | B15 |
| `agents/blue/patch_generation.py` | strategy selection and candidate/test proposal; private strategies colocated until complexity warrants split | B17–B18,B24–B25 |
| `agents/blue/patch_verification.py` | invoke protected verifier and return report | B19 |
| `agents/blue/contracts.py` | role result contracts if not adequately covered by schemas | B10 |
| `orchestrator/central.py` | integrated coordination/admission, not Red internal logic | B40 |
| `orchestrator/blue_team_flow.py` | explicit state transitions, stage eligibility | B10,B41 |
| `orchestrator/blue_policy.py` | scope checks, budget admission, hard deny reasons | B10,B16 |
| `schemas/blue_team.py`, `schemas/blue_team_state.py` | API/agent/domain contracts; split queue/remediation schemas only as needed | B10–B13 |
| `services/blue/sessions.py`, `queue.py` | session lifecycle, typed durable jobs, lease/recovery; split recovery if necessary | B10–B13,B42 |
| `services/blue/investigations.py`, `evidence.py` | investigation grouping, provenance and protected artifacts | B13,B15,B33 |
| `services/blue/source_snapshot.py` | canonical manifests, authorized source import | B14 |
| `services/blue/candidate_repository.py` | independent Git repo, branch/ref intent and commit reconciliation | B16,B23 |
| `services/blue/remediation_policy.py` | risk decisions and approval lifecycle (not tool execution) | B20–B22 |
| `infrastructure/blue/candidate_executor.py` | restricted build/run/reset/cleanup, identity verification | B04,B14,B19,B45 |
| `infrastructure/blue/analysis_adapter.py`, `monitoring_adapter.py` | fixed tool invocation, normalized result, timeouts | B03,B06,B31 |
| `verification/blue_verification.py` | trusted gate orchestration, test outcomes and evidence | B05,B19,B44 |
| `config/blue/policy.json`, `remediation_rules/` | versioned qualified policy and local rules (no arbitrary runtime rule entry) | B03,B04,B20 |
| `compose.blue.yaml`, dedicated trusted Dockerfile(s) | candidate runtime and verifier; distinct projects; no existing Red Compose mutation | B04 |
| `dashboard/api/blue_operator.py`, `integrated_workflow.py` | typed auth-protected read/command routes | B12,B40 |
| `dashboard/frontend/src/blue/api.ts`, `BlueDashboard.tsx`, `SessionSetup.tsx`, `SessionWorkspace.tsx` | Blue data and primary workflows | B12,B50 |
| `dashboard/frontend/src/blue/MonitoringView.tsx`, `InvestigationWorkspace.tsx` | observations/alerts/source progress | B51 |
| `dashboard/frontend/src/blue/PatchReview.tsx`, `VerificationReport.tsx`, `ApprovalQueue.tsx` | evidence, diff and approval | B52–B53 |
| `dashboard/frontend/src/blue/components/`, `blue.css` | shared Blue-only primitives/styles only when needed | B50–B55 |
| `tests/blue/`, `dashboard/frontend/check-blue*.cjs` | focused offline tests, live opt-in tests, frontend regression | all tasks |
| `experiments/blue/` or existing compatible non-runtime location | frozen manifests, small harness and export analysis; protected inputs separate | B70–B72 |

## Dependencies and ownership rules
UI → API → orchestration/read modules → domain roles/policy/state → restricted adapters. Schemas contain data/validation only. Orchestrator schedules and authorizes, never implements SQL repair or tool parsing; agents decide domain-specific outcomes, never direct Docker/Git privilege. Verification sees read-only candidate and independent oracle; no dependency on generator implementation. Risk policy reads verified report, never rewrites it. Persistence owns transactions and stable identity, no tool execution in transaction. Tool adapters return bounded results; never decide acceptance. Frontend does not calculate authoritative risk or authorize. Prevent circular imports and duplicate authoritative state. Use stdlib/Pydantic/installed primitives first; no abstract base classes/factories unless actual variation or security boundary. Test through behavior seams, not private internals. One deep module can have private helpers; don't create dozens of pass-through wrappers. Candidate runtime cannot mount control plane or main Git metadata.

## Controlled integration allowlist
Minimal changes to app factory, shell/routes, Overview, shared admission/deletion seam only where justified. Existing Red stages, policies, test IDs, registry fingerprint, default endpoints, old plans and evidence protected. Existing `agents.md` defers Blue; seek explicit narrowly scoped owner-approved clarification before source changes (case-sensitive files `AGENTS.md` and `agents.md` both exist in bundle; Windows checkout may be a blocker). Do not edit repository instructions silently. Any existing behavior change needs owner approval per Q103. Existing code structure is evidence, not permission to modify it.
