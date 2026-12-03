# Architecture — additive Red–Blue application

## System context
Same React dashboard and FastAPI app; local authenticated operator. Existing Red runtime and durable journal remain unchanged except specifically approved necessary compatibility integration. Central Orchestrator is a top-level coordinator, not a second Red policy engine. Blue owns its workflow state, authorization, scheduling and investigation outcomes. Existing Red APIs and direct Red-only entry retain their semantics. No arbitrary user-specified URLs, shell commands or target paths. All operations bound to registered lab and immutable scopes.

```mermaid
flowchart TD
 UI[Existing MARS UI] --> API[Existing FastAPI plus Blue routes]
 API --> CO[Central Orchestrator]
 CO --> R[Existing Red runtime]
 CO --> B[Blue workflow]
 R -->|confirmed persisted data-only handoff| B
 B --> M[Monitoring]
 B --> T[Triage]
 B --> A[Code analysis]
 B --> P[Patch generation]
 B --> V[Patch verification]
 CO --> POL[Authorization and remediation policy]
 B --> DB[Blue durable jobs and records]
 CO --> X[Restricted operation gateway]
 X --> G[Independent target Git store]
 X --> L[Disposable candidate lab]
 V --> O[Protected external verifier]
 O --> L
 M -->|read-only events| RL[Original Red lab]
```

The arrows express coordination, not shared privileges. Red's existing worker still enforces Red policy. A cross-team admission seam must account for existing Red-only starts as well as integrated starts, without rewriting Red stages; qualify before choosing the minimal boundary extension. Do not allow Blue to reset a baseline in use by Red. Heavy verification concurrency one initially, lightweight analysis/monitoring where safe. Approval waits release heavy resources and retain immutable artifacts. Prefer single-process application and one Blue worker with durable lease; do not introduce message broker or cross-process agent protocols. Untrusted build/test/tool execution is isolated separately.

## Agent contracts (logical, typed, not network microservices)
All receive immutable references to session/scope and relevant artifacts, plus budget/operation context from orchestrator. No role receives raw command execution, broad filesystem or authorization authority. Result envelope: schema version, operation ID, actor/stage, input identity/digest, status, reason code, evidence references, bounded measurements, output identity. Validate outputs before persistence or next stage. Status: succeeded, failed, inconclusive, blocked, cancelled; unsupported/ambiguous are typed domain outcomes, not exceptions. Use Pydantic frozen extra-forbid boundary models following existing contracts. Return structured result; explicit side-effect adapters only.

| Role | Inputs | Outputs / invariant |
|---|---|---|
| Monitoring | Registered sources, session interval, cursor, source identity | Normalized observations, source coverage/cursor, dropped/malformed counts; never confirms vulnerability or writes code |
| Triage | Observations, registered endpoint/test metadata, separately imported Red evidence | Alert group, classification, severity, confidence/evidence reasons, investigation, request for bounded confirmation; no autonomous scope grant |
| Code analysis | Confirmed finding, authorized snapshot, operational route metadata, qualified scanner output | Candidate source locations/function/range, evidence-linked root cause, applicability/ambiguity; no access to answer-bearing manifests |
| Patch generation | Independently localized root cause, snapshot, qualified strategy, bounded attempt | Candidate branch identity, source diff, generated test specification/artifact, applicability rationale; no trusted test modification or acceptance |
| Patch verification | Exact candidate digest and snapshot, independent expected outcomes, protected tests, authorized lab identity | Per-gate report and independently observed results; no writes to candidate source, approval or Git refs |

Supporting modules: central coordination, Blue policy, state/queue, source snapshot, candidate repository, execution gateway, evidence, risk/approval, verification. Use small high-level interfaces; avoid one wrapper per function. Agent code must not depend on API or UI. Candidate environments have no direct control-plane state access.

## Source and handoff
Existing `PendingHandoffDTO` is data-only; `services/red_evidence_store.py` creates append-only handoffs for confirmed persisted findings and finalizes them atomically. Blue imports eligible records via read interface and validates scope, confirmation status, target registry, evidence digest and assessment terminal status. Do not mutate/acknowledge Red records. Unique import key `(blue_session_id, red_assessment_id, finding_id)`; a separate authorized session may investigate the same record. Retain protected minimal evidence copy and source refs; avoid leaking answer-bearing metadata. Existing registry fingerprint hashes serialized configuration, not runtime source. For provenance create manifest of allowed source tree (canonical paths, modes, content hashes), origin commit/tree, build context/image digest, runtime identity; verify before analysis, verification and commit. Reject dirty/unproven source by default or use an explicitly authorized captured immutable snapshot after qualification; never silently switch revisions. Historical finding without provenance remains data-only until fresh authorized baseline confirmation. Reproduce original registered test on baseline; correlate exact receipt to snapshot. Evidence of another source revision is not proof about the current source.

## State model
Use explicit validated transitions and stable IDs, never infer lifecycle from percentages. Separate session, investigation, attempt, candidate, report, approval and commit states.

| Aggregate | State path (normal) | Exceptional states |
|---|---|---|
| Integrated workflow | configured → authorized → Red running/Blue monitoring → Red terminal eligible → Blue active → awaiting review if needed → completed | failed, cancelled, blocked, completed with limitations |
| Blue session | created → authorized → queued/running → waiting for manual/review → running → terminal | cancelling, cancelled, failed, blocked/quarantined, completed with limitations |
| Investigation | observed/alerted → triage → confirmation pending → confirmed → analysis → remediation | unconfirmed, dismissed with reason, ambiguous, unsupported, unresolved |
| Attempt | queued → running → candidate generated → verification → terminal | failed, blocked, cancelled, inconclusive |
| Candidate | generated → verifying → verified → accepted → committing → committed | rejected, invalidated, verification failed/inconclusive, commit failed/recovery required |
| Combined candidate | assembly → verified → acceptance → committed (if authorized) | conflict, partial coverage, failed/inconclusive |

Manual mode pauses before meaningful stage commands and acceptance; internal tools still automatically orchestrated. Autonomous mode schedules eligible next actions under same scope, only auto-accepts authorized low-risk valid candidates. No automatic scope expansion or reauthorization. Session terminal status is a rollup; waiting reviews are nonterminal; cancelled work never auto-resumes. Preserve completed operations and evidence; distinguish technical outcomes and workflow state. Terminal with limitations does not imply target safe. Each root cause keeps attempt history; only one active candidate attempt per cause initially.

## Persistence and operations
Proposed Blue-owned separate SQLite database adjacent to existing runtime state (qualify location/config and backup; do not migrate Red DB). Local filesystem, foreign keys, bounded transactions, unique keys, explicit schema versions, busy handling, appropriate journaling/durability verified on target OS. Immutable records for authorization revisions, observations, finding links, snapshots, candidates, reports, approval events, commit records. Mutable current-state projection with monotonic revision, durable append-only transition audit. Evidence files content-addressed or manifest-addressed in a control-plane-owned directory, atomic write/rename; validate type/size/hash before reference; reconcile orphan artifacts safely. Never put credentials in state. Export only authorized sanitized records.

Entity relations (proposed schema, not mandatory table count): Workflow 1→0/1 Red assessment and 1→1 Blue session; Red assessment may link many Blue sessions. Session 1→many observations/alerts/investigations/jobs/events; investigation many→many confirmed findings; root cause links grouped findings with evidence; root cause 1→many attempts (<=3 distinct candidates); attempt 0/1 candidate; candidate 1→many immutable reports, exactly one applicable report for acceptance; approval/commit records reference exact candidate+report+scope+policy. Source snapshot referenced by every relevant result. Combined candidate has explicit member candidate IDs and coverage set. Job key `(session, stage, subject, input_version, attempt)` unique; intent before side effect, lease owner/expiry, compare-and-set state transitions, bounded infrastructure retries, recovery states. Git commit operation key unique and persisted; reconcile exact branch/ref/tree/parent/digest after crash; no duplicate commits or blind retry. Revocation, expiry, cancellation and current policy rechecked before side effects. Audit records not writable by candidate.

## API and UI interface design (provisional routes; preserve existing contracts)
Reuse existing local auth and Origin/CSRF patterns; safe GET requests are read-only. Suggested `/api/blue/sessions` list/create, `/{id}` read, `/commands` validated command submission (start/advance/confirm/cancel/retry), `/investigations/{id}` and `/candidates/{id}` read; candidate-scoped approval command (accept/reject/request retry), `/evidence/{opaque_id}` sanitized authorized read, `/exports/{id}` bounded export; integrated workflow create/read/command endpoints. Check actual prefix/conventions in console.py before implementing. No client-controlled filesystem path, raw URL or command. Commands carry expected revision, idempotency key, typed IDs, reason where required; 401 unauthenticated, 403 unauthorized, 404 unknown, 409 stale/conflict, 422 invalid, 429 budget/rate. Use existing error convention where compatible. Return accepted/queued with operation ID; never imply completion. Read model includes state, revision, next permitted actions/reasons, timestamps, counts, coverage, pending operations, evidence refs; paginate events/history. Poll persisted revisions using existing patterns, recover after refresh; no optimistic success for security actions. Authorization checked on every server operation, not just browser buttons.

## Test seams
Prefer highest real behavior seam: app factory authenticated command/read → durable queue → actual role logic with bounded fake runner for offline tests; reuse existing Red runtime test pattern. Pure risk and applicability tests through public interfaces. Real local candidate build/replay, independent verifier and crash boundaries in separately authorized integration suite. Browser tests consume actual persisted state; synthetic QA labelled non-live. No implementation or test execution implied by this document.
