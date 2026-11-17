# Runtime architecture

One React application and one local FastAPI application serve Overview and Red Team. No research database or model runtime is needed.

```text
React login / Overview / Red history / assessment workspace
  → /api/auth/* and /api/red/*
  → RedCommandService → immutable authorization and durable SQLite queue
  → RedRuntime → reconnaissance → deterministic planning
               → registered controlled execution → independent verification
  → Red state, append-only events, receipts, evidence, findings and coverage
```

## Boundaries

- `backend.app:app` is the canonical ASGI entrypoint. The app factory mounts login/session/logout, `GET /api/health`, Red routes and built static assets.
- `/api/health` returns `{"status":"ok"}` without opening a research database. It is a readiness check, not evidence that Docker or ZAP is available.
- UI navigation has two destinations: Overview and Red Team. Assessment links use `/dashboard/red-team/assessments/{id}`; `?finding={id}` opens assessment-scoped evidence. Retired routes resolve to the not-found view; retired APIs return 404 after authentication where applicable.
- Red commands validate JSON, origin, CSRF, identifiers, authorization and prerequisites. They only persist/queue work. Browser-supplied URLs, commands, tool arguments and evidence paths are not accepted.
- A single local worker drains the durable queue. Manual and Autonomous modes use the same workers and policy. Queue leases, target serialization, cancellation and restart recovery prevent unsafe duplicate execution.
- The trusted registry and Standard policy own target, methods, classes, templates and budgets. Scanner observations are candidates, not execution approval.
- The controlled executor sends only registered HTTP steps. The separate verifier evaluates bound raw results using deterministic registered oracles; a scanner alert alone cannot confirm a finding.
- The default local lab and standalone isolated acceptance lab have distinct resource identities. ZAP uses the confined on-demand overlay and request gate.

## Persistence and compatibility

Red state lives in `~/.local/state/mars/red_assessments.sqlite3`; its evidence directory is adjacent. Reads do not create missing databases. Command IDs are idempotent only when the immutable payload agrees. Historical receipts, plans and evidence remain readable.

Serialized target fields, including legacy source/patch metadata, remain solely because existing authorization fingerprints include the exact registered target representation. They grant no source-write, patch or model authority. Pending Blue handoff descriptors remain data-only compatibility records; there is no Blue worker.

The three-counter `ExecutionLimits` contract bounds registered HTTP requests, attempts and runtime; model/patch counters and all experiment configuration code are removed. Current Red Standard authorization/queue budgets retain their existing serialized shape.
