# Retained MARS acceptance contract

Implementation changes follow [the three-phase simplification record](simplification.md). This contract retains the current Red/UI requirements after retirement of old research/model/Blue features.

## Application

- Login/session/logout protect APIs with HttpOnly same-site cookies, trusted origins and mutation CSRF. Minimal `/api/health` supports readiness without private metadata.
- Navigation contains Overview and Red Team; retired destinations show not-found. Assessment/finding deep links, back/forward and modified link clicks work.
- Preserve light/dark persistence, mobile drawer inert/focus trap/Escape/focus return, desktop rail, skip link, route heading/title and reduced-motion behavior.
- Loading, empty, denied, unavailable and failed states remain truthful and retryable. Source/receipt hashes stay secondary; unsafe data is never rendered as HTML.

## Red workflow

- Only registered target, SQLi/reflected-XSS/traversal templates and Standard resource bounds. Unknown target/class/method/parameters/destination/budget or forged scope are denied before effects.
- Draft → explicit immutable authorization → Manual stage selection or ordered Autonomous work. Navigation/refresh/preference changes never authorize or execute.
- Recon yields candidates and limitations. Planning selects eligible vetted tests, binds scope/target/surface/plan provenance and records unsupported/exhausted coverage gaps.
- Execution uses only trusted registered operations and bounded tools. Recheck current plan/target/scope, refuse redirects/out-of-scope destinations and persist receipts/evidence.
- Verification is independent and deterministic. Scanner-only/missing/timeout/tampered evidence cannot become confirmed or safe; completion and coverage remain separate.
- Manual and Autonomous share workers/policy. Active mode is immutable; rerun makes dependencies stale; multiple operations require selection where needed. Stop cancels future scheduling and preserves all evidence.
- Durable state, queue leases, idempotency, resource reservations, target serialization, interruption/restart and ambiguous-outcome handling remain tested. No silent duplicate effect/retry.

## History/evidence/UI

- Overview/Red filters use current records; history search/sort/paging, single/bulk terminal-only deletion and active-lease denial remain available.
- Deletion preserves audit/evidence links. Findings expose category/severity/status/provenance and bounded evidence metadata through modal or assessment-scoped link.
- Preserve finding filtering/pagination, supported-vs-unsupported coverage, timeline, four stage controls, command errors and prerequisites.
- Verify narrow/desktop, light/dark, long identifiers, keyboard controls, dialog Escape/focus return, focus visibility, contrast and overflow. Retained UI fixture interactions cannot write to real APIs.

## Lab and delivery

- Preserve baseline normal behavior and intentional scenario tests, registered execution, cancellation, reset evidence precondition, exact baseline restoration and unrelated-resource isolation.
- Docker images/dependencies/source manifests remain pinned and verified; no socket, privilege, host network, public scanner API or unbounded scope.
- Keep stored Red contracts/fingerprints compatible. Preserve data/results/evidence and external model files; no data migration or live security operation during cleanup.
- Each phase runs its affected tests. Final verification includes Python/lab tests, Ruff, frontend tests/build, Compose configuration/isolation and diff hygiene. Live acceptance is opt-in and separately authorized; report skips and limitations.
