# Verification

## Offline suite

Run Python tests through the qualification wrapper inside the caller-provided isolation described in the [Blue verification protocol](../tasks/blue-team/plan.md#existing-verification-commands-recheck-in-actual-checkout). The wrapper clears inherited Red and Blue live-test opt-ins and redirects mutable fixture paths before collection. Select cases within the authorized scope from `tests` and `dummy_apps/vulnerable_store/tests`.

The retained suite covers contracts/policy, auth/API, durable state/evidence, queue/lifecycle, registered execution/ZAP/isolation, and lab baseline behavior. Shared helpers live in `tests/*_support.py`; test modules do not import other test modules. All stores/files are temporary. Synthetic responses are labeled as such and do not establish a live scan result.

`test_red_runtime.py` connects the actual app factory, command API, durable queue, deterministic workers, receipts and independent verification with only the command runner replaced. It tests confirmation, tool failure and denial before authorization. Background scheduling is drained deterministically in the test.

On hosts where the sandbox blocks TestClient portal threads, run the same offline suite in the authorized host environment. Do not remove cases or replace scope checks just to avoid the sandbox restriction.

## Frontend

```bash
npm --prefix dashboard/frontend test
npm --prefix dashboard/frontend run build
npm --prefix dashboard/frontend run dev
```

Checks cover two-route navigation/deep links, request errors/cancellation, login, theme contrast, Red dashboard/history, scope/authorization and stage/evidence behavior. `test-support.cjs` supplies the shared esbuild loader. The Vite-only `/dashboard/qa.html` harness renders synthetic surfaces, blocks writes and runs axe; it is excluded from the production build.

Browser acceptance must check light/dark, narrow/desktop layout, keyboard focus, dialog Escape/focus return, loading/error/empty states and absence of retired navigation. Historical UI evidence remains under `tasks/ui_evidence`; its original results do not certify the simplified checkout. The optional Firefox scripts use `marionette_driver` in an isolated test environment, not a runtime app dependency.

## Explicit live Docker acceptance

Three cases are disabled by default. Only after separate authorization and isolated-lab readiness, enable the specific requested case using `MARS_RUN_T34_E2E=1`, `MARS_RUN_T35_OPERATIONAL=1`, or `MARS_RUN_LIVE_RED_RECEIPT=1`. Read the corresponding test before use; these perform actual registered security tests and, for the operational case, restart only the controlled executor.

Preserve the live-test opt-in gates. Record skipped cases and distinguish in-process/synthetic evidence from actual runtime results. Do not claim a new live acceptance from an old report or an offline test pass.
