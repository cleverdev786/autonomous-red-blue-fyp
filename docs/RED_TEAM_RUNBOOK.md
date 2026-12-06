# Red Team operator runbook

## Start and stop

Build the frontend and install the project's development dependencies as described in [README](../README.md). Set the per-install [local sign-in configuration](OPERATOR_CONSOLE.md#local-sign-in-configuration) in the launcher environment. Run `./launch-mars.sh`, then sign in at `http://127.0.0.1:8090/dashboard/`. No model, research database or operator bearer token is required. `GET /api/health` is the launcher's minimal app readiness endpoint.

The launcher starts only the default registered lab and local dashboard. ZAP remains on-demand. `./stop-mars.sh` verifies its recorded dashboard PID before sending TERM, then stops the default Compose project. The named lab volume is retained; the lab's startup reset initializes its synthetic baseline. Red database/evidence state is separate from that lab volume.

## Assessment journey

1. Open Overview or Red Team and inspect the registered target/history.
2. Choose Manual or Autonomous mode and review the fixed target, SQLi/XSS/traversal classes, allowed methods and Standard budget.
3. Create the draft and explicitly authorize it. Autonomous mode then starts its ordered stages; Manual mode exposes individual stage controls.
4. Follow reconnaissance, planning, execution and verification. Inspect findings, evidence, coverage gaps and the event timeline.
5. Use Stop to cancel scheduling. Rerunning reconnaissance makes dependent plans stale; planning must be repeated before execution.

The active assessment keeps its original mode/authorization. Opening or refreshing a page does not execute work. When multiple operations are eligible, Manual execution requires selecting the operation. A suspected observation is not a confirmed vulnerability.

## Standard profile

The server-owned `config/red_standard.json` limits are 24 HTTP requests, 12 crawl requests, 3 tests, 180 seconds, one parallel operation, depth 2, zero automatic retries, 0.5 CPU core and 512 MiB memory. Browser input cannot increase them.

History supports filtering, sorting, search, pagination and single/bulk deletion of terminal records. Active records/leases block deletion; audit evidence remains available through assessment-scoped finding links.

## State and troubleshooting

- Red state: `~/.local/state/mars/red_assessments.sqlite3`, with adjacent protected evidence directory.
- Launcher PID/log: `${XDG_STATE_HOME:-~/.local/state}/sentinel-fyp/`.
- Check `docker compose -f compose.yaml ps` and `/api/health` separately: app readiness does not prove lab health.
- Origin/CSRF errors require the local app and a current session/challenge. Stale plans require Planning again. Missing evidence must remain unavailable, never reconstructed as successful execution.
- If port 8090 is occupied, identify the owner; do not kill an unrelated process. The stop script refuses a PID that is not its dashboard.

## Explicit live verification and reset

Live acceptance is opt-in and requires task-specific authorization. See [testing](TESTING.md) and [Docker lab](DOCKER_LAB.md). No live scan, reset, image build or data deletion is implied by a code/test cleanup.

Use reset scripts only for deliberately authorized synthetic lab resets. They delete that lab's synthetic state; capture evidence first and never repoint them at another Compose project. Normal shutdown preserves the volume.

A completed or completed-with-limitations assessment records workflow/coverage, not a guarantee that the application is safe.
