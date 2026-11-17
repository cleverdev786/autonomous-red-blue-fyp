# MARS

MARS runs registered, tool-driven Red Team assessments against its controlled local Docker lab. The application contains login, Overview and Red Team. No model provider, Blue remediation, patch automation or research dashboard is part of the application.

## Setup and operation

Use Python 3.11–3.14, Node.js/npm, Docker Engine and Docker Compose.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
npm --prefix dashboard/frontend ci
npm --prefix dashboard/frontend run build
./launch-mars.sh
```

The launcher starts the registered lab, waits for health, serves `backend.app:app` on loopback port 8090 and opens `/dashboard/`. It does not load a model or start ZAP. Sign in using the separately supplied local credentials. `./stop-mars.sh` stops the owned dashboard process and Compose project without deleting the named volume.

Overview reads current Red data. Red Team provides registered-target selection, Manual/Autonomous scope review, explicit authorization, four stage controls, cancellation, assessment history, findings, coverage and protected evidence. Opening a page never starts an assessment.

- [Operator runbook](docs/RED_TEAM_RUNBOOK.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Safety and evidence contracts](docs/SAFETY.md)
- [Verification](docs/TESTING.md)
- [Simplification progress](tasks/simplification.md)

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider tests dummy_apps/vulnerable_store/tests
.venv/bin/ruff check agents backend dashboard/api orchestrator schemas services infrastructure verification tests scripts
npm --prefix dashboard/frontend test
npm --prefix dashboard/frontend run build
git diff --check
```

Normal tests use temporary databases, synthetic responses or in-process lab applications. Three explicitly enabled Docker acceptance cases are skipped by default. They require separate authorization; the normal verification command does not run live security tests.

## Preserved data

Frozen datasets, recorded experimental assets/results, runtime databases and evidence are preserved. Historical non-Python assets under `experiments/` are archival inputs/data, excluded from package discovery and the Docker image; they are not executable application features. External model files are untouched and unused.

MARS only enables the registered local target and SQL injection, reflected XSS and path traversal checks. A completed assessment describes work performed; it does not establish application safety.
