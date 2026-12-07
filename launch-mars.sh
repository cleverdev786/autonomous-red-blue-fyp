#!/usr/bin/env bash
# Start the local-only MARS dashboard and its registered Docker lab.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
    PYTHON="$ROOT/.venv/bin/python"
else
    PYTHON="$(command -v python3)"
fi
export PYTHONDONTWRITEBYTECODE=1
if (( $# > 1 )); then
    echo "Usage: $0 [--rebuild|--setup-credentials|--reset-password]" >&2
    exit 2
fi
case "${1:-}" in
    --setup-credentials) exec "$PYTHON" -m dashboard.api.local_credentials setup ;;
    --reset-password) exec "$PYTHON" -m dashboard.api.local_credentials reset-password ;;
    --help) echo "Usage: $0 [--rebuild|--setup-credentials|--reset-password]"; exit 0 ;;
    ''|--rebuild) ;;
    *) echo "Unknown option. Run $0 --help." >&2; exit 2 ;;
esac
if ! "$PYTHON" -m dashboard.api.local_credentials check; then
    if [[ ! -t 2 ]] && command -v zenity >/dev/null 2>&1; then
        zenity --error --text="Configure MARS sign-in from a terminal with ./launch-mars.sh --setup-credentials. See docs/OPERATOR_CONSOLE.md." || true
    fi
    exit 1
fi
if ! "$PYTHON" -c 'import fastapi,uvicorn,sqlalchemy,pydantic' >/dev/null 2>&1; then
    if command -v zenity >/dev/null 2>&1; then
        zenity --error --text="MARS needs the project's Python dependencies. Follow docs/OPERATOR_CONSOLE.md." || true
    fi
    exit 1
fi
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/sentinel-fyp"
PID_FILE="$STATE/operator.pid"
mars_ready() {
    "$PYTHON" -c 'import json,urllib.request; x=json.load(urllib.request.urlopen("http://127.0.0.1:8090/api/health",timeout=0.5)); assert x=={"status":"ok"}' >/dev/null 2>&1
}
open_mars() {
    [[ "${MARS_NO_BROWSER:-0}" == "1" ]] && return 0
    if command -v xdg-open >/dev/null 2>&1; then
        xdg-open http://127.0.0.1:8090/dashboard/ >/dev/null 2>&1 || true
    fi
}
# Keep the complete registered Docker lab available on each normal MARS launch.
# ZAP remains an explicitly approved, short-lived profile and is never started here.
if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is required to start the complete MARS development stack." >&2
    exit 1
fi
build_options=(--build)
if [[ "${1:-}" != "--rebuild" ]]; then
    if ! local_image="$(docker image ls --quiet fyp-red-blue-lab:local)"; then
        echo "MARS could not check for the local lab image." >&2
        exit 1
    fi
    if [[ -n "$local_image" ]]; then
        build_options=(--no-build --pull never)
    fi
fi
if ! docker compose -f "$ROOT/compose.yaml" up -d "${build_options[@]}" --wait; then
    echo "MARS Docker lab could not be started; review docker compose ps." >&2
    exit 1
fi
# Reusing an existing verified localhost service must not launch a second process.
if mars_ready; then
    open_mars
    exit 0
fi
mkdir -p "$STATE"
chmod 700 "$STATE"
LOG="$STATE/operator.log"
"$PYTHON" -m uvicorn backend.app:app --host 127.0.0.1 --port 8090 --no-access-log >>"$LOG" 2>&1 &
SERVER_PID=$!
umask 077
printf '%s\n' "$SERVER_PID" > "$PID_FILE.tmp"
mv -f -- "$PID_FILE.tmp" "$PID_FILE"
cleanup() {
    if [[ -f "$PID_FILE" && ! -L "$PID_FILE" && "$(<"$PID_FILE")" == "$SERVER_PID" ]]; then
        rm -f -- "$PID_FILE"
    fi
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
for _ in {1..30}; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "MARS could not start. Review $LOG" >&2
        exit 1
    fi
    if mars_ready; then
        open_mars
        wait "$SERVER_PID"
        exit $?
    fi
    sleep 1
done
echo "MARS did not become ready. Review $LOG" >&2
exit 1
