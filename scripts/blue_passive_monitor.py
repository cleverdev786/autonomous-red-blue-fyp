"""Trusted-host commands for one passive capture of a qualified Store source."""

import argparse
import getpass
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from dashboard.api.local_auth import LoginCommand, authenticate
from dashboard.api.local_credentials import MAX_PASSWORD_LENGTH, load_login
from infrastructure.blue.monitoring_source import DockerLabMonitoringSource
from services.blue.retained_monitoring import (
    MonitoringDenied,
    MonitoringUnavailable,
    RetainedMonitoring,
    monitoring_db,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--session", required=True, type=UUID, help="Qualified monitor session label"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    authorize = commands.add_parser("authorize", help="Authorize one bounded stdout capture")
    authorize.add_argument("--runtime", required=True, help="Full qualified container ID")
    authorize.add_argument(
        "--minutes", required=True, type=int, choices=range(1, 61), metavar="1–60"
    )
    authorize.add_argument("--confirm-owner-approval", action="store_true", required=True)
    commands.add_parser("capture", help="Collect and retain one bounded snapshot")
    commands.add_parser("revoke", help="Revoke an unused capture grant")
    args = parser.parse_args()
    configured = load_login()
    if configured is None:
        parser.exit(1, "MARS local credentials are unavailable.\n")
    owner = configured[0].username
    store = RetainedMonitoring(monitoring_db(Path.home() / ".local/state/mars"))
    try:
        if args.command == "authorize":
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass(f"Approve passive capture as {owner}. MARS password: ")
            if (
                not 1 <= len(password) <= MAX_PASSWORD_LENGTH
                or authenticate(LoginCommand(username=owner, password=password)) is None
            ):
                raise MonitoringDenied
            expires = datetime.now(UTC) + timedelta(minutes=args.minutes)
            store.authorize(owner, args.session, args.runtime, expires)
            print(f"Passive capture authorized until {expires.isoformat()}")
        elif args.command == "capture":
            report = store.capture(owner, args.session, DockerLabMonitoringSource())
            print(f"Retained capture {report.session_id} ({report.status})")
        else:
            store.revoke(owner, args.session)
            print("Passive capture authorization revoked")
    except (MonitoringDenied, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        parser.exit(1, "No eligible passive capture authorization or source.\n")
    except MonitoringUnavailable:
        parser.exit(1, "The passive capture store is unavailable.\n")


if __name__ == "__main__":
    main()
