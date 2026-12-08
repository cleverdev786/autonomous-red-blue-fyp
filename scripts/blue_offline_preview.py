"""Generate and publish a MARS offline preview bundle from fixed qualification cases."""

import argparse
import getpass
import os
import subprocess
import sys
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import TypeAdapter, ValidationError

from dashboard.api.local_auth import LoginCommand, authenticate
from dashboard.api.local_credentials import MAX_PASSWORD_LENGTH, load_login
from services.blue.offline_previews import (
    BundleStore,
    CasePreview,
    PreviewUnavailable,
    preview_directory,
)

_CASES = TypeAdapter(tuple[CasePreview, CasePreview, CasePreview])
_PROJECT = Path(__file__).resolve().parents[1]


def build_in_sandbox() -> tuple[CasePreview, CasePreview, CasePreview]:
    with TemporaryDirectory(prefix="mars-preview-") as folder:
        fixture = Path(folder) / "preview-documents"
        fixture.mkdir()
        (fixture / "note.txt").write_text("Offline qualification example.\n")
        completed = subprocess.run(
            [
                "bwrap",
                "--unshare-user",
                "--unshare-net",
                "--unshare-pid",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--tmpfs",
                "/run",
                "--ro-bind",
                folder,
                "/tmp",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                sys.executable,
                "-B",
                "-m",
                "scripts.blue_offline_preview",
                "--worker",
            ],
            cwd=_PROJECT,
            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
            capture_output=True,
            timeout=30,
            check=False,
        )
    if completed.returncode:
        raise PreviewUnavailable
    return _CASES.validate_json(completed.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-owner-approval", action="store_true")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        from infrastructure.blue.offline_preview_cases import CASES, analyze_case

        cases = tuple(analyze_case(item.family, item.blob, item.digest) for item in CASES)
        sys.stdout.buffer.write(_CASES.dump_json(cases))
        return
    if not args.confirm_owner_approval:
        parser.error("--confirm-owner-approval is required to publish an offline bundle")
    configured = load_login()
    if configured is None:
        parser.exit(1, "MARS local credentials are unavailable.\n")
    owner = configured[0].username
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass(f"Publish offline preview as {owner}. MARS password: ")
        if (
            not 1 <= len(password) <= MAX_PASSWORD_LENGTH
            or authenticate(LoginCommand(username=owner, password=password)) is None
        ):
            parser.exit(1, "MARS authorization failed.\n")
        cases = build_in_sandbox()
        bundle = BundleStore(preview_directory(Path.home() / ".local/state/mars")).publish(
            owner, cases
        )
    except (
        PreviewUnavailable,
        OSError,
        subprocess.SubprocessError,
        ValidationError,
        EOFError,
        KeyboardInterrupt,
        getpass.GetPassWarning,
    ):
        parser.exit(
            1, "Offline preview could not be published. Check the qualified tool environment.\n"
        )
    print(f"Published offline preview {bundle.bundle_id}")


if __name__ == "__main__":
    main()
