"""Per-install operator verifier storage and terminal-only credential management."""

from __future__ import annotations

import argparse
import fcntl
import getpass
import hashlib
import json
import os
import secrets
import stat
import sys
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_USERNAME_LENGTH = 100
MAX_PASSWORD_LENGTH = 200
_MIN_NEW_PASSWORD_LENGTH = 15
# Use the existing .env.* exclusions for both stored and staged verifier data.
_FILE = ".env.mars-credentials.json"
_MAX_BYTES = 4096
_ENV = ("MARS_LOGIN_USERNAME", "MARS_LOGIN_PASSWORD_SALT", "MARS_LOGIN_PASSWORD_HASH")


class CredentialInputError(ValueError):
    """A safe diagnostic for an incomplete or conflicting terminal operation."""


@dataclass(frozen=True, repr=False)
class LoginVerifier:
    username: str
    salt: str
    digest: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.username, str)
            or not self.username.strip()
            or not self.username.isprintable()
            or len(self.username) > MAX_USERNAME_LENGTH
            or not isinstance(self.salt, str)
            or not self.salt.strip()
            or not isinstance(self.digest, str)
            or len(self.digest) != 128
            or len(bytes.fromhex(self.digest)) != 64
        ):
            raise ValueError("Invalid local credentials.")

    def encode(self) -> bytes:
        return json.dumps(vars(self), ensure_ascii=True, sort_keys=True).encode()


def hash_password(password: str, salt: str) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)


@contextmanager
def _directory(*, create: bool = False):
    path = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config") / "mars"
    if not path.is_absolute():
        raise ValueError("Use an absolute XDG_CONFIG_HOME.")
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("The MARS credential directory must be owner-private.")
        yield directory
    finally:
        os.close(directory)


def _read(directory: int) -> LoginVerifier:
    fd = os.open(_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > _MAX_BYTES
        ):
            raise ValueError("Unsafe MARS credential file.")
        raw = source.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise ValueError("Invalid local credential size.")
        return LoginVerifier(**json.loads(raw))


def load_login() -> tuple[LoginVerifier, bytes | None] | None:
    """A configured environment takes precedence as a complete credential set."""
    try:
        if any(key in os.environ for key in _ENV):
            return LoginVerifier(*(os.getenv(key, "") for key in _ENV)), None
        with _directory() as directory:
            verifier = _read(directory)
        return verifier, hashlib.sha256(verifier.encode()).digest()
    except (OSError, RuntimeError, TypeError, ValueError):
        return None


def _save(directory: int, verifier: LoginVerifier) -> None:
    temporary = f"{_FILE}.{secrets.token_hex(16)}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as destination:
            os.fchmod(destination.fileno(), 0o600)
            destination.write(verifier.encode())
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, _FILE, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _change_credentials(*, reset: bool) -> None:
    if any(key in os.environ for key in _ENV):
        raise CredentialInputError(
            "Unset the MARS_LOGIN_* overrides before managing stored credentials."
        )
    with _directory(create=not reset) as directory:
        # Serialize terminal setup and reset so neither can clobber a concurrent change.
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            current = _read(directory)
        except FileNotFoundError:
            current = None
        if reset and current is None:
            raise CredentialInputError("Set up local credentials before resetting the password.")
        if not reset and current is not None:
            raise CredentialInputError("Local credentials already exist. Use --reset-password.")
        username = current.username if current else input("Operator username: ")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("New password: ")
            confirmation = getpass.getpass("Confirm password: ")
        if (
            password != confirmation
            or not _MIN_NEW_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
        ):
            raise CredentialInputError("Enter matching passwords of 15–200 characters.")
        salt = secrets.token_hex(16)
        _save(directory, LoginVerifier(username, salt, hash_password(password, salt).hex()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "setup", "reset-password"))
    action = parser.parse_args(argv).action
    if action == "check":
        if load_login() is not None:
            return 0
        print(
            "MARS sign-in is unconfigured or unsafe. See docs/OPERATOR_CONSOLE.md.", file=sys.stderr
        )
        return 1
    try:
        _change_credentials(reset=action == "reset-password")
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print(
            "A private terminal is required to complete credential setup or reset.", file=sys.stderr
        )
        return 1
    except CredentialInputError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, RuntimeError, TypeError, ValueError):
        # Parsing and OS errors can include local credential contents or paths.
        print(
            "MARS could not update local credentials. See docs/OPERATOR_CONSOLE.md.",
            file=sys.stderr,
        )
        return 1
    print("MARS local credentials saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
