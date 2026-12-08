"""Single owner-private bundle for offline strategy qualification results."""

import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from agents.blue.contracts import SourceSite

FAMILIES = ("sqlite", "html", "path")
Family = Literal["sqlite", "html", "path"]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_LIMIT = 128 * 1024


@dataclass(frozen=True, slots=True)
class CaseIdentity:
    path: str
    digest: str
    strategy: str


CASE_IDENTITIES = {
    "sqlite": CaseIdentity(
        "examples/notes.py",
        "e52235862ac17615fdb89898740f5044d26afe5341ef700c791fa4130ea371ba",
        "sqlite-value-binding-v1",
    ),
    "html": CaseIdentity(
        "examples/message.py",
        "fbe18b6db4a72b70970f587cb5173acbe62029aa48373a095b71d4b38c21edf7",
        "html-paragraph-text-encoding-v1",
    ),
    "path": CaseIdentity(
        "examples/documents.py",
        "36abd663fd4b30df05d445245f22885b8199ce85f3b409f91dd4f350c47d75e5",
        "readonly-root-byte-read-v1",
    ),
}


class PreviewUnavailable(Exception):
    """The bundle cannot be safely loaded or stored."""


class CasePreview(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    family: Family
    label: str = Field(min_length=1, max_length=80)
    source_sha256: Digest
    status: Literal["preview", "manual_review"]
    rationale: str = Field(min_length=1, max_length=320)
    strategy: str | None = Field(default=None, max_length=80)
    site: SourceSite | None = None
    diff: str | None = Field(default=None, max_length=24 * 1024)

    @model_validator(mode="after")
    def consistent_result(self):
        if self.status == "preview":
            if (
                not self.strategy
                or self.site is None
                or self.site.file_sha256 != self.source_sha256
                or not self.diff
                or not self.diff.startswith("--- a/")
            ):
                raise ValueError("preview evidence is incomplete")
        elif any(value is not None for value in (self.strategy, self.site, self.diff)):
            raise ValueError("manual review cannot carry a patch")
        return self


class PreviewBundle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    bundle_id: UUID
    owner: str = Field(min_length=1, max_length=256)
    generated_at: AwareDatetime
    cases: tuple[CasePreview, CasePreview, CasePreview]

    @model_validator(mode="after")
    def fixed_cases(self):
        if tuple(item.family for item in self.cases) != FAMILIES:
            raise ValueError("unexpected offline case set")
        for item in self.cases:
            identity = CASE_IDENTITIES[item.family]
            if item.source_sha256 != identity.digest:
                raise ValueError("unrecognized source snapshot")
            if item.status == "preview" and (
                item.site is None
                or item.site.path != identity.path
                or item.strategy != identity.strategy
                or item.diff is None
                or not item.diff.startswith(f"--- a/{identity.path}\n+++ b/{identity.path}\n")
            ):
                raise ValueError("preview did not originate from the approved case")
        return self


def preview_directory(state_dir: Path) -> Path:
    return state_dir / "blue-offline-preview"


class BundleStore:
    def __init__(self, directory: Path):
        self.directory = directory.absolute()

    @contextmanager
    def _private_directory(self):
        try:
            if self.directory.resolve(strict=True) != self.directory:
                raise PreviewUnavailable
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            yield None
            return
        except (OSError, RuntimeError):
            raise PreviewUnavailable from None
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise PreviewUnavailable
            yield fd
        except OSError:
            raise PreviewUnavailable from None
        finally:
            os.close(fd)

    def publish(
        self, owner: str, cases: tuple[CasePreview, CasePreview, CasePreview]
    ) -> PreviewBundle:
        bundle = PreviewBundle(
            bundle_id=uuid4(), owner=owner, generated_at=datetime.now(UTC), cases=cases
        )
        data = bundle.model_dump_json().encode()
        payload = sha256(data).hexdigest().encode() + b"\n" + data
        if len(payload) > _LIMIT:
            raise PreviewUnavailable
        try:
            if self.directory.parent.resolve() != self.directory.parent:
                raise PreviewUnavailable
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        except (OSError, RuntimeError):
            raise PreviewUnavailable from None
        with self._private_directory() as directory_fd:
            if directory_fd is None:
                raise PreviewUnavailable
            temporary = f".preview-{bundle.bundle_id.hex}.tmp"
            fd = os.open(
                temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd
            )
            try:
                with os.fdopen(fd, "wb") as staging:
                    os.fchmod(staging.fileno(), 0o600)
                    staging.write(payload)
                    staging.flush()
                    os.fsync(staging.fileno())
                os.replace(
                    temporary, "latest.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd
                )
                os.fsync(directory_fd)
            finally:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
        return bundle

    def read(self, operator: str, bundle_id: UUID | None = None) -> PreviewBundle | None:
        with self._private_directory() as directory_fd:
            if directory_fd is None:
                return None
            try:
                fd = os.open(
                    "latest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd
                )
            except FileNotFoundError:
                return None
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                    or info.st_size > _LIMIT
                ):
                    raise PreviewUnavailable
                payload = stream.read(_LIMIT + 1)
        digest, _, data = payload.partition(b"\n")
        if len(payload) != info.st_size or not compare_digest(
            digest, sha256(data).hexdigest().encode()
        ):
            raise PreviewUnavailable
        try:
            bundle = PreviewBundle.model_validate_json(data)
        except ValidationError:
            raise PreviewUnavailable from None
        if bundle.owner != operator or (bundle_id is not None and bundle.bundle_id != bundle_id):
            return None
        return bundle
