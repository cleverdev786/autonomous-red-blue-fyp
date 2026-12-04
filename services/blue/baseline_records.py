"""Immutable baseline provenance owned by the Blue control plane."""

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID

from pydantic import TypeAdapter, ValidationError

from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked

_RECORD_LIMIT = 4096


@dataclass(frozen=True, slots=True)
class BaselineRecord:
    scope_id: UUID
    confirmation_id: UUID
    identity: BaselineIdentity
    source_mount: Path
    started_at: str


_RECORD = TypeAdapter(BaselineRecord)


class ProtectedBaselines:
    def __init__(self, root: Path) -> None:
        self._root = root
        self._check_root()

    def _check_root(self) -> None:
        try:
            info = self._root.lstat()
            if (
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077
                and self._root.resolve(strict=True) == self._root
            ):
                return
        except (OSError, RuntimeError):
            pass
        raise SnapshotBlocked("unsafe_baseline_store")

    def _path(self, scope_id: UUID, confirmation_id: UUID) -> Path:
        self._check_root()
        if not isinstance(scope_id, UUID) or not isinstance(confirmation_id, UUID):
            raise SnapshotBlocked("invalid_baseline_reference")
        return self._root / f"{scope_id.hex}-{confirmation_id.hex}.json"

    def get(self, scope_id: UUID, confirmation_id: UUID) -> BaselineRecord | None:
        path = self._path(scope_id, confirmation_id)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        except OSError:
            raise SnapshotBlocked("baseline_record_integrity") from None
        try:
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o400
                    or info.st_size > _RECORD_LIMIT
                ):
                    raise SnapshotBlocked("baseline_record_integrity")
                data = stream.read(_RECORD_LIMIT + 1)
            record = _RECORD.validate_json(data, strict=True)
            record.identity.validate()
            if (
                record.scope_id == scope_id
                and record.confirmation_id == confirmation_id
                and _RECORD.dump_json(record) == data
            ):
                return record
        except (OSError, ValidationError):
            pass
        raise SnapshotBlocked("baseline_record_integrity")

    def put(self, record: BaselineRecord) -> None:
        path = self._path(record.scope_id, record.confirmation_id)
        record.identity.validate()
        payload = _RECORD.dump_json(record)
        if len(payload) > _RECORD_LIMIT or not record.source_mount.is_absolute():
            raise SnapshotBlocked("invalid_baseline_record")
        with NamedTemporaryFile(dir=self._root, prefix=".baseline-") as staging:
            staging.write(payload)
            staging.flush()
            os.fchmod(staging.fileno(), 0o400)
            os.fsync(staging.fileno())
            try:
                os.link(staging.name, path)
            except FileExistsError:
                if self.get(record.scope_id, record.confirmation_id) != record:
                    raise SnapshotBlocked("baseline_record_conflict") from None
            directory = os.open(self._root, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
