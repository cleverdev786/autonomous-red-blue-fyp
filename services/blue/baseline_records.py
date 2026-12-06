"""Immutable baseline provenance owned by the Blue control plane."""

import os
import stat
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from agents.blue.contracts import ConfirmedRouteFinding
from schemas.red_team import RedScopeReference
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


@dataclass(frozen=True, slots=True)
class ConfirmationObservation:
    """Execution provenance written by a separately trusted collector."""

    origin: RedScopeReference
    before: BaselineRecord
    after: BaselineRecord
    observed_from: datetime
    observed_through: datetime
    expires_at: datetime
    receipt_sha256: str
    artifact_sha256: str

    @property
    def sha256(self) -> str:
        return sha256(_OBSERVATION.dump_json(self)).hexdigest()


_OBSERVATION = TypeAdapter(ConfirmationObservation)


class ConfirmationBinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    finding: ConfirmedRouteFinding
    origin: RedScopeReference
    baseline_started_at: str
    receipt_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    artifact_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    observation_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    observed_from: AwareDatetime
    observed_through: AwareDatetime
    expires_at: AwareDatetime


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
        data = self._read(path)
        if data is None:
            return None
        try:
            record = _RECORD.validate_json(data, strict=True)
            record.identity.validate()
            if (
                record.scope_id == scope_id
                and record.confirmation_id == confirmation_id
                and _RECORD.dump_json(record) == data
            ):
                return record
        except ValidationError:
            pass
        raise SnapshotBlocked("baseline_record_integrity")

    @staticmethod
    def _read(path: Path) -> bytes | None:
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
                if len(data) != info.st_size:
                    raise SnapshotBlocked("baseline_record_integrity")
                return data
        except OSError:
            raise SnapshotBlocked("baseline_record_integrity") from None

    def put(self, record: BaselineRecord) -> None:
        path = self._path(record.scope_id, record.confirmation_id)
        record.identity.validate()
        payload = _RECORD.dump_json(record)
        if not record.source_mount.is_absolute():
            raise SnapshotBlocked("invalid_baseline_record")
        self._put(path, payload, "baseline_record_conflict")

    def get_observation(self, baseline: BaselineRecord) -> ConfirmationObservation | None:
        """Read the canonical protected collector artifact."""
        path = self._path(baseline.scope_id, baseline.confirmation_id)
        data = self._read(path.with_suffix(".observation.json"))
        if data is None:
            return None
        try:
            observed = _OBSERVATION.validate_json(data, strict=True)
        except ValidationError:
            raise SnapshotBlocked("confirmation_observation_integrity") from None
        if _OBSERVATION.dump_json(observed) != data:
            raise SnapshotBlocked("confirmation_observation_integrity")
        return observed

    def _put_observation(self, baseline: BaselineRecord, observed: ConfirmationObservation) -> None:
        """Persist only after the protected confirmation service validates the observation."""
        path = self._path(baseline.scope_id, baseline.confirmation_id)
        if (
            observed.before != baseline
            or observed.after != baseline
            or self.get(baseline.scope_id, baseline.confirmation_id) != baseline
        ):
            raise SnapshotBlocked("confirmation_observation_mismatch")
        binding = self.get_confirmation(baseline)
        if binding is not None and binding.observation_sha256 != observed.sha256:
            raise SnapshotBlocked("confirmation_observation_conflict")
        self._put(
            path.with_suffix(".observation.json"),
            _OBSERVATION.dump_json(observed),
            "confirmation_observation_conflict",
        )

    def get_confirmation(self, baseline: BaselineRecord) -> ConfirmationBinding | None:
        path = self._path(baseline.scope_id, baseline.confirmation_id)
        data = self._read(path.with_suffix(".confirmation.json"))
        if data is None:
            return None
        try:
            binding = ConfirmationBinding.model_validate_json(data)
        except ValidationError:
            raise SnapshotBlocked("confirmation_binding_integrity") from None
        if binding.model_dump_json().encode() != data:
            raise SnapshotBlocked("confirmation_binding_integrity")
        self._check_binding(baseline, binding)
        return binding

    def put_confirmation(self, baseline: BaselineRecord, binding: ConfirmationBinding) -> None:
        path = self._path(baseline.scope_id, baseline.confirmation_id)
        self._check_binding(baseline, binding)
        self._put(
            path.with_suffix(".confirmation.json"),
            binding.model_dump_json().encode(),
            "confirmation_binding_conflict",
        )

    def _check_binding(self, baseline: BaselineRecord, binding: ConfirmationBinding) -> None:
        finding = binding.finding
        if (
            finding.scope_id != baseline.scope_id
            or finding.confirmation_id != baseline.confirmation_id
            or finding.baseline != baseline.identity
            or binding.baseline_started_at != baseline.started_at
            or self.get(baseline.scope_id, baseline.confirmation_id) != baseline
        ):
            raise SnapshotBlocked("confirmation_baseline_mismatch")

    def _put(self, path: Path, payload: bytes, conflict: str) -> None:
        if len(payload) > _RECORD_LIMIT:
            raise SnapshotBlocked("invalid_baseline_record")
        with NamedTemporaryFile(dir=self._root, prefix=".baseline-") as staging:
            staging.write(payload)
            staging.flush()
            os.fchmod(staging.fileno(), 0o400)
            os.fsync(staging.fileno())
            try:
                os.link(staging.name, path)
            except FileExistsError:
                if self._read(path) != payload:
                    raise SnapshotBlocked(conflict) from None
            directory = os.open(self._root, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
