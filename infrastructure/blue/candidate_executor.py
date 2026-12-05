"""Stage disposable target-only source for the qualified read-only runtime mount."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from infrastructure.blue.runtime_observer import observe_baseline
from services.blue.baseline_records import BaselineRecord, ProtectedBaselines
from services.blue.candidate_repository import CandidateDelta, StagedCandidate
from services.blue.source_snapshot import (
    AuthorizeSource,
    SnapshotBlocked,
    SourceSnapshot,
    import_source_snapshot,
)


class BlueSourceGateway:
    """Use protected confirmation records within the current authorized Blue scope."""

    def __init__(
        self,
        checkout: Path,
        records: ProtectedBaselines,
        scope_id: UUID,
        *,
        authorize: AuthorizeSource,
    ) -> None:
        self._checkout = checkout.resolve(strict=True)
        self._records = records
        self._scope_id = scope_id
        self._authorize = authorize

    def record_confirmed_baseline(self, record: BaselineRecord) -> None:
        """Enroll a confirmation from the trusted control plane after Docker validation."""
        if (
            record.scope_id != self._scope_id
            or record.source_mount.is_relative_to(self._checkout)
            or self._checkout.is_relative_to(record.source_mount)
        ):
            raise SnapshotBlocked("baseline_scope_mismatch")
        self._authorize("record_baseline", record.identity)
        observe_baseline(record)
        self._authorize("record_baseline", record.identity)
        self._records.put(record)

    def import_snapshot(self, confirmation_id: UUID | None) -> SourceSnapshot:
        record = (
            self._records.get(self._scope_id, confirmation_id)
            if confirmation_id is not None
            else None
        )
        if record is None:
            raise SnapshotBlocked("fresh_baseline_confirmation_required")
        return import_source_snapshot(
            self._checkout,
            record.identity,
            lambda: observe_baseline(record),
            authorize=self._authorize,
        )


@dataclass(frozen=True, slots=True)
class CandidateWorkspace:
    source: Path
    _snapshot: SourceSnapshot
    _authorize: AuthorizeSource

    def source_mount(self) -> dict:
        """B04 source mount in Compose long syntax, with host-path creation disabled."""
        self._authorize("mount_workspace", self._snapshot.identity)
        self._snapshot.verify_copy(self.source)
        return _source_mount(self.source)


def _source_mount(source: Path) -> dict:
    return {
        "type": "bind",
        "source": str(source),
        "target": "/source",
        "read_only": True,
        "bind": {"create_host_path": False},
    }


@contextmanager
def candidate_source_mount(candidate: StagedCandidate, expected: CandidateDelta) -> Iterator[dict]:
    """Provide an offline mount descriptor for the lifetime of the checked export."""
    with candidate.export(expected) as source:
        yield _source_mount(source)


@contextmanager
def candidate_workspace(
    root: Path, snapshot: SourceSnapshot, *, authorize: AuthorizeSource
) -> Iterator[CandidateWorkspace]:
    """Create a fresh workspace under a private, gateway-configured scratch root."""
    snapshot.verify()
    authorize("create_workspace", snapshot.identity)
    try:
        info = root.lstat()
        if (
            root.resolve(strict=True) != root
            or not root.is_dir()
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or root.is_relative_to(snapshot.origin_checkout)
            or snapshot.origin_checkout.is_relative_to(root)
        ):
            raise SnapshotBlocked("unsafe_workspace_root")
    except OSError:
        raise SnapshotBlocked("unsafe_workspace_root") from None

    with TemporaryDirectory(prefix="blue-workspace-", dir=root) as directory:
        source = Path(directory) / "source"
        source.mkdir(mode=0o755)
        for blob in snapshot.files:
            path = source / blob.path
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            path.write_bytes(blob.content)
            path.chmod(0o644)
        authorize("create_workspace", snapshot.identity)
        yield CandidateWorkspace(source, snapshot, authorize)
