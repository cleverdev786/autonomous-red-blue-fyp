"""Bounded, read-only access to a registered disposable lab's Docker stdout."""

import json
import re
import socket
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from urllib.parse import urlencode
from uuid import UUID

from infrastructure.blue.runtime_observer import TARGET_IMAGE

LOG_TAIL = 64
_MAX_BYTES = 256 * 1024
_TIMEOUT = 1.0


class SourceUnavailable(Exception):
    """The qualified transport cannot establish continuity."""


@dataclass(frozen=True)
class StdoutRecord:
    timestamp: str
    payload: bytes

    @property
    def fingerprint(self) -> str:
        return sha256(self.timestamp.encode("ascii") + b" " + self.payload).hexdigest()


def _record(line: bytes) -> StdoutRecord:
    stamp, separator, payload = line.partition(b" ")
    if not separator or not re.fullmatch(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z", stamp):
        raise SourceUnavailable
    timestamp = stamp.decode("ascii")
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        raise SourceUnavailable from None
    return StdoutRecord(timestamp, payload)


def _get(path: str) -> bytes:
    # Open only the local daemon socket and issue a bounded, non-following GET.
    try:
        with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as transport:
            transport.settimeout(_TIMEOUT)
            transport.connect("/var/run/docker.sock")
            with closing(HTTPConnection("localhost", timeout=_TIMEOUT)) as connection:
                connection.auto_open = 0
                connection.sock = transport
                connection.request("GET", path, headers={"Connection": "close"})
                with connection.getresponse() as response:
                    if response.status != 200:
                        raise SourceUnavailable
                    body = response.read(_MAX_BYTES + 1)
                    if len(body) > _MAX_BYTES:
                        raise SourceUnavailable
                    return body
    except (OSError, HTTPException):
        raise SourceUnavailable from None


def _stdout(body: bytes) -> bytes:
    output = bytearray()
    offset = 0
    while offset < len(body):
        header = body[offset : offset + 8]
        end = offset + 8 + int.from_bytes(header[4:], "big")
        if len(header) != 8 or header[:4] != b"\x01\0\0\0" or end > len(body):
            raise SourceUnavailable
        output.extend(body[offset + 8 : end])
        offset = end
    if output and not output.endswith(b"\n"):
        raise SourceUnavailable
    return bytes(output)


class DockerLabMonitoringSource:
    def identity(self, container_id: str, session_id: UUID) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", container_id):
            raise SourceUnavailable
        try:
            record = json.loads(_get(f"/v1.44/containers/{container_id}/json"))
            state, config, host = record["State"], record["Config"], record["HostConfig"]
            if (
                record["Id"] != container_id
                or record["Image"] != TARGET_IMAGE
                or record["RestartCount"] != 0
                or state["Running"] is not True
                or state["Paused"] is not False
                or config["Labels"]["mars.blue.monitor-session"] != str(session_id)
                or config["Tty"] is not False
                or config["User"] != "10001:10001"
                or host["NetworkMode"] != "none"
                or set(record["NetworkSettings"]["Networks"] or {}) != {"none"}
                or host["Privileged"] is not False
                or host["ReadonlyRootfs"] is not True
                or host["PortBindings"]
                or host["PublishAllPorts"]
                or host["IpcMode"] not in {"private", "none"}
                or host["NanoCpus"] != 500_000_000
                or host["Memory"] != 256 * 1024 * 1024
                or host["MemorySwap"] != host["Memory"]
                or host["PidsLimit"] != 64
                or host["PidMode"]
                or host["CapDrop"] != ["ALL"]
                or host["CapAdd"]
                or host["Devices"]
                or host["DeviceRequests"]
                or host["VolumesFrom"]
                or host["RestartPolicy"]["Name"] != "no"
                or host["SecurityOpt"] not in (["no-new-privileges"], ["no-new-privileges:true"])
                or host["LogConfig"]
                != {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "2"}}
                or any(
                    m["RW"] or m["Destination"] != "/source" or m["Type"] != "bind"
                    for m in record["Mounts"]
                )
            ):
                raise SourceUnavailable
            started = state["StartedAt"]
            if not isinstance(started, str) or not started:
                raise SourceUnavailable
            return started
        except (ValueError, TypeError, KeyError, AttributeError):
            raise SourceUnavailable from None

    def records(
        self,
        container_id: str,
        session_id: UUID,
        started: str,
        since: str,
        require_active: Callable[[], None],
    ) -> tuple[StdoutRecord, ...]:
        if self.identity(container_id, session_id) != started:
            raise SourceUnavailable
        records = read_stdout(container_id, since, require_active)
        if self.identity(container_id, session_id) != started:
            raise SourceUnavailable
        return records


def read_stdout(
    container_id: str, since: str, require_active: Callable[[], None]
) -> tuple[StdoutRecord, ...]:
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise SourceUnavailable
    start = datetime.fromisoformat(since)
    seconds = (start - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(seconds=1)
    parameters = urlencode(
        {
            "stdout": "1",
            "stderr": "0",
            "timestamps": "1",
            "tail": LOG_TAIL,
            "since": f"{seconds}.{start.microsecond:06d}",
        }
    )
    require_active()
    output = _stdout(_get(f"/v1.44/containers/{container_id}/logs?{parameters}"))
    records = output.split(b"\n")[:-1]
    if len(records) > LOG_TAIL:
        raise SourceUnavailable
    return tuple(_record(line) for line in records)


def unseen_stdout(
    records: tuple[StdoutRecord, ...], anchor: str | None, watermark: str | None
) -> tuple[tuple[StdoutRecord, ...] | None, bool, str | None]:
    """Return the safe suffix and whether continuity was lost."""
    fingerprints = [record.fingerprint for record in records]
    if len(set(fingerprints)) != len(fingerprints):
        return None, True, watermark
    if anchor is None:
        if len(records) >= LOG_TAIL:
            return None, True, watermark
        return records, False, watermark
    if anchor in fingerprints:
        index = fingerprints.index(anchor)
        return records[index + 1 :], False, watermark or records[index].timestamp
    if (
        watermark is not None
        and records
        and all(record.timestamp > watermark for record in records)
    ):
        return records, True, watermark
    return None, True, watermark
