"""Read only the qualified, detection-only proxy for an owned lab origin."""

import json
import re
from collections.abc import Callable
from hashlib import sha256
from uuid import UUID

from infrastructure.blue.monitoring_source import (
    DockerLabMonitoringSource,
    SourceUnavailable,
    StdoutRecord,
    _get,
    read_stdout,
)

CRS_IMAGE = "sha256:108ce7127569c9680bb1b581a705f5d001a6db3922c6be9310bf9f9e502a2775"
# B07 image defaults with the B06 PORT, BACKEND and audit/detection overrides.
CRS_ENV_SHA256 = "1fb1da8cc9f7294b8753bb9539b3be11e6f14fc627b5328b86f549da91e9c802"


class DockerCRSSource:
    def __init__(self, origin_id: str, origin_started: str) -> None:
        self.origin_id = origin_id
        self.origin_started = origin_started

    def identity(self, proxy_id: str, session_id: UUID) -> str:
        if proxy_id == self.origin_id or not re.fullmatch(r"[0-9a-f]{64}", proxy_id):
            raise SourceUnavailable
        if DockerLabMonitoringSource().identity(self.origin_id, session_id) != self.origin_started:
            raise SourceUnavailable
        try:
            record = json.loads(_get(f"/v1.44/containers/{proxy_id}/json"))
            state, config, host = record["State"], record["Config"], record["HostConfig"]
            env = config["Env"]
            env_names = {item.split("=", 1)[0] for item in env}
            env_hash = sha256(json.dumps(sorted(env), separators=(",", ":")).encode()).hexdigest()
            if (
                record["Id"] != proxy_id
                or record["Image"] != CRS_IMAGE
                or record["RestartCount"] != 0
                or state["Running"] is not True
                or state["Paused"] is not False
                or not isinstance(state["StartedAt"], str)
                or not state["StartedAt"]
                or config["Tty"]
                or config["User"] != "nginx"
                or config["Entrypoint"] != ["/docker-entrypoint.sh"]
                or config["Cmd"] != ["nginx", "-g", "daemon off;"]
                or config["Labels"]["mars.blue.monitor-session"] != str(session_id)
                or len(env_names) != len(env)
                or "MODSEC_RULE_ENGINE=DetectionOnly" not in env
                or env_hash != CRS_ENV_SHA256
                or host["NetworkMode"] != f"container:{self.origin_id}"
                or host["PortBindings"]
                or host["PublishAllPorts"]
                or host["Privileged"]
                or host["PidMode"]
                or host["IpcMode"] not in {"private", "none"}
                or host["CapDrop"] != ["ALL"]
                or host["CapAdd"]
                or host["Devices"]
                or host["DeviceRequests"]
                or host["VolumesFrom"]
                or host.get("Tmpfs")
                or record["Mounts"]
                or host["Memory"] != 256 * 1024 * 1024
                or host["PidsLimit"] != 64
                or host["RestartPolicy"]["Name"] != "no"
                or host["SecurityOpt"] not in (["no-new-privileges"], ["no-new-privileges:true"])
                or host["LogConfig"]
                != {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "2"}}
            ):
                raise SourceUnavailable
            return state["StartedAt"]
        except (ValueError, TypeError, KeyError, AttributeError):
            raise SourceUnavailable from None

    def records(
        self,
        proxy_id: str,
        session_id: UUID,
        started: str,
        since: str,
        require_active: Callable[[], None],
    ) -> tuple[StdoutRecord, ...]:
        if self.identity(proxy_id, session_id) != started:
            raise SourceUnavailable
        records = read_stdout(proxy_id, since, require_active)
        if self.identity(proxy_id, session_id) != started:
            raise SourceUnavailable
        return records
