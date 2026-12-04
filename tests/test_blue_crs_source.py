import json
from hashlib import sha256
from uuid import uuid4

import pytest

from infrastructure.blue import crs_source
from infrastructure.blue.monitoring_source import SourceUnavailable

ORIGIN = "a" * 64
PROXY = "b" * 64


@pytest.fixture
def qualified_proxy(monkeypatch):
    session = uuid4()
    environment = [
        "BACKEND=http://127.0.0.1:18080",
        "MODSEC_AUDIT_ENGINE=On",
        "MODSEC_AUDIT_LOG_PARTS=ABHZ",
        "MODSEC_RULE_ENGINE=DetectionOnly",
        "PORT=8080",
    ]
    digest = sha256(json.dumps(sorted(environment), separators=(",", ":")).encode()).hexdigest()
    monkeypatch.setattr(crs_source, "CRS_ENV_SHA256", digest)

    container = {
        "Id": PROXY,
        "Image": crs_source.CRS_IMAGE,
        "RestartCount": 0,
        "State": {"Running": True, "Paused": False, "StartedAt": "2026-12-04T00:00:00Z"},
        "Config": {
            "Labels": {"mars.blue.monitor-session": str(session)},
            "Tty": False,
            "User": "nginx",
            "Entrypoint": ["/docker-entrypoint.sh"],
            "Cmd": ["nginx", "-g", "daemon off;"],
            "Env": environment,
        },
        "HostConfig": {
            "NetworkMode": f"container:{ORIGIN}",
            "PortBindings": {},
            "PublishAllPorts": False,
            "Privileged": False,
            "PidMode": "",
            "IpcMode": "private",
            "CapDrop": ["ALL"],
            "CapAdd": [],
            "Devices": [],
            "DeviceRequests": [],
            "VolumesFrom": [],
            "Memory": 256 * 1024 * 1024,
            "PidsLimit": 64,
            "RestartPolicy": {"Name": "no"},
            "SecurityOpt": ["no-new-privileges"],
            "LogConfig": {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "2"}},
        },
        "Mounts": [],
    }

    def inspect(path):
        assert path == f"/v1.44/containers/{PROXY}/json"
        return json.dumps(container).encode()

    def origin_identity(_self, identifier, session_id):
        assert identifier == ORIGIN and session_id == session
        return "origin-started"

    monkeypatch.setattr(crs_source, "_get", inspect)
    monkeypatch.setattr(crs_source.DockerLabMonitoringSource, "identity", origin_identity)
    return crs_source.DockerCRSSource(ORIGIN, "origin-started"), container, session


def test_crs_source_accepts_only_detection_only_profile_in_origin_namespace(
    qualified_proxy, monkeypatch
):
    source, container, session = qualified_proxy
    assert source.identity(PROXY, session) == "2026-12-04T00:00:00Z"
    for field, invalid in (
        ("NetworkMode", "bridge"),
        ("PortBindings", {"8080/tcp": [{"HostPort": "8080"}]}),
        ("Privileged", True),
        ("LogConfig", {"Type": "json-file", "Config": {}}),
        ("LogConfig", {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "5"}}),
    ):
        prior = container["HostConfig"][field]
        container["HostConfig"][field] = invalid
        with pytest.raises(SourceUnavailable):
            source.identity(PROXY, session)
        container["HostConfig"][field] = prior
    container["HostConfig"]["Tmpfs"] = {"/etc/nginx": "rw"}
    with pytest.raises(SourceUnavailable):
        source.identity(PROXY, session)
    del container["HostConfig"]["Tmpfs"]

    env = container["Config"]["Env"]
    env.append("MODSEC_RULE_ENGINE=On")
    duplicate_hash = sha256(json.dumps(sorted(env), separators=(",", ":")).encode()).hexdigest()
    monkeypatch.setattr(crs_source, "CRS_ENV_SHA256", duplicate_hash)
    with pytest.raises(SourceUnavailable):
        source.identity(PROXY, session)
    env.remove("MODSEC_RULE_ENGINE=DetectionOnly")
    enforcing_hash = sha256(json.dumps(sorted(env), separators=(",", ":")).encode()).hexdigest()
    monkeypatch.setattr(crs_source, "CRS_ENV_SHA256", enforcing_hash)
    with pytest.raises(SourceUnavailable):
        source.identity(PROXY, session)


def test_crs_source_revalidates_before_and_after_stdout(qualified_proxy, monkeypatch):
    source, container, session = qualified_proxy

    def read(identifier, since, require_active):
        assert identifier == PROXY and since == "2026-12-04T00:00:00+00:00"
        require_active()
        container["RestartCount"] = 1
        return ()

    monkeypatch.setattr(crs_source, "read_stdout", read)
    with pytest.raises(SourceUnavailable):
        source.records(
            PROXY, session, "2026-12-04T00:00:00Z", "2026-12-04T00:00:00+00:00", lambda: None
        )
