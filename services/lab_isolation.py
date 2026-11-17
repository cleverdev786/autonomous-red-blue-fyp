"""Registered isolated-lab identities and fail-closed Compose validation."""
from hashlib import sha256
from pathlib import Path

import yaml

BASE_COMPOSE = "compose.yaml"

ISOLATED_COMPOSE = "compose.isolated.yaml"

# Pinned to the reviewed current baseline; isolated YAML must match only the allowed deltas.
BASE_COMPOSE_SHA256 = "72a911830f4cfa913f24327ef14d3e6493acf1f0a798477cdae252c9d4c45c0d"

ORIGINAL_ROUTES_SHA256 = "f8675d5bed857138f49cdf717bd4c696aad7e4e42c5f14cd41b4623b140a6e5d"

PROJECT = "fyp-r4c4f-red-blue-lab"

IMAGE = "fyp-r4c4f-red-blue-lab:local"

APP_CONTAINER = "fyp-r4c4f-vulnerable-store"

EXECUTOR_CONTAINER = "fyp-r4c4f-controlled-executor"

NETWORK = "fyp-r4c4f-security-lab"

VOLUME = "fyp-r4c4f-store-runtime"

OLD_NAMES = {"fyp-vulnerable-store", "fyp-controlled-executor", "fyp-red-blue-lab"}

NEW_NAMES = {PROJECT, IMAGE, APP_CONTAINER, EXECUTOR_CONTAINER, NETWORK, VOLUME}

class LabIsolationError(RuntimeError):
    pass

def verify_isolation_yaml(root: Path) -> dict:
    """Enforce exact unchanged baseline behavior except reviewed isolation deltas."""
    orig = root/BASE_COMPOSE
    isolated = root/ISOLATED_COMPOSE
    for f in (orig, isolated):
        if not f.is_file() or f.is_symlink():
            raise LabIsolationError("Compose source missing or symlink")
    if sha256(orig.read_bytes()).hexdigest() != BASE_COMPOSE_SHA256:
        raise LabIsolationError("original Compose changed")
    try:
        base = yaml.safe_load(orig.read_bytes())
        actual = yaml.safe_load(isolated.read_bytes())
    except (yaml.YAMLError, UnicodeError) as ex:
        raise LabIsolationError("Compose YAML invalid") from ex
    if not isinstance(base, dict) or not isinstance(actual, dict):
        raise LabIsolationError("Compose documents must be maps")
    import copy
    expected = copy.deepcopy(base)
    expected["name"] = PROJECT
    for service, cname in (("vulnerable-store", APP_CONTAINER),
                           ("controlled-executor", EXECUTOR_CONTAINER)):
        expected["services"][service]["image"] = IMAGE
        expected["services"][service]["container_name"] = cname
    expected["x-lab-image"]["image"] = IMAGE
    expected["services"]["vulnerable-store"].pop("ports")
    expected["networks"]["security-lab"]["name"] = NETWORK
    expected["volumes"]["store-runtime"] = {"name": VOLUME}
    if actual != expected:
        raise LabIsolationError("isolation YAML changed beyond approved isolation-only deltas")
    service = actual["services"]
    for item in service.values():
        if (item.get("privileged") is not False or item.get("read_only") is not True
            or item.get("cap_drop") != ["ALL"]
            or "no-new-privileges:true" not in item.get("security_opt", [])):
            raise LabIsolationError("container security hardening removed")
        if item["build"] != {"context": ".", "dockerfile": "dummy_apps/vulnerable_store/Dockerfile"}:
            raise LabIsolationError("container build source changed")
    if (actual["networks"]["security-lab"].get("internal") is not True
        or actual["networks"]["security-lab"].get("attachable") is not False):
        raise LabIsolationError("isolated internal network safety changed")
    if not NEW_NAMES.isdisjoint(OLD_NAMES):
        raise LabIsolationError("old and new resource identities collide")
    return actual
