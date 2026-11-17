"""Repository-foundation tests."""

from __future__ import annotations

import importlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_core_packages_import() -> None:
    """The four foundation packages must remain importable."""
    for package_name in ("orchestrator", "schemas", "services"):
        imported = importlib.import_module(package_name)
        assert imported is not None


def test_distribution_keeps_registered_console_resources() -> None:
    """A standalone wheel must contain the registered policies and UI assets."""
    import tomllib

    config = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text())
    packages = config["tool"]["setuptools"]["packages"]["find"]["include"]
    data = config["tool"]["setuptools"]["package-data"]
    assert all(f"{name}*" in packages for name in (
        "security_tests", "infrastructure", "dummy_apps", "config",
    ))
    assert {"targets/*.json", "security_tests/*.json"} <= set(data["config"])
    assert {"frontend/dist/index.html", "frontend/dist/assets/*.js",
            "frontend/dist/assets/*.css"} <= set(data["dashboard"])
    for label in (
        "config/targets/vulnerable-store.json",
        "config/security_tests/sqli-login-bypass-001.json",
        "config/security_tests/xss-reflection-001.json",
        "config/security_tests/path-traversal-private-file-001.json",
    ):
        assert (PROJECT_ROOT / label).is_file()
