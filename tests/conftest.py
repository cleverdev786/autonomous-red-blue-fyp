"""Shared temporary lab and registry fixtures; no live tools."""
from pathlib import Path

import pytest

from dummy_apps.vulnerable_store.app.config import StoreSettings
from services.target_registry import TargetRegistry
from tests.isolated_support import (
    environment as environment,  # noqa: PLC0414 - pytest fixture re-export
)

ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture
def app_settings(tmp_path: Path) -> StoreSettings:
    return StoreSettings(
        database_url=f"sqlite:///{(tmp_path / 'store.db').as_posix()}",
        seed_files_dir=tmp_path / "seed-files",
        scenario_files_dir=tmp_path / "scenario-files",
    )


@pytest.fixture
def registry() -> TargetRegistry:
    return TargetRegistry.from_directories(
        targets_dir=ROOT / "config" / "targets",
        security_tests_dir=ROOT / "config" / "security_tests",
    )
