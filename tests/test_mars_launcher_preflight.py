"""Actual bash launcher selection without starting model, browser, or HTTP server."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "launch-mars.sh"
STOPPER = ROOT / "stop-mars.sh"
DESKTOP = ROOT / "MARS Dashboard.desktop"
def test_sentinel_launcher_is_valid_bash():
    result = subprocess.run(
        ["bash", "-n", str(LAUNCHER)], cwd=ROOT, check=False,
        capture_output=True, text=True
    )
    assert result.returncode == 0


def test_mars_stopper_is_valid_bash_and_preserves_lab_data():
    result = subprocess.run(
        ["bash", "-n", str(STOPPER)], cwd=ROOT, check=False,
        capture_output=True, text=True
    )
    assert result.returncode == 0
    source = STOPPER.read_text(encoding="utf-8")
    assert "docker compose" in source
    assert "down --remove-orphans" in source
    assert "--volumes" not in source
    assert "operator.pid" in source


def test_desktop_entry_starts_and_exposes_a_stop_action():
    assert os.access(DESKTOP, os.X_OK)
    source = DESKTOP.read_text(encoding="utf-8")
    assert f'Path={ROOT}' in source
    assert f'Exec=/usr/bin/env bash "{LAUNCHER}"' in source
    assert "Actions=Stop;" in source
    assert "[Desktop Action Stop]" in source
    assert f'Exec=/usr/bin/env bash "{STOPPER}"' in source


@pytest.mark.parametrize(
    ("image", "arguments", "expected"),
    [("present", [], "--no-build --pull never"), ("missing", [], "--build"),
     ("present", ["--rebuild"], "--build"), ("error", [], None)],
)
def test_launcher_selects_build_only_when_needed(tmp_path, image, arguments, expected):
    launcher = tmp_path / "launch-mars.sh"
    shutil.copyfile(LAUNCHER, launcher)
    fake_python = tmp_path / ".venv/bin/python"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_python.chmod(0o700)
    fake_docker = tmp_path / "docker"
    fake_docker.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_COMMANDS"\n'
        'if [ "$1" = image ]; then\n'
        '    case "$FAKE_IMAGE" in present) echo fixture-image-id;; error) exit 1;; esac\n'
        'fi\n', encoding="utf-8",
    )
    fake_docker.chmod(0o700)
    calls = tmp_path / "docker-commands"
    result = subprocess.run(
        ["bash", str(launcher), *arguments], cwd=tmp_path,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "MARS_NO_BROWSER": "1",
             "DOCKER_COMMANDS": str(calls), "FAKE_IMAGE": image},
        capture_output=True, text=True, timeout=5, check=False,
    )
    starts = [line for line in calls.read_text().splitlines() if line.startswith("compose ")]
    if expected is None:
        assert result.returncode != 0 and starts == []
    else:
        assert result.returncode == 0, result.stderr
        assert starts == [f"compose -f {tmp_path}/compose.yaml up -d {expected} --wait"]


def test_stopper_refuses_a_pid_that_is_not_the_mars_dashboard(tmp_path):
    state = tmp_path / "sentinel-fyp"
    state.mkdir()
    (state / "operator.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    env = {**os.environ, "XDG_STATE_HOME": str(tmp_path)}
    result = subprocess.run(
        ["bash", str(STOPPER)], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode != 0
    assert "not the MARS dashboard" in result.stderr
