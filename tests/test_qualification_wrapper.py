import os
import subprocess
import sys
from pathlib import Path

WRAPPER = Path(__file__).resolve().parents[1] / "tasks/blue-team/qualification/run_isolated.py"
LIVE_OPT_INS = (
    "MARS_RUN_T34_E2E",
    "MARS_RUN_T35_OPERATIONAL",
    "MARS_RUN_LIVE_RED_RECEIPT",
    "MARS_RUN_BLUE_B14_ISOLATION",
    "MARS_RUN_BLUE_B18_ISOLATION",
)
DIRECTORY_SETTINGS = (
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "VULNERABLE_STORE_SEED_FILES_DIR",
    "VULNERABLE_STORE_SCENARIO_FILES_DIR",
)


def test_offline_wrapper_clears_live_opt_ins_and_redirects_state(monkeypatch, tmp_path):
    for key in LIVE_OPT_INS:
        monkeypatch.setenv(key, "1")
    for key in DIRECTORY_SETTINGS:
        monkeypatch.setenv(key, str(tmp_path))
    monkeypatch.setenv("VULNERABLE_STORE_DATABASE_URL", f"sqlite:///{tmp_path / 'existing.db'}")
    monkeypatch.setenv("PYTEST_ADDOPTS", "--version")
    parent_env = os.environ.copy()

    result = subprocess.run(
        [
            sys.executable,
            str(WRAPPER),
            sys.executable,
            "-E",
            "-c",
            """
import os
import sys
from pathlib import Path

disallowed = set(sys.argv[1].split(",")) & os.environ.keys()
assert not disallowed, sorted(disallowed)
root = Path(os.environ["HOME"]).parent
assert root.parent == Path("/tmp")
assert root.name.startswith("mars-qualification-")
assert os.environ["VULNERABLE_STORE_DATABASE_URL"] == f"sqlite:///{root / 'store.db'}"
for name in sys.argv[2:]:
    path = Path(os.environ[name])
    assert path.is_dir() and path.parent == root, (name, path)
print(root)
""",
            ",".join((*LIVE_OPT_INS, "PYTEST_ADDOPTS")),
            *DIRECTORY_SETTINGS,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert os.environ == parent_env
    assert not Path(result.stdout.strip()).exists()
