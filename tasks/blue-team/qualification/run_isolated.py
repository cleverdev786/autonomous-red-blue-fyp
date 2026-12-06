"""Run trusted qualification commands with disposable paths and no inherited live opt-ins."""

import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Pass the local qualification command and its arguments")
    with TemporaryDirectory(prefix="mars-qualification-", dir="/tmp") as directory:
        root = Path(directory)
        paths = {
            key: root / name
            for key, name in {
                "HOME": "home",
                "TMPDIR": "tmp",
                "XDG_CACHE_HOME": "cache",
                "XDG_CONFIG_HOME": "config",
                "XDG_STATE_HOME": "state",
                "XDG_DATA_HOME": "data",
                "VULNERABLE_STORE_SEED_FILES_DIR": "seed",
                "VULNERABLE_STORE_SCENARIO_FILES_DIR": "scenario",
            }.items()
        }
        for path in paths.values():
            path.mkdir()
        env = os.environ.copy()
        # Live gates must be explicitly set by the child command after separate authorization.
        for key in (
            "MARS_RUN_T34_E2E",
            "MARS_RUN_T35_OPERATIONAL",
            "MARS_RUN_LIVE_RED_RECEIPT",
            "MARS_RUN_BLUE_B14_ISOLATION",
            "MARS_RUN_BLUE_B18_ISOLATION",
            "PYTEST_ADDOPTS",
        ):
            env.pop(key, None)
        env.update({key: str(path) for key, path in paths.items()})
        env.update(
            TMP=env["TMPDIR"],
            TEMP=env["TMPDIR"],
            VULNERABLE_STORE_DATABASE_URL=f"sqlite:///{root / 'store.db'}",
            PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
            PYTHONDONTWRITEBYTECODE="1",
        )
        raise SystemExit(subprocess.run(sys.argv[1:], env=env, check=False).returncode)


if __name__ == "__main__":
    main()
