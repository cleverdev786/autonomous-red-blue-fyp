# MARS application

The console now serves only authentication, Overview and Red Team. Local model controls, research databases/reports and legacy assessment jobs are removed.

Use [README](../README.md) for setup and [the Red runbook](RED_TEAM_RUNBOOK.md) for operation. Retained finding/evidence links belong to Red assessments, not a separate Reports page.

## Local sign-in configuration

From a terminal, run `./launch-mars.sh --setup-credentials` once as the local OS user who runs MARS. Enter a printable operator name and a unique password of 15–200 characters. The password prompt keeps input hidden. Setup writes only the operator name, a random salt and a scrypt verifier to `${XDG_CONFIG_HOME:-$HOME/.config}/mars/.env.mars-credentials.json`. MARS requires the credential directory to be owned by that user with mode `0700` and the regular file with mode `0600`. The normal launcher and desktop entry reuse this configuration.

Run `./launch-mars.sh --reset-password` from the same OS account with its existing credential file. The reset keeps the operator name, atomically replaces the verifier with a freshly salted one, and invalidates file-backed sign-in cookies on their next use. Sign in with the new password afterwards. Setup and reset run from the terminal independently of Docker and the web application.

For explicitly configured processes, the existing environment override remains available. Set all three values before starting the process. Overrides take precedence as a complete set. Any partial or invalid override denies sign-in, and missing or unsafe persistent settings also deny sign-in. The application's minimal `GET /api/health` remains available. Environment-backed credentials are rotated by changing the environment and restarting that console. Unset the three overrides in the terminal before managing the stored verifier.

- `MARS_LOGIN_USERNAME` is a nonblank, printable operator name of up to 100 characters.
- `MARS_LOGIN_PASSWORD_SALT` is the nonblank salt text used to derive the verifier.
- `MARS_LOGIN_PASSWORD_HASH` is the 128-character hex encoding of the 64-byte scrypt output. Use the UTF-8 password and salt with `n=16384`, `r=8` and `p=1`.

Keep the password out of launch arguments and source control.

## Local lab image reuse

`./launch-mars.sh` starts the existing Compose lab and waits for its services to be healthy. It reuses `fyp-red-blue-lab:local` when the tag exists and builds when the local image is missing. Use `./launch-mars.sh --rebuild` after changing lab source, the pinned dependencies, or the Dockerfile to refresh an existing image. The pinned wheel install has its own Docker layer, so a source-only rebuild can reuse it when the Docker build cache is available. The launcher continues to use the existing Compose isolation and does not grant execution admission.
