# MARS application

The console now serves only authentication, Overview and Red Team. Local model controls, research databases/reports and legacy assessment jobs are removed.

Use [README](../README.md) for setup and [the Red runbook](RED_TEAM_RUNBOOK.md) for operation. Retained finding/evidence links belong to Red assessments, not a separate Reports page.

## Local sign-in configuration

Set all three values in the console process environment before launch. Use a unique password of 1 to 200 characters and a randomly generated salt for this installation.

- `MARS_LOGIN_USERNAME` is a nonblank, printable operator name of up to 100 characters.
- `MARS_LOGIN_PASSWORD_SALT` is the nonblank salt text used to derive the verifier.
- `MARS_LOGIN_PASSWORD_HASH` is the 128-character hex encoding of the 64-byte scrypt output. Use the UTF-8 password and salt with `n=16384`, `r=8` and `p=1`.

The shell launcher inherits these variables from its environment. Keep the password out of launch arguments and source control. Missing or invalid settings deny sign-in while `GET /api/health` remains available.
