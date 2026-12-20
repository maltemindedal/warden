# Docker image checks

Both steps need Docker and network access. An unavailable daemon gives
`PASS with SKIP`. A failed build stops the step before any container runs.

## Scanner flags

`verify.sh flags` builds the image and runs `tests/test_scanner_flags.py`
inside that exact image by ID. The tests mount read-only. The container
installs the locked development dependencies into a temporary directory.
It uses the image's Trivy, Semgrep, Gitleaks and Docker CLI on Linux, so
the host can run macOS. Any failed or skipped flag check fails this step.

The tests compare recorded arguments with real subcommand help. They
check Docker's flags for ZAP without launching ZAP or mounting a socket.
A temporary project with a synthetic rule exercises Gitleaks through the
Warden CLI. A clean file set and an excluded match pass. A working file
with a visible match fails the gate with redacted evidence.

Local Semgrep rules check clean and blocking results with metrics off.
A separate installed-command test limits `PATH` to system directories
without Semgrep. Warden must find the executable in its own Python
environment and report the expected blocking rule.

## Self-scan

`verify.sh image` includes the flag checks and runs the same image on the
checkout as the caller's UID and GID. It sets `GITHUB_WORKSPACE` so the
project config cannot select a DAST target. The strict scan must exit 0.
New advisories against `uv.lock` can change this result.

The verifier does not run the composite action or upload reports.
`tests/test_action.py` runs its shell step with a Docker stub on Linux.
