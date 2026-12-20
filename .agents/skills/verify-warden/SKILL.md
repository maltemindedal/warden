---
name: verify-warden
description: Verify Warden's installed commands, strict security gate, quality checks and pinned scanner flags. Use after changing src/, tests, the lockfile or packaging. Choose offline for local fixture checks without scans.
---

# verify-warden

Run from the checkout. Warden has three console scripts and a Docker image.
There is no server to start.

## Setup

```bash
.agents/skills/verify-warden/scripts/verify.sh doctor
```

`doctor` runs `uv sync --locked`, checks for Python 3.11 or newer and Semgrep,
and reports whether Trivy, Gitleaks and Docker are on PATH. Missing Trivy or
Gitleaks means partial coverage. A failed setup stops `all`.

## Choose a check

```bash
.agents/skills/verify-warden/scripts/verify.sh test     # lock, format, lint, ty, pytest
.agents/skills/verify-warden/scripts/verify.sh offline  # installed commands on local fixtures
.agents/skills/verify-warden/scripts/verify.sh flags    # check scanner help and a Gitleaks fixture in Docker
.agents/skills/verify-warden/scripts/verify.sh cli      # live static scans on two throwaway projects
.agents/skills/verify-warden/scripts/verify.sh image    # flags plus strict self-scan
.agents/skills/verify-warden/scripts/verify.sh all      # doctor, test, offline, cli, image, cleanup
```

After setup, `offline` needs no network, Docker or scanner execution. It checks
config precedence, the default strict exit when no scanner runs, and aggregation
of the saved reports and an empty directory.

`flags` needs Docker and network for the build and locked test dependencies.
It checks executable help and runs Gitleaks on a synthetic local fixture.
Both `cli` and `image` run scanners that fetch
rules or databases. Use `all` only when those scans are appropriate. Keep ZAP
coverage to recorded commands and saved reports. Never supply a target URL.

## Results and evidence

- `RESULT: PASS` covers the requested step.
- `RESULT: PASS with SKIP` means a host tool, pytest case or Docker step was
  skipped. Report the reasons. A clean fixture with missing tools must exit 3.
- `RESULT: FAIL` includes unexpected exits, mismatched JSON and any skipped
  flag test inside the image. A missing Docker daemon skips the whole image step.

Each run prints its private evidence directory under `TMPDIR` (default
`/tmp`). Each recorded command leaves `.cmd`, `.stdout`, `.stderr` and
`.exit` files there alongside the CLI fixtures and offline reports.
Set `VERIFY_RUN` for `/tmp/warden-verify/<run-id>/` or `VERIFY_ARTIFACTS`
for a specific directory. The latter takes precedence. Give concurrent
runs distinct overrides. The image self-scan writes its reports in the
checkout, so use separate worktrees for concurrent self-scans.
Quote the result, pytest summaries, skips and finding counts from the
`*-json.stdout` checks. Cleanup leaves the evidence in place.

See the [feature map](features/README.md) for expectations and limits.
