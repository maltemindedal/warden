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

## Linux replay for Action and installer changes

On non-Linux hosts, replay the quality checks in a fresh container.
Report the actual skipped tests and their reasons. Tools differ by host.

```bash
docker run --rm -v "$PWD:/src:ro" -e UV_LOCKED=1 ghcr.io/astral-sh/uv:python3.11-trixie-slim bash -c 'mkdir /w && tar -C /src --exclude=./.venv -cf - . | tar -C /w -xf - && cd /w && uv sync --locked -q && uv run ruff format --check . && uv run ruff check . && uv run ty check && uv run pytest -q && .agents/skills/verify-warden/scripts/verify.sh offline'
```

For repeated replays of a trusted checkout, run `cache=$(docker volume create)` once. In the same shell, add `-v "${cache:?}:/uv-cache" -e UV_CACHE_DIR=/uv-cache -e UV_LINK_MODE=copy` after `docker run --rm` above. Each container gets a fresh install and test directory. Only uv's cache persists. Tests can write to that volume, so never mount it for untrusted code or a Warden scan. After the last replay, run `docker volume rm "${cache:?}"`.

## Pin maintenance

- Pins move together, and tests enforce it. uv: the `Dockerfile` `FROM` line, `UV_VERSION` in `install.sh`, `$UvVersion` in `install.ps1`. Trivy and Gitleaks: version plus amd64 and arm64 SHA-256 in the `Dockerfile` and `install.sh`, with digests from each release's checksums file. Dependabot's uv PR changes only the `Dockerfile`, so run `python3 tools/sync_pins.py` in that same PR (it reads the version from the `Dockerfile` and the archive hashes from the matching GitHub release on a bump. Review all six hashes. `--check` works offline).
- Relock one package at a time: `uv lock --upgrade-package <pkg>`. A blanket `uv lock --upgrade` moves `mcp` past Semgrep's own `mcp==` pin (the `override-dependencies` entry allows it), and mcp 2.x breaks Semgrep at import; `uv lock --upgrade-package mcp==<semgrep's pin>` restores it.
- The self-scan goes red with no code change when new advisories match `uv.lock`. Fix it with a targeted relock of the affected package rather than a suppression, and turn down a Dependabot PR that downgrades Semgrep to reach a fix.
- Release-age cooldowns were added in #9, cut in #18 because they blocked a security fix, and removed in #22: keep them out of `pyproject.toml`, the installers and `dependabot.yml`, and take a blocked-fix trade-off to the owner. The self-scan's Medium "missing dependency cooldown" findings follow from that decision and do not fail the gate.
