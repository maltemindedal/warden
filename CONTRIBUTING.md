# Contributing

Everyone taking part in this project is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Development environment

Warden uses [uv](https://docs.astral.sh/uv/) for dependency and environment
management. From a clone:

```bash
uv sync --python 3.11
```

This creates a virtual environment with the runtime and development
dependencies. To reproduce CI exactly, install from the lockfile without
updating it; this fails if `uv.lock` has drifted from `pyproject.toml`:

```bash
uv sync --locked
```

Run the CLI from the checkout without installing it:

```bash
uv run warden --help
```

## The quality gate

Run these checks in CI order before pushing:

```bash
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run pytest
.agents/skills/verify-warden/scripts/verify.sh offline
```

To apply formatting rather than only check it:

```bash
uv run ruff format .
```

### What each check enforces

| Check | Configured in | Notes |
| --- | --- | --- |
| `ruff format` | `[tool.ruff.format]` | 100-character lines, double quotes, spaces. |
| `ruff check` | `[tool.ruff.lint]` | Rule sets `B`, `BLE`, `E`, `F`, `I`, `PGH`, `S`, `UP`, `W`. Import sorting is included via `I`; `S` is the bandit security rules (asserts and list-form `subprocess` calls are allowed in tests). |
| `ty check` | `[tool.ty.*]` | **All rules as errors.** Targets Python 3.11 across `src` and `tests`. |
| `pytest` | `[tool.pytest.ini_options]` | Tests live in `tests/`, with `src` on the path. Unknown markers and config keys, any warning, and an `xfail` that passes are all errors. |
| `verify.sh offline` | `.agents/skills/verify-warden/` | Exercise all three installed commands with local fixtures. Check config precedence, strict mode and aggregation without starting scanners. |

ty runs with every rule promoted to an error (`[tool.ty.rules] all = "error"`),
so new code needs complete type annotations, and an ignore comment that is no
longer needed is itself an error.

## Tests

```bash
uv run pytest
```

Tests live in `tests/`, with static tool output in `tests/fixtures/`. The
fixtures are small hand-written samples of each scanner's JSON, used to exercise
parsing and severity normalisation without running the real scanners. Command
execution is injected rather than patched: tests pass the recording
`CommandRunner` in `tests/fakes.py` and assert on the command line that was
built, so the suite runs without Trivy, Semgrep, Gitleaks, or Docker installed.
The integration tests in `tests/test_scanner_flags.py` skip missing binaries
locally. When Gitleaks is present, a temporary project and a synthetic rule
exercise clean, blocking and excluded results through the CLI.

Warnings are errors here. If a dependency warning you cannot fix fails the run,
silence just that warning with a narrow `filterwarnings` ignore entry in
`pyproject.toml` and a comment saying why.

When adding support for a new field or tool, add a fixture. Using fixtures keeps
the suite fast and deterministic.

`pytest-cov` is available for coverage runs:

```bash
uv run pytest --cov=warden
```

## Dependencies

Runtime dependencies are declared in `[project.dependencies]`; development tools
in `[dependency-groups]`. Add one with:

```bash
uv add <package>
uv add --dev <package>
```

Two dependency overrides in `[tool.uv]` affect resolution:

- `mcp>=1.28.1,<2` replaces Semgrep's own `mcp`
  requirement. Warden does not import `mcp`. Semgrep requires one exact
  `mcp` release: 1.146.0 through 1.172.0 require `mcp==1.23.3`, and 1.173.0 moved
  to `mcp==1.29.0`. The override lets `uv.lock` hold a newer `mcp` than that.
  The upper bound is `<2`. mcp 2.x renamed the modules Semgrep imports, so
  `semgrep` fails at startup on a 2.x resolve.
  To put `mcp` back on the locked Semgrep's requirement, look it up and relock:

  ```bash
  uv run python -I -c "from importlib.metadata import requires; print(*requires('semgrep'), sep='\n')" | grep '^mcp'
  uv lock --upgrade-package mcp==<version>
  ```

- `wcmatch>=13.0.0,<14` addresses [GHSA-5fhc-4v76-7q52](https://github.com/advisories/GHSA-5fhc-4v76-7q52).
  Semgrep declares `wcmatch~=8.3`, so dependency checkers may flag this
  deliberate mismatch. Keep the range in `uv-tool-overrides.txt` in sync.
  The native installers pass it explicitly because `uv tool install`
  resolves separately. Exercise both included and excluded paths with
  real Semgrep before changing the range. Remove both overrides for
  wcmatch once Semgrep permits the fix and both installs resolve safely.

Commit `uv.lock` alongside any change to `pyproject.toml` that affects resolution:
dependency bounds, `requires-python`, the project version or `[tool.uv]`
settings. Run `uv lock` after editing it; CI and the image build install with
`--locked`, so a stale lock fails them.

`.github/dependabot.yml` opens pull requests for the `uv` lock, the pinned GitHub
Actions and the Dockerfile's `FROM` lines (the uv stage and the Python base, held
to 3.11). No cooldown is configured, so Dependabot's own default delay for version
updates applies; security updates are never delayed. There is one exception: for
the Dockerfile Dependabot applies that delay only to Docker Hub images, so a pull
request for the uv stage (`ghcr.io/astral-sh/uv`) appears as soon as the release
does. Check the release's age before merging it, then run
`python3 tools/sync_pins.py` on that pull request's branch. It copies the
Dockerfile's version into `UV_VERSION` in `install.sh` and `$UvVersion` in
`install.ps1` (a test fails until all three agree, and its message names this
command). On a version change the helper reads the public GitHub release
metadata for the matching uv tag and updates the six archive hashes.
Review the assets and SHA-256 values against the
[official releases](https://github.com/astral-sh/uv/releases). The
offline `python3 tools/sync_pins.py --check` checks version agreement
and pin structure. It cannot authenticate release contents.

The Python base follows the `3.11-slim-trixie` tag and ZAP follows
`stable`. Fresh pulls can change either image. Keep the ZAP tag in
`src/warden/_scanners.py` and the [configuration reference](docs/reference/configuration.md#fixed-values)
in sync. Use recorded commands for ZAP tests.

The Trivy and Gitleaks versions and digests are Dockerfile build args that
Dependabot cannot read: change them by hand, in the `Dockerfile` and in `install.sh`
together (a test fails if the two disagree).

## CI

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests, on manual
dispatch, and weekly on `main`, where only `scan` runs:

- `quality` runs the five checks above on Ubuntu with Python 3.11, installing
  with `uv sync --locked` and `UV_LOCKED=1`, so it fails on a stale `uv.lock`.
- `native` checks the locked Python 3.11 environment on Apple Silicon and
  Windows x64, including a clean and a blocking scan with a local Semgrep
  rule. A skipped scan fails the job. See the [CI guide](docs/guides/ci-github-actions.md#the-workflow-in-this-repository)
  for the platform-specific checks and limits.
- `scan` runs Warden against this repository through the action after
  `quality` passes, and in the weekly run without it. The action's `strict`
  input defaults to `true`, so a scanner that leaves no usable report fails it
  (exit 3).
  It then runs `tests/test_scanner_flags.py` against the Trivy and Gitleaks
  binaries copied out of the image it built. Any skip fails the job, including
  a skipped Gitleaks integration test.

The `scan` job means the project scans itself: a change that introduces a High
or Critical finding will fail CI, including findings in workflow files or the
`Dockerfile`. See [Using Warden in CI](docs/guides/ci-github-actions.md).

Actions are pinned to commit SHAs with the version in a trailing comment. When
updating one, update both.

## Project conventions

- Public functions are typed; internal helpers are prefixed with `_`.
- Data structures are frozen dataclasses or `TypedDict`s in `_models.py`, kept
  free of logic. A record that needs a derived accessor lives beside the code
  that uses it instead. `Scanner` lives in `_scanners.py`, `Verdict` in
  `_summary.py`, and `ToolRunResult` in `tooling.py`.
- `tooling.py` is the only module that runs subprocesses. A scanner's command
  line is built by its `Scanner` record; `tooling.run_scanner` is what runs it.
- Adding a scanner means adding a `Scanner` record, its parser, and its command
  builder. If you find yourself editing a second list of tools, the registry
  should have grown a field instead.
- `from __future__ import annotations` at the top of every module.

## Documentation

Documentation lives in `docs/`, organised by purpose: tutorial, how-to guides,
reference, explanation. When adding a document, add it to the table in
[`docs/README.md`](docs/README.md). Readers will not find an unlisted document from
the documentation index.

Verify any command you document by running it.
