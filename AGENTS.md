# AGENTS.md

Warden runs Trivy, Semgrep, Gitleaks and optional OWASP ZAP over a project, merges their JSON into `security_audit.json`, and exits 1 on any Critical or High finding. A change usually protects two invariants: the gate never passes when it should fail, and the scanned project is hostile input.

## Commands

- End-to-end verification with kept evidence: `.agents/skills/verify-warden/scripts/verify.sh all` (gate, then `warden` on a vulnerable and a clean throwaway project; see `.agents/skills/verify-warden/SKILL.md`).
- Skills live in `.agents/skills/<name>/`, which Codex and other agents read. Claude Code reads only `.claude/skills/`, so each skill also has a relative symlink there, `.claude/skills/<name>` -> `../../.agents/skills/<name>`. A new skill needs both.
- Install as CI does: `uv sync --locked`
- Pre-PR gate, CI's `quality` job in order. `uv lock --check` stands in for CI's `UV_LOCKED=1`, which fails on a `uv.lock` that drifted from `pyproject.toml` where a local `uv run` relocks silently:

  ```bash
  uv lock --check && uv run ruff format --check . && uv run ruff check . && uv run ty check && uv run pytest && .agents/skills/verify-warden/scripts/verify.sh offline
  ```

- One test: `uv run pytest tests/test_scanners.py::test_registry_holds_the_documented_scanners_in_report_order`, or by keyword: `uv run pytest -k gitleaks`
- Linux replay of the gate (Docker, about 25 s, expect exactly 14 skips: the Windows backslash, current directory and batch wrapper tests, the PowerShell installer and wrapper tests (no pwsh), the four project git tests (no git), the Gitleaks integration test and the flag checks for Trivy, Gitleaks and Docker, which the image lacks). Off Linux, `tests/test_action.py` and the `sha256sum` tests in `tests/test_install.py` skip while CI runs them, so run this after touching `action.yml` or `install.sh`:

  ```bash
  docker run --rm -v "$PWD:/src:ro" -e UV_LOCKED=1 ghcr.io/astral-sh/uv:python3.11-trixie-slim bash -c 'mkdir /w && tar -C /src --exclude=./.venv -cf - . | tar -C /w -xf - && cd /w && uv sync --locked -q && uv run ruff format --check . && uv run ruff check . && uv run ty check && uv run pytest -q && .agents/skills/verify-warden/scripts/verify.sh offline'
  ```

  For repeated replays of a trusted checkout, run `cache=$(docker volume create)` once. In the same shell, add `-v "${cache:?}:/uv-cache" -e UV_CACHE_DIR=/uv-cache -e UV_LINK_MODE=copy` after `docker run --rm` above. Each container gets a fresh install and test directory. Only uv's cache persists. Tests can write to that volume, so never mount it for untrusted code or a Warden scan. After the last replay, run `docker volume rm "${cache:?}"`.

- CI's `scan` job, the self-scan, strict by default (Docker and network: the build downloads Trivy and Gitleaks, Semgrep fetches its rules). It must exit 0, so a scanner that leaves no usable report fails it; its reports land in the git-ignored `security_audit.json` and `.security_reports/`:

  ```bash
  docker build -t warden:local . && docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" warden:local
  ```

## Conventions

Commits and PRs:

- Subjects follow Conventional Commits, `type(scope): lower-case imperative summary` (`fix`, `feat`, `docs`, `refactor`, `perf`, `build`, `ci`, `chore(deps)`). That holds for every commit that lands on `main`, and for the PR title.
- The body, wrapped near 72 columns, says why, which upstream behaviour the change relies on, and which alternatives were rejected. The repo has no changelog, so spell out every behaviour change there. A fix's body opens with `BUG FIX.` or `SECURITY FIX (<severity>).` and shows the broken behaviour; `git show f5388bc` is the model, with a before/after run of the real tool.
- State only what you ran or read, with numbers (test counts, findings before and after). PR #9 rewrote 13 commit messages that overstated something.
- PR bodies follow `.github/pull_request_template.md`. When a check fails for reasons outside the change (the "Code scanning AI findings" check fails on account quota), explain it in a PR comment with the job-log evidence and leave the code as it is.

Code:

- Hostile input includes what looks impossible: symlinks, FIFOs, NUL bytes, huge values. Keep parsing linear-time, turn a scanner problem into a warning rather than a traceback, and when in doubt keep the finding: dropping one is never the safe way to be wrong.
- Only `_fs.py` touches the file system. Read a project file with `fs.read_text` or `fs.read_bytes` and `match` on the outcome (`Text` or `Bytes`, `Absent`, `NotRegular`, `Unlocatable`, `Unreadable`), ending in `case _ as unreachable: assert_never(unreachable)`. No read raises, and each arm says whether that outcome is a warning or fails the audit closed: a report that cannot be looked up may hold findings, so `load_json` raises on `Unlocatable`. Say with `accept=` whether a symlink or a pipe may be read and with `max_bytes=` how much of the file you will hold: neither has a default. For project files and scanner reports use `accept=fs.Accept.REGULAR_NO_LINK` and a byte limit. Only an explicit `--config` uses `fs.Accept.USER_GIVEN_OR_WARDEN_OWNED`. Reject reports over the limit with `JsonLimitError`. Write and delete through an `fs.WritableFile`: `fs.owned_file` replaces a symlink or FIFO at a name Warden owns, and `fs.as_given` writes where the path leads. `fs.is_dir` and `WritableFile.present` raise when the lookup itself fails, so neither answers "not there" from an error. Edit the project's own file with `fs.append_line`, and look a path up with `fs.resolved`, `fs.is_dir` or `fs.owned_dir`. Take a path from argv with `type=out.path_argument`, which turns one that cannot be resolved into exit 2. All of these raise only `fs.ProjectIOError`, and `out.entry_point` on each console script's `main` turns one that nobody caught into `<prog>: error: <path>: <reason>` and exit 1, so catch it only for a better message or to carry on. `tests/test_boundaries.py` fails on `open` or on any name a `Path` has and a `PurePath` lacks (`read_text`, `exists`, `cwd`, `owner`: the set is derived, not listed) in `src/warden/` outside `_fs.py`, whether it is called, passed as a value or fetched with `getattr`; ruff's `TID251` fails on `os.open`, `os.stat`, `os.path`, `shutil` and the other rows in `pyproject.toml`, and ty on a `match` that leaves an outcome out. `fs.<name>` passes only for a name `_fs.py` defines, and the test fails when `fs` or `out`, the names the two modules are imported under, is bound to anything else, so do not name a variable or a parameter either. A field or method of your own named like a `Path` method fails too: rename it, or add its shape to `NOT_THE_PATH_METHOD` with the reason. The test runs every `TID251` row through the locked ruff, so add a row there rather than trusting that ruff matches it, and it lints `_fs.py` and `_out.py` without their exemption: each may use only the rows whose message names it.
- Only `_out.py` writes to the terminal. Build a line with an f-string and pass it to `out.say` (`say_err`, `error`, `json_document`, `say_styled`, `table`, `out.ArgumentParser`): the sink escapes every character that is not `str.isprintable` and whatever the stream cannot encode, so no caller escapes anything. `out.shown` only quotes and cuts file text inside a sentence. A console script's `main` returns its status: `out.error` prints the reason and returns 1, and only `__main__.py` raises `SystemExit`. `tests/test_boundaries.py` fails on `print`, `.reconfigure`, `exit` or `SystemExit` in `src/warden/`, ruff's `TID251` on `sys.stdout`, `sys.stderr`, `sys.exit`, `os.write`, `logging`, `warnings`, `traceback`, `rich` and `argparse.ArgumentParser` outside `_out.py`, and ty on a config note whose format is not a `LiteralString` (`_Notes.add`). `tests/test_hostile_output.py` runs the three entry points on hostile names under cp1252.
- Every scanner fact lives in its `Scanner` record in the single `SCANNERS` registry in `_scanners.py`; grow a field rather than writing a second list of tools. `tests/test_scanners.py` fails on a scanner label, key or report file name written as a string anywhere in `src/warden/` outside `_scanners.py`. A new scanner also needs its parser, command builder, a fixture in `tests/fixtures/`, the hard-coded order in `tests/test_scanners.py`, the `Dockerfile`, both installers, the table in `README.md` and the reference docs.
- New behaviour goes behind a CLI flag, not a `.warden.yaml` key: an older Warden rejects an unknown flag but silently ignores an unknown key. The Critical/High threshold stays fixed, and runtime dependencies stay `rich` and `semgrep` (which is why `config.py` parses a YAML subset by hand).

Tests:

- Use `test_a_failed_scanner_keeps_blocking_findings_and_incomplete_coverage` as the reference for a gate change. Script only the affected tool with `RecordingRunner(returncodes=...)` keyed by report filename. Keep clean controls for its peers. Check coverage independently of exit status.
- Inject command execution through `cli.main(argv, runner=RecordingRunner(...))` from `tests/fakes.py` instead of patching `subprocess` or module internals; the suite has no `unittest.mock`. Use `symlink_or_skip` and `skip_unless_executable` from the same file for platform gaps.
- Name each test as a full sentence, give it a docstring saying which regression it guards or why, and work in `tmp_path`.
- Mutation-check a regression test: revert the fix, confirm the test fails, and say so in the PR.

Docs mirror the code exactly; change them in the same commit:

- `cli.py` usage, flags and exit codes: `docs/reference/cli.md`
- `_parsers.py` severity maps: `docs/reference/report-format.md`
- `config.py`: `docs/reference/configuration.md`
- `tests/fixtures/`: the sample output in `README.md`
- A new doc gets a row in `docs/README.md`. Run every command you document.
- `tests/test_docs.py` checks the part a test can derive: the severity and `riskcode` tables, report files and categories, each command's usage, the config keys, a version named for a package in `uv.lock`, and no to-do marker left in a doc. Its failure names the file and the text to write. It rejects the version `uv.lock` holds too, because the next Dependabot bump makes that wrong: write "the locked Semgrep". Name past releases as a closed range (`1.146.0 through 1.172.0`), never an open `from 1.173`. Prose about behaviour is not checked, so run what it describes.

## Rules and what enforces them

When a reviewer corrects an agent, fix the mistake and add its rule here. A rule with nothing in the right column that is broken again gets a check in the same change. Drop a row once its mistake cannot be written.

| Rule | Enforced by |
| --- | --- |
| Only `_out.py` writes to the terminal, and no message leaves through `sys.exit`, `SystemExit`, `logging`, `warnings` or `traceback` | `tests/test_boundaries.py`, ruff `TID251` |
| Only `_fs.py` touches the file system, and every read outcome is handled | `tests/test_boundaries.py`, ruff `TID251`, ty (`assert_never`) |
| A file the project supplies is read with `REGULAR_NO_LINK` and a cap | ty (neither argument has a default) and the call the check's message spells out; which `Accept` fits is prose only |
| `fs` and `out` always mean the boundary modules | `tests/test_boundaries.py` |
| `_fs.py` and `_out.py` each use only their own banned names | `tests/test_boundaries.py` |
| A config note's format is a literal, with file text as arguments | ty (`LiteralString`) |
| Scanner facts live only in `SCANNERS` | `tests/test_scanners.py` |
| A flag Warden builds exists in the pinned tool | `tests/test_scanner_flags.py`, run against the image's binaries in CI's `scan` job |
| COV-001. A required scanner needs an accepted status and a valid report. `tools_run` alone cannot prove coverage | `tests/test_cli.py`, `tests/test_verify.py` |
| COV-002. Trivy coverage requires schema 2 for a filesystem or repository even when `Results` is absent. Keep readable findings from unsupported reports | `tests/test_cli.py` |
| GATE-001. Keep blocking findings from failed scans. Exit 1 takes precedence over incomplete coverage | `tests/test_cli.py` |
| DATA-002. Reject duplicate keys and non-finite numbers before rewriting reports or accepting local Semgrep bundles | `tests/test_cli.py`, `tests/test_aggregate.py` |
| IO-001. The Action reads a read-only checkout and publishes only a fresh aggregate from private output | `tests/test_action.py`, `tests/test_cli.py` |
| IO-002. Limit raw scanner JSON reads and rewrites. Refuse special files and links | `tests/test_cli.py`, `tests/test_aggregate.py`, `tests/test_fs.py` |
| SCAN-001. Gitleaks scans working files and redacts matches before aggregation | `tests/test_scanner_flags.py` with the pinned binary |
| LIVE-001. Bound Action scanner runs. A timed-out scanner never contributes a report, even if a worker writes it late | `tests/test_action.py`, `tests/test_cli.py`, `tests/test_tooling.py` |
| POLICY-001. Validate an explicit Action policy before launching scanners or writing output, even in advisory mode | `tests/test_action.py`, `tests/test_cli.py` |
| AUTH-001. Static Action runs have no daemon socket. A policy conflict makes coverage incomplete | `tests/test_action.py`, `tests/test_cli.py` |
| Reference docs match the code | `tests/test_docs.py` |
| The installed `warden` finds its private Semgrep when `PATH` lacks it | `tests/test_scanner_flags.py` with the installed command on POSIX |
| The uv pin matches in the `Dockerfile` and both installers | `tests/test_install.py`; `python3 tools/sync_pins.py` fixes it |
| `uv.lock` matches `pyproject.toml` | `uv lock --check`, CI's `UV_LOCKED=1` |
| Claims in commit messages and PRs are only what you ran | prose only: no check can tell a true claim from a false one |
| Regression tests are mutation-checked | prose only |
| Concurrent verifier runs keep separate, private evidence directories by default | `tests/test_verify.py` |
| Tests inject through `RecordingRunner`, never `unittest.mock` | prose only |
| `install.sh`, `bin/warden` and `bin/warden.sh` stay executable | `tests/test_install.py` checks the owner execute bit on POSIX |

## Gotchas

- Never pass `--url` to `warden`, or the workflow's `url` input: ZAP runs an active attack scan against that host. Exercise DAST code through `RecordingRunner` tests instead.
- Green unit tests do not prove a scanner flag exists, because `RecordingRunner` only records the argv Warden built. A nonexistent Gitleaks `--exclude-path` passed the tests while silently disabling secret scanning (`f5388bc`). `tests/test_scanner_flags.py` checks every flag against the installed tool's `<subcommand> --help` and skips a tool that is not on PATH, so it only covers Semgrep and Docker on a plain host. CI's `scan` job runs it against the Trivy and Gitleaks binaries in the image and fails on a skip. The same file runs the real Gitleaks CLI against a synthetic rule and working files. After changing a command builder, run it with the pinned tools on PATH.
- `uv sync` installs the real Semgrep, but Trivy and Gitleaks are usually absent on the host, so `uv run warden <dir>` exits 3 with `STRICT: Trivy, Gitleaks did not produce a usable report`. Put the pinned tools on PATH or run the image to see a real result; `--no-strict` only hides the gap, so never add it to make a gate pass.
- Some tests read files as text, so their shape is load-bearing: `test_action.py` slices the `Run Warden` step of `action.yml` from `run: |` to the next `    - name:`, and `test_install.py` extracts `install.sh` functions up to a closing `}` line and regex-matches the version and SHA-256 lines.
- Pins move together, and tests enforce it. uv: the `Dockerfile` `FROM` line, `UV_VERSION` in `install.sh`, `$UvVersion` in `install.ps1`. Trivy and Gitleaks: version plus amd64 and arm64 SHA-256 in the `Dockerfile` and `install.sh`, with digests from each release's checksums file. Dependabot's uv PR changes only the `Dockerfile`, so run `python3 tools/sync_pins.py` in that same PR (it reads the version from the `Dockerfile` and the archive hashes from the matching GitHub release on a bump. Review all six hashes. `--check` works offline).
- Relock one package at a time: `uv lock --upgrade-package <pkg>`. A blanket `uv lock --upgrade` moves `mcp` past Semgrep's own `mcp==` pin (the `override-dependencies` entry allows it), and mcp 2.x breaks Semgrep at import; `uv lock --upgrade-package mcp==<semgrep's pin>` restores it.
- The self-scan goes red with no code change when new advisories match `uv.lock`. Fix it with a targeted relock of the affected package rather than a suppression, and turn down a Dependabot PR that downgrades Semgrep to reach a fix.
- Release-age cooldowns were added in #9, cut in #18 because they blocked a security fix, and removed in #22: keep them out of `pyproject.toml`, the installers and `dependabot.yml`, and take a blocked-fix trade-off to the owner. The self-scan's Medium "missing dependency cooldown" findings follow from that decision and do not fail the gate.
- The Trivy download in `docker build` can time out (curl exit 28): rerun the build. BuildKit's `SecretsUsedInArgOrEnv` warning on `GIT_CONFIG_KEY_0` is a false positive; that variable turns off the scanned repo's `core.fsmonitor`.
- `install.sh`, `bin/warden` and `bin/warden.sh` stay mode `100755` (lost once, restored in `853f891`).
- Check both `native` jobs before merging. Windows x64 covers the wrapper help path and Python fallback, synthetic uv archives, local Semgrep scans, and that the project supplies no program, Python module or git command to a scan. Apple Silicon also runs the offline verifier. Report untested paths such as full native installation, Windows process cleanup and active scans.
- Semgrep serializes `MEDIUM` as well as `ERROR` and `WARNING`. `tests/fixtures/semgrep.json` still shows `WARNING`. `SEVERITY_ALIASES` maps both vocabularies, so keep both.
- `ruff format` skips `*.md` on purpose. Ruff formats Python code blocks inside Markdown by default. Edit Markdown by hand.
- No check is required on `main`, so `gh pr merge` succeeds with red checks: confirm `quality` and `scan` are green first.

## Docs

- Before a structural change or a new module: `docs/architecture/overview.md` (module roles, one-way dependencies, why ZAP runs as a sibling container).
- Before changing what the action scans in a pull request: `docs/guides/ci-github-actions.md#gating-pull-requests`.
- Before touching the `Dockerfile`, `--user` or the Docker socket mount: `docs/guides/running-with-docker.md`.
- To judge whether a change touches the threat model: the "Scope" list in `SECURITY.md`.
- Before a dependency or pin bump: "Dependencies" in `CONTRIBUTING.md` and the header comment of `.github/dependabot.yml`.
