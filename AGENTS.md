# Warden

Never pass `--url` or the workflow's `url` input. Keep active scanning out of
verification. Use `RecordingRunner` for DAST paths. Treat every scanned
project as hostile, including filenames, symlinks, pipes and scanner output.

## Verification

- Run `uv sync --locked`. Before a PR run
  `.agents/skills/verify-warden/scripts/verify.sh test` and
  `.agents/skills/verify-warden/scripts/verify.sh offline`. Report actual
  failures, skips and missing tools. Never use `--no-strict` to pass a gate.
- For end-to-end checks use the [verifier](.agents/skills/verify-warden/SKILL.md)
  in `all` mode. It includes local static scans and a Docker image check.
  CI's scan runs the Action under an external policy, then checks the image
  binaries. Recorded commands alone cannot prove a flag exists.
- For command builders run `tests/test_scanner_flags.py` with pinned tools.
  For Action or installer changes follow the Linux replay in the skill.
  Preserve the script boundaries read by the text-based tests.
- Check quality, scan and both native jobs before merging. Diagnose failures
  from their logs. Document untested platforms and paths.

## Boundaries

- Keep parsing linear. Preserve blocking findings even on scanner failure.
  Report incomplete coverage separately. Fail closed on unreadable reports.
- Route file operations through `_fs.py`. Use `REGULAR_NO_LINK` and a byte cap
  for project files and reports. Only explicit config can accept a user-given
  path. Match all outcomes including failed lookup. Distinguish replacing
  owned files from following a user-supplied path.
- Only `_out.py` writes terminal output. Let the sink escape it. Pass argv
  paths through `out.path_argument`. Return statuses from `main`. Reserve
  `fs` and `out` for these modules.
- Extend `SCANNERS` once. Pair parsers and builders with fixtures, scanner
  order, Dockerfile, both installers and docs. Keep both Semgrep severity
  vocabularies. Prefer flags because older releases ignore unknown config
  keys. Keep the Critical/High threshold and runtime dependency set fixed.
- Inject `RecordingRunner` through `cli.main`. Script the affected tool by
  report filename and keep clean peers. Use `tmp_path`. Check coverage
  independently of exit status. Prove regressions fail without the fix.

## Scan integrity

Keep these IDs aligned with [the contract](docs/architecture/scan-integrity.md).
`tests/test_docs.py` reads the rows below.

| Rule | Enforced by |
| --- | --- |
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

## Changes and review

Update CLI, report and configuration references with their code. Update the
README sample with fixtures. For Action or Docker changes read the relevant
[guides](docs/README.md) and [security scope](SECURITY.md). For pin updates
see `CONTRIBUTING.md` and the verifier. Keep project skills linked from
`.claude/skills/`.

Use lowercase imperative Conventional Commits and matching PR titles.
Explain why, upstream assumptions, alternatives and behavior changes.
A fix body opens with `BUG FIX.` or `SECURITY FIX (<severity>).` and shows
the broken behavior. Use the PR template and report measured results only.
