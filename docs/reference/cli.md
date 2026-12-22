# CLI reference

Warden installs three console scripts. `warden` is the one you normally run;
the other two expose internal stages for scripting and debugging.

| Command | Purpose |
| --- | --- |
| [`warden`](#warden) | Run the full audit: scanners, then aggregation. |
| [`warden-config`](#warden-config) | Resolve `.warden.yaml` and print the effective configuration. |
| [`warden-aggregate`](#warden-aggregate) | Merge existing tool reports into `security_audit.json`. |

---

## `warden`

Runs the enabled scanners over a project, writes `security_audit.json`, and
exits non-zero if any Critical or High finding is present.

```
usage: warden [-h] [-u URL] [--project-root PROJECT_ROOT] [--config CONFIG]
              [--strict-config] [--strict] [--no-strict] [--timeout SECONDS]
              [--report-version {1,2}] [--output-dir OUTPUT_DIR]
              [--dast {auto,disabled,required}] [--semgrep-rules PATH]
              [--max-report-bytes BYTES]
```

### Options

| Flag | Default | Effect |
| --- | --- | --- |
| `-u`, `--url`, `-Url`, `--Url` | `""` | DAST target URL. Enables the ZAP stage. Overrides `target_url` from the config file. A `target_url` in the project's own `.warden.yaml` is not used at all when `GITHUB_WORKSPACE` is set; one in a file given with `--config` still is. |
| `--project-root` | `.` | Directory to scan. Must be an existing directory. Reports are written here by default. |
| `--config` | `<project-root>/.warden.yaml` | Path to an alternate config file. Read through a symbolic link, which the default path is not, and like it at most 64 KiB: see [Configuration](configuration.md#the-config-file-format-is-a-yaml-subset). |
| `--semgrep-rules` | unset | Replace Semgrep auto rules with a [reviewed local JSON bundle](#local-semgrep-rules) and turn off Semgrep metrics and version checks. |
| `--strict-config` | off | Require an explicit `--config` and reject [policy errors](configuration.md#validating-an-explicit-policy) before scanning. Independent of `--no-strict`. |
| `--strict` | on | Accepted so that older invocations keep working. Strict is the default: the run fails (exit `3`) when a scanner that ran left no usable report, when no scanner ran, or when a config file was there and was not read. See [Behaviour](#behaviour). |
| `--no-strict` | off | Turn strict off: a scanner that left no usable report is only a warning, and the run can print `PASS`. When both flags are given, the last one wins. |
| `--report-version` | `1` | Select `2` to include [execution and coverage evidence](report-format.md#coverage). |
| `--output-dir` | unset | Create a fresh directory outside the project. Its parent must exist. Write the aggregate and `.security_reports/` there and leave the project's ignore file untouched. Reuse fails with exit 1. |
| `--max-report-bytes` | `67108864` | [Limit each raw scanner JSON file](report-format.md#input-files) to 1 through 1,073,741,824 bytes. |
| `--dast` | `auto` | `auto` honors the resolved target. `disabled` refuses it. `required` counts a missing or disabled target as incomplete. Conflicts follow the strict policy. |
| `--timeout` | none | Stop any single scanner that runs longer than this many seconds (a number greater than 0 and at most 4294967). See [Behaviour](#behaviour). |
| `-h`, `--help` | Not applicable | Print usage and exit. |

The `-Url` and `--Url` spellings exist so the same invocation works in
PowerShell habits and POSIX shells. All four spellings set the same value.

### Local Semgrep rules

By default, Warden uses [Semgrep auto](https://docs.semgrep.dev/cli-reference).
This contacts the registry with the project URL and can send
[usage metrics](https://docs.semgrep.dev/metrics). The composite Action
uses the same default and accepts a local bundle through its
[`semgrep-rules` input](../guides/ci-github-actions.md#local-semgrep-rules).

Use `--semgrep-rules PATH` on the CLI to select one trusted UTF-8 `.json`
file outside the project. Warden resolves the path from the invoking
directory, follows links before checking its location and requires a
regular file of at most 4 MiB. Keep the file and its parent under your
control for the whole run. Semgrep opens the file again after validation.

Provide an object with a nonempty `rules` array of Semgrep rule objects.
Keys must be unique within each object and numbers must be finite after
decoding. Each rule needs a distinct, nonempty string `id`. Warden rejects an invalid bundle structure or
disabled Semgrep before launching scanners or writing reports, even with
`--no-strict`.
Semgrep checks rule syntax during the scan. Use a reviewed bundle suited
to the project's languages and record its revision alongside the report.

Warden passes the absolute path instead of `auto`, with `--metrics=off`,
`--disable-version-check`, `--no-rewrite-rule-ids` and Semgrep's `--strict`.
This keeps local rule IDs stable across directories and makes Semgrep
warnings affect its exit status. Warden's own [gate](#exit-codes) still
applies. This option provides no network sandbox. Other scanners can
still download data, and exclusions and inline suppressions still apply.

### Behaviour

- **A URL alone is not enough to run ZAP.** If `tools.zap` is `false` in the
  config, the resolved URL is discarded and ZAP is skipped, even when `--url` is
  passed explicitly. See [Configuration](configuration.md#interaction-between-target_url-and-toolszap).
- **The URL must start with lowercase `http://` or `https://`, have a host, hold
  only printable characters, and be at most 2048 characters long** (ZAP tests the
  prefix literally). Anything else (`localhost:3000` without a scheme, `HTTP://...`,
  `ftp://...`, an escape sequence in the value, a longer URL) prints
  `Warning: the DAST URL is not usable` with the reason and skips ZAP.
  The other scanners still run. Strict mode, the default, counts a refused URL
  as ZAP failing to run (exit `3`); with `--no-strict` the exit code is unaffected. ZAP itself
  rejects such a target, so nothing that worked is lost.
- Warden omits the DAST target from progress messages and URL validation
  warnings. Keep secrets out of targets. The URL can still appear in process
  arguments, `warden-config` output, reports and workflow inputs.
- A URL host of `localhost` or `127.0.0.1` is rewritten to
  `host.docker.internal` before ZAP runs, so the ZAP container can reach an app
  on the host. Only the host is rewritten, not the same text in the path or query.
- Without `--output-dir` the report directory `.security_reports/` is created inside the project root
  if absent, and `.security_reports/` and `security_audit.json` are each appended to the
  project's `.gitignore` if that file exists and does not already list them. A `.gitignore` that cannot be
  read or written, is larger than 1 MiB, or is not text, is skipped with a warning and the audit
  carries on; add the entries yourself, since the reports can hold sensitive data. Git keeps
  tracking a report that is already committed.
- Warden never writes through a symlink at a path it owns, because the project
  it scans is not trusted. A symlink named `.security_reports` is replaced by a
  real directory, a symlink or named pipe named `security_audit.json` is replaced
  by the report, and a `.gitignore` that is a symlink or not a regular file is left
  untouched. It does not read the project's own `.warden.yaml` through a symlink
  either: the defaults are used, with a warning, and strict mode, the default,
  fails the run (next item).
- Warden starts no program from inside the project, and no scanner loads code from
  it through `PATH`, `PYTHONPATH` or `LD_LIBRARY_PATH`: entries that are empty,
  relative or inside the project are left out. That cannot protect the start of
  `warden` itself. Python reads `PYTHONPATH` before any of Warden's code runs, so
  with an empty or relative entry there, and the project as the current directory,
  a `json.py` in the project runs. Remove such entries, or start `warden` from
  another directory with `--project-root`.
- **A broken scan fails instead of passing, unless you pass `--no-strict`.** By
  default a scanner needs both an accepted exit status and a usable report.
  For Trivy, even a clean scan needs a [supported schema 2 report](report-format.md#coverage).
  A refused or missing required target also counts against the scan. The message is
  `STRICT: <tools> did not produce a usable report, so the scan is incomplete; to accept an incomplete scan, pass --no-strict.`,
  and the run exits `3`. The summary's last line then reads
  `INCOMPLETE: No High/Critical issues found in the reports that were read. See <report>`
  in place of `PASS: ...`: a run that exits `3` never prints `PASS`. A missing scanner counts: on a machine without Trivy or
  Gitleaks on `PATH`, `warden` exits `3` until you install them, run the Docker image,
  or pass `--no-strict`. A run in which every scanner is disabled or skipped fails the same
  way (`STRICT: no scanner ran, ...`). So does a run whose config file was there and
  was not read: a project `.warden.yaml` that is a symbolic link or not a regular
  file, a config over 64 KiB or that cannot be read, or a `--config` path that does
  not exist. The defaults are used, so a `target_url` in that file starts no ZAP
  scan, and the run would otherwise pass without the scan the file asks for:
  `STRICT: .warden.yaml was not read, so what it asks for (a DAST target_url, say) was not scanned and the scan is incomplete; to accept an incomplete scan, pass --no-strict.`
  A project with no `.warden.yaml` is not affected. Findings win: a Critical or High finding is still
  exit `1`, and the `STRICT:` line is printed as well. See the [coverage fields](report-format.md#coverage)
  for each attempt's status and report checks. Scanners you turned
  off in `.warden.yaml` are out of scope unless DAST is required. With `--no-strict`, a missing or
  crashed scanner or an ordinary JSON syntax error can produce a warning and
  a `PASS`. [Report input checks](report-format.md#input-files) still apply.
  A Semgrep report that lists a rule as unfinished (a timeout, a memory limit or too
  many matches) counts as incomplete in the same way, with
  `STRICT: Semgrep left at least 1 rule unfinished, so the scan is incomplete; to accept an incomplete scan, pass --no-strict.`
  See [Semgrep diagnostics](report-format.md#semgrep-diagnostics).
  A run in which Semgrep scanned no files, could not fully parse some, or gave up on the
  data flow of a function says so and can still pass. The [counts](report-format.md#semgrep-counts) are in the version 2 report.
  The opt-out is a flag and not a config key on purpose: an older Warden, where strict
  was opt-in, rejects `--no-strict` with exit `2`, where it would ignore an unknown
  key.
- **`--timeout` limits each scanner, not the run.** A scanner still going after that
  many seconds is sent a stop request (SIGTERM), and whatever is left ten seconds
  later is killed. On Linux and macOS the scanner is started as the leader of its own
  process group and the whole group is signalled, so the workers it started (Semgrep
  runs a separate `semgrep-core`) stop with it; on Windows only the scanner process
  itself is stopped. Stopping the `docker run` client does not stop the ZAP container
  (its script is the container's first process and handles no signal), so ZAP's
  container is named. Warden attempts `docker kill` with a 30-second timeout
  and warns when it cannot confirm the container stopped. It then removes
  partial JSON and any registered extra artifacts, including ZAP HTML.
  Removal failure stops the audit with exit `1`. Otherwise the next scanner
  can run. Warden ignores late reports from timed-out attempts. Timeouts
  cause incomplete coverage (normally exit `3`) even if a report looked
  complete. A blocking finding elsewhere still exits `1`. Without
  `--timeout` the local CLI has no scanner deadline. The Action supplies
  `--timeout` with a default of 600 seconds.
- **Text from the project is printed escaped.** A project path, a line quoted from
  `.warden.yaml` or a URL can hold characters that drive a terminal. In everything
  Warden prints, on stdout and stderr, a character that is not printable is written
  as its backslash escape: a control character or ESC (`\x1b`), a line break (`\n`),
  a tab (`\t`), a bidirectional override or zero-width character (`\u202e`), and
  every space except the plain one, such as a no-break space (`\xa0`) or an
  ideographic space (`\u3000`). A character the output encoding cannot hold (a
  redirected stdout on a Windows code page) is written as `\uXXXX` as well. Other
  text is printed as it is. `security_audit.json` holds the exact values. The same
  holds for `warden-config` and `warden-aggregate`.
- Warden discards scanner stdout and stderr, including output from timeout
  cleanup. It still reports progress, exit status warnings and report errors.
  Treat logs as private because paths and configuration warnings can include
  project data.
- A report Warden cannot read or parse is named by its file name:
  `Warning: Could not parse trivy.json: <reason>`. The reason is the JSON error or
  the operating system's message (`Is a directory`), without the report's path.
- Reports from a previous run are deleted before the scanners start. Only the
  files listed in [Report format](report-format.md#input-files) and `zap.html`
  are removed; anything else in the directory is left alone.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No Critical or High findings. Printed as `PASS`. |
| `1` | A rejected `--semgrep-rules` bundle or disabled Semgrep with this flag stops the audit before scanning. Oversized reports, links, nonregular reports, duplicate JSON keys and non-finite numbers fail aggregation even with `--no-strict`. A policy rejected by `--strict-config` stops the run before any scan or write. A Critical or High finding prints `FAIL` and also exits `1`. Other failures occur when a path Warden owns cannot be used (`.security_reports` is a regular file, a report in it is a directory, `security_audit.json` is a directory) or a report is more JSON than Python can parse (nested past about 1,000 levels on Python 3.11 or 10,000 from 3.12, or holding an integer of more than 4,300 digits), which may hold findings, reported once every scanner has run. Both of the last two are printed as `warden: error: ...` on stderr, and neither writes `security_audit.json`. Any other path Warden cannot look up, write or delete ends the run the same way, as `warden: error: <path>: <reason>`. |
| `2` | Invalid arguments, including `--strict-config` without `--config`, a `--project-root` that is not an existing directory or that cannot be looked up (`warden: error: --project-root <path> cannot be looked up: <reason>`), and a `--project-root` or `--config` that cannot be resolved because it is a symbolic link loop (`warden: error: argument --config: cannot resolve <path>: symbolic link loop`). Nothing is scanned or written. |
| `3` | No finding failed the build, but execution or report validation failed, a Semgrep rule did not finish, a target was refused or required and absent, no scanner ran, or a config file could not be read. Printed as `INCOMPLETE` in the summary, then a `STRICT:` line and `AUDIT INCOMPLETE!`. Never with `--no-strict`. The report is still written. |

Medium, Low, Info and explicit Unknown findings never trigger a finding failure.
Missing or unrecognized severity values instead make coverage incomplete. The
threshold is fixed at Critical and High and is not currently configurable from
the CLI or the config file.

With `--no-strict`, a scanner that fails to run does **not** by itself cause a
non-zero exit. The failure is printed as a warning and the run continues with
whatever reports were produced, so a scan can report `PASS` while a tool was
unavailable.
See [Troubleshooting](../guides/troubleshooting.md#a-tool-was-skipped-or-warned-and-the-scan-exits-3).

### Per-tool exit-code handling

Each scanner has its own notion of a clean run. Warden treats these codes as
success and anything else as a warning:

| Tool | Accepted exit codes | Notes |
| --- | --- | --- |
| Trivy | `0` | |
| Semgrep | `0`, `1` | Semgrep exits `1` when it has findings, which is not an error. |
| Gitleaks | `0` | Invoked with `--exit-code 0` so leaks do not fail the process. |
| ZAP | `0`, `1`, `2` | Alert and warning exits can carry valid results. `3` is an operational failure. |

An unexpected status makes coverage incomplete even when the report parses.
Warden retains readable findings from failed scans. A timeout still discards
the interrupted file. The report checks are listed in [Report format](report-format.md#coverage).

---

## `warden-config`

Resolves the configuration for a project and prints it. Useful for confirming
what Warden will actually do before running a scan.

```
usage: warden-config [-h] [--cli-url CLI_URL] [--config CONFIG]
                      project_root
```

| Argument | Default | Effect |
| --- | --- | --- |
| `project_root` | required | Directory whose config to resolve. |
| `--cli-url` | `""` | Simulate a `--url` flag, to check precedence. |
| `--config` | `<project_root>/.warden.yaml` | Alternate config path. Read through a symbolic link, which the default path is not. |

Exits `0`, or `2` for invalid arguments, including a `project_root` or `--config`
that is a symbolic link loop.

stdout is one line holding one JSON document. A character in a value that is not
printable (a control character, a bidirectional override, a no-break space), or
that the output encoding cannot hold, is written as a JSON `\uXXXX` escape, so
the document parses to the configured values on any terminal and code page.
Other non-ASCII text is left readable. Warnings go to stderr.

### Examples

```console
$ warden-config .
{"url": "", "exclude_dirs": [], "tools": {"trivy": true, "semgrep": true, "gitleaks": true, "zap": true}}
```

---

## `warden-aggregate`

Merges existing scanner JSON reports into a single report without running any
scanners.

```
usage: warden-aggregate [-h] [--max-report-bytes BYTES] report_dir output_file
```

| Argument | Effect |
| --- | --- |
| `--max-report-bytes` | Per-file byte limit for raw JSON. Defaults to 67,108,864 bytes (64 MiB), with the same range as `warden`. |
| `report_dir` | Directory holding `trivy.json`, `semgrep.json`, `gitleaks.json`, and/or `zap.json`. It must exist; missing files in it are skipped. |
| `output_file` | Path to write the aggregated report. Parent directories are created. |

| Exit | Result |
| --- | --- |
| `0` | Warden wrote an aggregate with no Critical or High findings. Missing reports are skipped. |
| `1` | A Critical or High finding fails the gate after the aggregate is written. An input over the byte or parser limits, duplicate JSON keys, non-finite numbers, a nonregular report, a failed lookup or a write failure also returns `1` with an error on stderr. In that case do not use the output. |
| `2` | Invalid arguments, including an out-of-range byte limit, a missing or inaccessible report directory or a symbolic link loop in an argument. Nothing is written. |

### Example

```console
$ warden-aggregate .security_reports security_audit.json
--- Aggregating Reports from /path/to/.security_reports ---
Generated security_audit.json with 4 issues.
```

The filenames it looks for are fixed. See
[Report format](report-format.md#input-files) for the exact list.
