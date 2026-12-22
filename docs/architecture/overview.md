# Architecture overview

Warden runs four third-party scanners, converts their output to one format, and
returns one exit code. It does not analyze the project itself.

## System context

```mermaid
flowchart LR
    user([Developer or CI]) --> cli[warden CLI]
    cli --> cfg[".warden.yaml"]
    cli -->|subprocess| trivy[Trivy]
    cli -->|subprocess| semgrep[Semgrep]
    cli -->|subprocess| gitleaks[Gitleaks]
    cli -->|docker run| zap[OWASP ZAP]
    trivy --> reports[".security_reports/*.json"]
    semgrep --> reports
    gitleaks --> reports
    zap --> reports
    reports --> agg[Findings and report validation]
    agg --> gate[Gate decision]
    cli -->|process outcomes and required targets| gate
    gate --> json["security_audit.json"]
    gate --> exit([Exit code])
```

The three static scanners run as subprocesses against the filesystem.
Semgrep can also be found in the Warden interpreter's scripts directory
when the invoking shell lacks a Semgrep command. ZAP is
different: it is a container launched through the Docker daemon, and it needs a
running application rather than source files.

## Components

All under `src/warden/`.

| Module | Responsibility |
| --- | --- |
| `cli.py` | Entry point. Parses arguments, sequences the stages, reports progress, returns the exit code. |
| `config.py` | Parses `.warden.yaml` and resolves it against CLI arguments into a `ResolvedConfig`. Also the `warden-config` entry point. |
| `tooling.py` | Prepares the report directory, runs a scanner's command line through a `CommandRunner`, filters a report against `exclude_dirs` for a scanner that cannot skip paths, and records what the run came to in a `ToolRunResult`. The only module that touches subprocesses. |
| `aggregate.py` | Assembles the report from the parsed findings and writes it. Also the `warden-aggregate` entry point. |
| `_parsers.py` | Turns each tool's JSON into `Finding` records and normalises severities. |
| `_summary.py` | Creates a `Verdict` with counts, a category breakdown, and the build result, then lays out the terminal summary. |
| `_json.py` | Reads and writes JSON and narrows types during parsing. JSON syntax errors return an error value. Byte and parser limits raise `JsonLimitError`, ambiguous JSON and nonregular inputs raise `ReportInputError` and failed lookups raise `ProjectIOError`. |
| `_scanners.py` | One `Scanner` record per tool Warden knows about, the registry of them, and the code that builds each one's command line. |
| `_models.py` | Shared dataclasses, typed dicts, and constants. No logic. |
| `_fs.py` | The only module that touches the file system. A read returns an outcome (the text, absent, not a regular file, unlocatable, unreadable) and never raises. A write, a delete or a lookup raises `ProjectIOError` and nothing else. Text UTF-8 cannot encode (a lone surrogate) is written as its escape rather than raising. |
| `_out.py` | The only module that writes to stdout or stderr, and the only one that imports `rich` or builds an argument parser. A path argument is resolved by its `path_argument`, so one that cannot be resolved is an argument error. It writes a line, an `error:` line, a styled line, a table or a JSON document, and escapes each one as described below. |

The dependency direction is one-way: `cli` depends on `config`, `tooling`, and
`aggregate`, which do not depend on each other. Every module that needs to know
which scanners exist reads `_scanners`, which depends on `_parsers` because each
record carries its tool's parser. `aggregate` depends on `_parsers` and
`_summary`; those depend on `_json`. `_models` imports no other package modules
and contains no behavior. Records with derived properties live with the code
that uses them. This puts `Verdict` in `_summary.py`, `Scanner` in
`_scanners.py` and `ToolRunResult` in `tooling.py`.

Every module that has something to say imports `_out`, which imports no other
package module but `_fs`. The scanned project is hostile input, and its text reaches the
terminal in paths, config warnings and URLs. `_out` therefore escapes every line
at the last step, whoever built it: a character that `str.isprintable` rejects
(a control character, ESC, a bidi override, a line break, any space but U+0020)
is written as its backslash escape, and so is a character the stream's encoding
cannot hold. Callers pass plain strings and do not escape anything. rich gets
text and a style name, never a markup string. No module reconfigures a stream,
so the three entry points behave alike. `tests/test_boundaries.py` and the
`TID251` entries in `pyproject.toml` fail on a `print`, a `sys.stdout`, a
`sys.exit`, a `SystemExit`, a `logging`, `warnings` or `traceback` import, a
`rich` import or an `argparse.ArgumentParser` anywhere else in the package.
The production runner directs scanner and cleanup stdout and stderr to
the null device. This keeps untrusted text out of the terminal without
buffering it in memory. Exit statuses and report files still reach the gate.

Every module that reads, writes or looks up a path imports `_fs`, which imports
only the standard library. The project's files are hostile too: a name can be a
symlink, a named pipe or a directory, a path can be too long to look up, and
the bytes need not be text. Each of those once ended a run in a traceback, so
`_fs` gives a caller no call that raises one. A read returns a value from a
closed set (`Text`, `Absent`, `NotRegular`, `Unlocatable`, `Unreadable`), and
the caller's `match` says what each means. For `.warden.yaml` and `.gitignore`
every one is a warning. Scanner reports require a regular file, a successful
lookup and a bounded read. `Unreadable.over_limit` distinguishes a size
refusal from a decode failure. A write goes through a `WritableFile`, whose
constructor records
what a symlink at the name means: `owned_file` replaces it, for a name Warden
owns, including raw report rewrites. `as_given` follows a user-supplied
aggregate output path. A failed write, delete or lookup raises
`ProjectIOError`, whose text is the path and the reason. `cli` catches it
around the two steps it has a better message for. Every console script's `main`
is wrapped in `out.entry_point`, which turns one that nobody caught into
`<prog>: error: <path>: <reason>` and exit `1`: a file-system problem no caller
chose to survive fails the gate, and never prints a traceback.
`tests/test_boundaries.py` fails on `open` or a name that a `Path` has and a
`PurePath` lacks anywhere else in the package, called or only referred to, the
`TID251` entries on the `os` functions that touch the disk, and ty on a `match`
that leaves an outcome out.

`aggregate.py` once contained the parsing, rendering, and JSON-reading code.
Those parts moved to separate modules when they began changing independently.

## Data flow through a scan

1. **Resolve configuration.** `config.resolve_config` reads `.warden.yaml` if
   present and merges it with CLI arguments. A missing or
   unparsable file yields defaults, and so does a `.warden.yaml` in the project
   that is not a regular file (a named pipe, say) or is a symbolic link.
2. **Prepare the report directory.** By default Warden creates
   `.security_reports/` under the project and removes previous scanner reports.
   It adds the directory and `security_audit.json` to an existing regular
   `.gitignore` up to 1 MiB, best effort. Never share this output location
   between concurrent runs.
   With `--output-dir`, Warden reserves a new private directory outside the
   project and skips the ignore-file edit. The Action uses this mode with a
   read-only checkout. The aggregate is published by atomic replacement.
3. **Run each enabled tool.** Each writes its native JSON into the report
   directory. Gitleaks has no flag for skipping paths, so `tooling` then drops
   the findings under `exclude_dirs` from its report. A tool that is missing or
   fails produces a warning and the sequence continues. The Action gives each
   scanner 600 seconds by default. Local runs have a deadline only with
   `--timeout`. The process result records timeouts independently of file state.
4. **Aggregate.** Skip timed-out attempts even if a worker recreated the file
   after cleanup. Parse the remaining reports into common `Finding` records
   and normalise severities onto one scale.
5. **Report and exit.** The CLI joins scanner outcomes with validated
   reports, decides the gate and writes the sorted aggregate. Version 2
   includes coverage even when findings take precedence or strict is off.

The live scan retains process outcomes in memory. `warden-aggregate` reads
only the saved files and judges their findings without claiming coverage.

## Design notes

### A failed scanner does not abort the run, but fails it

A scanner failure leaves the remaining tools free to run. The CLI keeps
each `ToolRunResult`. `aggregate.collect` parses and validates the same data,
preserving findings even if execution failed. The registry declares the
accepted statuses and report validator for each tool. The CLI requires both
for complete coverage. `tools_run` remains a list of readable report shapes
for existing consumers. A High or Critical finding gives exit 1 even when
coverage is incomplete. Otherwise strict mode gives 3 for incomplete coverage.

Warden handles an unreadable report the same way. This can happen when a tool
crashes while writing the file. `load_json` returns a `LoadedJson` containing
either the parsed data or the read error. It does not print to the terminal, so
tests can assert on the error value. `aggregate` prints the error because it
iterates over `SCANNERS` and knows which scanner owns the file. Warden omits the
scanner's findings and name from `tools_run`, then continues. A report that
parses but is not the shape its scanner writes is handled the same way: its
parser finds nothing in it, `aggregate` warns, and the scanner is left out of
`tools_run`.

Aggregation validates and parses one raw report at a time, keeping findings
and releasing the decoded input before loading the next. The [byte limit](../reference/report-format.md#input-files)
applies during both tidying and aggregation. A refused input fails closed.
If indentation alone would exceed the budget, the original remains usable.

Reports and local Semgrep bundles share a decoder. It checks each object's
keys before Python can discard duplicates and rejects non-finite numbers
before reformatting can emit invalid JSON. A report that fails either check
raises `ReportInputError`. Tidying leaves the original intact and aggregation
stops even in advisory mode.

Python's own parser limits also fail the audit.
`json.loads` gives up on nesting past the recursion limit (about 1,000 levels on
3.11, 10,000 from 3.12) and on an integer of more than 4,300 digits, and such a
report may hold findings, so `load_json` raises `JsonLimitError` rather than
return a warning. `_tidy_report` leaves the report as written so the remaining
scanners still run; the aggregator does not catch it, and `cli` turns it into
`warden: error: ...` and exit `1`. The audit fails closed without a traceback,
and a caller that forgets to handle the error still fails closed.

### Only Critical and High fail the build

`DEFAULT_FAIL_ON_SEVERITIES` is `("CRITICAL", "HIGH")`. The threshold is a fixed
constant that nothing in the CLI or config file exposes. Lower severities are
still collected and reported.

`_summary.judge` reads that constant and returns a `Verdict` with the failing
severities, counts, and table breakdown. `Verdict.failed` derives its value from
the failing severities, so the exit code and the `PASS` or `FAIL` line use the
same decision. `cli.run_audit` uses the verdict to select the exit code.
`_summary.print_summary` only
renders the verdict. `cli` calls it once it knows whether strict holds the run to
be incomplete, and then the line reads `INCOMPLETE` where it would read `PASS`,
so a run that exits `3` never prints `PASS`. `warden-aggregate` has no strict
check and prints `PASS` or `FAIL`. Tests can therefore check the result without rendering the
table.

Gitleaks findings are always assigned `CRITICAL`, so any detected secret fails
a build. Semgrep's `ERROR` maps to `HIGH`, so those findings also fail a build. See
[Report format](../reference/report-format.md#severity-normalisation).

### The config parser is deliberately minimal

About 110 lines of code parse `.warden.yaml` without a YAML library. This keeps
the runtime dependency list to `rich` and `semgrep`, but supports only the
documented shapes. The parser ignores unsupported syntax and falls back to the
defaults, and `resolve_config` collects a bounded list of warnings about what it
ignored (they never change a resolved value; the CLI prints them, `warden-config`
sends them to stderr). Some malformed input still produces no warning, so use
`warden-config` to inspect the resolved configuration.

### One record per scanner

Everything Warden knows about a scanner is one `Scanner` record in
`_scanners.py`. The record contains its display label, report filename, summary
category, summary position, parser, command builder, accepted exit codes,
whether it needs a target URL, and, for a scanner with no flag to skip paths,
the report key that holds each finding's file path. Warden derives the `.warden.yaml` key from the
label instead of storing both values. The constructor rejects a label that
cannot be converted to a valid key. For the same reason no parser names its own
tool: `Scanner.parse` hands the parser the record's label, and the parser tags
each finding with it, so the `tool` a finding carries is the label the summary
looks its category up by.

`SCANNERS` stores those records in report order. Code that needs a scanner list
reads this registry. This includes report cleanup, CLI stages, aggregation,
`tools_run`, recognized config keys, summary categories, and display order. To
add a scanner, add its record, parser, and command builder. No other package
code enumerates the tools.

Display order in the summary breakdown is deliberately not report order
(`Secrets, Code, Deps, ZAP` instead of `Trivy, Semgrep, Gitleaks, ZAP`). Each
record carries a `summary_order`, and sorting that field produces
`CATEGORY_ORDER`. The code does not maintain a second list by hand.

### Commands reach the operating system through a runner

`run_scanner` does not call `subprocess` directly. It takes a `CommandRunner`,
which receives the arguments, working directory, environment overrides,
timeout and project root, then returns a `CommandResult`. `cli.py` passes
`tooling.run_subprocess` in production. Tests pass a fake that records each
call. This lets the tests cover ZAP arguments and host-path resolution without
Docker.

Semgrep runs git in the project, and the project can bring its own `.git/config`.
`run_subprocess` therefore adds git settings to every scanner's environment, in a
native run as in the image. `core.fsmonitor=false` stops the command that setting
names. `GIT_NO_LAZY_FETCH=1` and `GIT_ALLOW_PROTOCOL=none` stop git from fetching
an object that a partial clone lacks, which would start the project's
`core.sshCommand`. `safe.bareRepository=explicit` keeps git from taking a directory
that is only shaped like a repository for one. The guard names what git is known to
run for Semgrep, so it is no sandbox.

Every scanner goes through that one function, ZAP included. `run_scanner` asks
the record for its `Command`, which contains the argument vector, working
directory, and process settings. It then passes the command to the runner.
Dispatch needs no per-tool branch or separate runner table.

`run_subprocess` finds the program itself. It passes over the `PATH` entries that
are empty, relative or inside the project, except the directory that holds Warden's
own scripts, and starts what it finds by its absolute path. The scanner gets the
same shortened `PATH` for the programs it starts itself. `PYTHONPATH` and
`LD_LIBRARY_PATH` lose the same entries, because a scanner would load the project's
files as code through them.

### ZAP runs as a sibling container

Native installs run Trivy, Semgrep and Gitleaks as local executables.
Neither installer requires Docker. Only the optional ZAP stage runs a sibling container. Its
[image tag](../reference/configuration.md#fixed-values) follows ZAP's stable
channel. Docker can reuse a cached image until the next pull.

When Warden is *itself* containerised, the report path it wants to
mount is a path inside its own container, which the host's Docker daemon cannot
resolve. The `WARDEN_HOST_REPORT_DIR`, `WARDEN_HOST_WORKSPACE`, and
`GITHUB_WORKSPACE` environment variables exist to supply the host path instead.
The GitHub Action passes `GITHUB_WORKSPACE` for config protection and sets
`WARDEN_HOST_REPORT_DIR` to its fresh host location for authorized active jobs.

ZAP's record sits in the registry with the other three. Its command takes a
target URL instead of a project root and uses the report directory as its
working directory. The CLI handles this stage separately.

### The container runs unprivileged

The image runs as UID 10001 rather than root. Because callers are expected to
override the UID with `--user` to match the owner of the mounted project, the
image cannot rely on a fixed home directory. Scanner caches and settings live
under a world-writable `/var/tmp/warden`, and `safe.directory` is set
system-wide so git, which Semgrep runs (`git ls-files`), accepts a repository owned
by another user. The
environment also sets `core.fsmonitor=false`, which outranks the scanned
project's own `.git/config`.

### Wrappers exist for source checkouts

`bin/` holds shell, PowerShell, and batch wrappers that locate the project root
and delegate to the installed CLI, preferring `uv run` and falling back to
`python -P -m warden`. They exist so the tool is runnable from a plain checkout
without installation. They add no scan behaviour of their own. They only keep the
scanned project's programs and Python files from running: `-P` leaves the current
directory off the import path, and the shell and PowerShell wrappers use and pass
on only the absolute entries of `PATH` and `PYTHONPATH`. The shell wrappers start
with `/bin/bash`, so that bash is not looked up on `PATH` either.

## Trust boundaries in CI

The composite Action builds an image, runs it by ID and mounts the checkout
read-only. It mounts caller-supplied configuration and local Semgrep
rules as separate read-only files outside the checkout. A different
private directory holds each attempt's evidence.
Only explicit DAST inputs grant access to the Docker socket. That grant
also gives the container control over the host daemon. Treat the whole
job as privileged if it uses DAST.

```mermaid
flowchart LR
    policy[Caller policy] --> job[Action]
    tree[Read-only checkout] --> scan[Warden image]
    job --> scan
    job -->|authorized active runs only| daemon[Docker daemon]
    scan --> files[Private run directory]
    files -->|opt-in aggregate only| upload[Artifact]
```

See the [scan integrity decision](scan-integrity.md) for the contract and
the controls an operator must supply before relying on an untrusted PR gate.

## Current limitations

The current design has these limitations:

- **No incremental or diff-aware scanning.** Every run scans the whole tree.
- **No severity policy per tool.** You can disable a tool entirely, but you
  cannot say "fail on Trivy High but not Semgrep High".
- **No suppression mechanism of its own.** Warden has no allowlist or baseline
  file, so a finding you have accepted has to be suppressed in the scanner that
  reports it. The scanners' own ignore files and inline comments work, and can
  turn a failing scan green. The [CI guide](../guides/ci-github-actions.md#gating-pull-requests)
  lists them and says what that means for a gate on someone else's change.
  `exclude_dirs` is blunter: it drops everything under a directory.
