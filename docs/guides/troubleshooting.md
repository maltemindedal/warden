# Troubleshooting

Symptoms and their causes, in rough order of how often they come up.

## Intel Macs are not supported

`install.sh` and `bin/warden.sh` exit 1 on Darwin x86_64 before downloading
tools or installing Warden. Intel Macs are not supported because
Semgrep does not publish a build for them. Warden supports Linux (x86_64 and
arm64), macOS on Apple Silicon, and Windows.

```
Intel Macs are not supported. Apple Silicon (arm64) is supported.
```

If the next line tells you to rerun from a native arm64 terminal, the shell is
running under Rosetta. Open a terminal that is not set to open with Rosetta and
run the same command again.

## The `warden` command is not found

The installer puts the executable in `~/.local/bin` and appends that directory
to your shell profile. A shell started before the install will not have it. If
the installer could not write the profile it says so; add `~/.local/bin` to your
`PATH` yourself.

Restart your terminal, or source the profile the installer edited:

```bash
source ~/.bashrc   # or ~/.zshrc, or ~/.profile
```

Confirm the directory is on your path:

```bash
echo "$PATH" | tr ':' '\n' | grep '.local/bin'
```

On Windows the installer sets the user `PATH` environment variable, which
existing terminals do not pick up. Open a new PowerShell window.

Without installing, you can always run from a checkout:

```bash
uv run warden --help
```

## A tool was skipped or warned, and the scan exits 3

Output like this means a scanner did not run cleanly:

```
[1/4] Running Trivy...
   -> Warning: trivy was not found on PATH.
```

Warden reports the warning, runs the other scanners, and bases its verdict on
whatever reports exist. If no finding failed the build, it then names the scanners
that left no usable report and exits `3`:

```
INCOMPLETE: No High/Critical issues found in the reports that were read. See security_audit.json

STRICT: Trivy, Gitleaks did not produce a usable report, so the scan is incomplete; to accept an incomplete scan, pass --no-strict.

AUDIT INCOMPLETE!
```

Common causes:

- **`... reported errors or malformed records.`** Check the raw report
  privately. Semgrep can write JSON even when its rules failed to load.
  For Trivy, check for `"SchemaVersion": 2` and an `ArtifactType` of
  `"filesystem"` or `"repository"`.
  An empty directory can produce a valid report without `Results`.

- **`Semgrep left at least N rules unfinished ...`** Semgrep gives each rule
  5 seconds per file and drops all findings in a file that has more than 10,000
  matches. The `errors` list in `.security_reports/semgrep.json` names the rule
  and the file. These are usually large generated or minified files, and data
  tables of a few thousand rows. Split the file, list its directory under
  `exclude_dirs`, or add the file to `.semgrepignore`. Excluded files are not
  checked at all.
  The 5 seconds are elapsed time, so the same commit can pass on a fast machine
  and exit `3` on a slow or busy one. If the `STRICT:` line also says that Semgrep
  did not produce a usable report, splitting the file is not enough: with
  `--semgrep-rules`, for example, a file it could not parse fails the run too.

- **`... was not found on PATH.`** The binary is missing. Re-run the installer,
  or use the [Docker image](running-with-docker.md), which bundles all three
  static scanners. If the warning goes on with `Ignored '<path>'`, the only copy is
  inside the scanned project or reached through an empty or relative `PATH` entry
  such as `.`. Warden never starts that one, because the project could have supplied it.
  Install the tool outside the project and put its absolute directory on `PATH`.
- **`... timed out after N seconds and was stopped.`** You passed `--timeout` and
  that scanner was still running when it expired. Raise the limit, or exclude the
  directories that make it slow (see below).
- **`... could not be started: <reason>`** The binary is there but the
  operating system would not run it, for example `Permission denied` on a file
  that is not executable. The other scanners still run.
- **`... exited with status N.`** The tool ran and failed. Warden discards
  scanner stdout and stderr because they can contain sensitive data or terminal
  controls. For a static scanner, check its version and inspect its diagnostics
  separately in a trusted environment. Trivy versions before 0.37 reject
  `--scanners`. Use 0.37 or newer (the installer and the image bring one).
  For Gitleaks, check `gitleaks dir --help`. If the command is missing,
  upgrade Gitleaks to 8.19.0 or newer or use the bundled image.

Fix the cause, or pass `--no-strict` to let the scan pass with only the warning,
for example on a laptop without Trivy or Gitleaks (see the
[CLI reference](../reference/cli.md#behaviour)). With `--no-strict` a scan can print
`PASS` while a scanner never ran. To confirm which tools actually contributed,
check `coverage.outcomes` with `--report-version 2`. For older reports
`tools_run` only tells you which files passed the outer JSON shape check:

```bash
python -I -c "import json;print(json.load(open('security_audit.json'))['summary']['tools_run'])"
```

## ZAP is skipped even though I passed `--url`

The message is always the same regardless of cause:

```
[4/4] Skipping ZAP (no URL provided or disabled).
```

Check the resolved configuration:

```bash
warden-config . --cli-url "http://localhost:3000"
```

If `"url"` is empty while `"zap"` is `false`, that is the cause: **`tools.zap:
false` blanks the URL after the CLI flag is applied**, so an explicit `--url`
cannot override it. Remove `zap: false` from `.warden.yaml`.

## `Permission denied` when running the Docker image

```
warden: error: cannot prepare the report paths: /src/.security_reports: Permission denied
```

The message names `.security_reports` when the directory cannot be created, or a
report inside it (`.../trivy.json`, or whichever report is left) when it exists from
an earlier run under another user. Either way it comes before any scanner starts. If
`.security_reports` already exists, is not writable and holds no old report, the
scanners run first and the run ends with this instead:

```
warden: error: cannot read the reports or write security_audit.json: /src/security_audit.json: Permission denied
```

The image runs as an unprivileged user that cannot write to your bind mount. Add the
`--user` flag:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd):/src" warden:local
```

See [Why the `--user` flag is required](running-with-docker.md#why-the---user-flag-is-required).

## `permission denied` connecting to the Docker socket

```
permission denied while trying to connect to the Docker daemon socket
```

The unprivileged container user is not in the socket's group. Add it:

```bash
--group-add "$(stat -c '%g' /var/run/docker.sock)"
```

## `Warning: could not add .security_reports/ and security_audit.json to .gitignore`

Warden keeps its reports out of version control by appending
`.security_reports/` and `security_audit.json` to the project's `.gitignore`.
When it cannot (the file is read-only, or not text, such as a UTF-16 file) it
prints this warning, gives the reason, and carries on with the scan. The entries
it names were not added, so add them to your ignore rules yourself: Gitleaks
redacts the secrets it finds, but the reports still name every finding and where
it is.

## Changes to `.warden.yaml` have no effect

A config file that cannot be read is discarded and defaults are used, and Warden
warns about what it did not understand in the file it did read (see
[the format notes](../reference/configuration.md#the-config-file-format-is-a-yaml-subset)).
Read the `Warning:` lines after `Target:`, then check what it resolved:

```bash
warden-config .
```

If the output shows defaults, the file was not read or not understood. Common
causes:

- The file is not at `<project-root>/.warden.yaml`. Pass `--config` to point
  elsewhere.
- The YAML uses features the parser does not support. It handles top-level
  scalars, a `-` list under `exclude_dirs`, and a one-level mapping under
  `tools`. Inline collections (`tools: {zap: false}`), anchors, and deeper
  nesting are ignored. See
  [the format notes](../reference/configuration.md#the-config-file-format-is-a-yaml-subset).
- Indentation is inconsistent. Any indentation marks a nested line, but it must
  follow the `exclude_dirs:` or `tools:` key it belongs to. A list written at the
  *same* indent as `exclude_dirs:` (the default style of many YAML tools) is not
  under it: indent the `- entry` lines.

## Findings from `node_modules`, `.venv`, or `vendor`

Warden scans everything under the project root by default, including installed
dependencies. A checkout with dependencies installed can produce many findings
that are not about your code. Gitleaks, for example, flags test fixtures and
sample keys inside third-party packages.

Exclude those directories:

```yaml
exclude_dirs:
  - "node_modules/"
  - ".venv/"
```

See [Configuring scans](configuring-scans.md#exclude-directories-from-scanning).

## Trivy fails on a large or unusual tree

Trivy can time out walking very large directories:

```
FATAL Fatal error run error: fs scan error: ... context deadline exceeded
```

Exclude the directory it is struggling with. Dependency and build output
directories are the usual causes.

## The first Semgrep run is slow

By default Semgrep uses `--config=auto`, which retrieves rules from its
registry. This requires network access. Semgrep rejects auto selection
when metrics are disabled. If you need metrics off, supply a
[reviewed local bundle](../reference/cli.md#local-semgrep-rules) to the CLI
or use the [Action input](ci-github-actions.md#local-semgrep-rules).
If Semgrep rejects a rule, check its syntax and version requirements.
Warden does not retry local rule failures with registry rules.

## Gitleaks misses a secret that was committed and removed

Warden uses `gitleaks dir` to scan working files. A secret removed in a
later commit is still in Git history but will not be reported. Scan history separately with Gitleaks
directly if that matters to you.
