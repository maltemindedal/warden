# Using Warden in CI

Warden exits non-zero when it finds Critical or High issues, which is all most
CI systems need to turn a build red. This guide covers the bundled GitHub
Actions workflow and the reusable action.

## How the gate works

GitHub Actions decides pass or fail from the process exit code:

| Exit code | Result |
| --- | --- |
| `0` | Job passes |
| non-zero | Job fails |

Warden exits `1` when any Critical or High finding is present. Medium and below
are reported but do not fail the job. See
[Exit codes](../reference/cli.md#exit-codes).

**Keep strict mode enabled for gates.** An unexpected exit, unusable report,
unread config, target conflict or empty plan blocks a clean verdict with
exit `3`. Setting `strict: false` permits incomplete scans to pass. Use the
version 2 report's `coverage` object for execution evidence.

## The workflow in this repository

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests, on manual
dispatch, and once a week on `main`. It has three jobs, with `native` running on
two platforms. The weekly run is `scan` alone: a new advisory can match the
locked dependencies when nothing in the repository has changed.

- `quality` runs formatting, linting, type checking and tests, then checks
  all three installed commands against offline fixtures. See
  [Contributing](../../CONTRIBUTING.md).
- `native` tests Apple Silicon macOS and x64 Windows with Python 3.11.
  Both runners check that a project's git config runs no command during a scan
  and that no program is started and no Python loaded from the project.
  Both runners must complete clean and blocking Semgrep scans with a local
  rule. macOS also checks the shell launcher and offline fixtures. Windows
  checks the command and PowerShell wrappers, that the PowerShell wrapper
  without uv runs none of the project's Python, the other entry points' help
  output, and uv bootstrap verification with synthetic ZIPs. These checks
  use a locked project environment. They do not run a full native install,
  modify user profiles, or verify every scanner on both systems.
- `scan` runs Warden on this repository via the local action after `quality`
  passes, or by itself in the weekly run. It uses an empty external config so
  the checkout cannot change Warden's tool selection, sets a 45-minute job timeout and checks the
  scanner flags against binaries copied from the exact image ID it ran.
  Synthetic scans check Gitleaks redaction and exclusions, and verify
  that Semgrep applies a local rule with metrics off. The installed CLI
  must also find its private Semgrep when the system `PATH` lacks it.
  The Action's self-scan still uses registry-selected Semgrep rules.
  The candidate workflow and scanner-native settings are still under review.
  This self-test alone cannot enforce an independently trusted policy.

To run a DAST scan, trigger the workflow manually from the Actions tab and
supply the `url` input. On pushes, pull requests and weekly runs that input is
empty, so ZAP is skipped.

All jobs declare `permissions: contents: read`, restricting the `GITHUB_TOKEN`
to the minimum the scan needs.

## Using Warden from another repository

This repository ships a composite action at `action.yml`. Add a step:

```yaml
- name: Warden scan
  uses: maltemindedal/warden@main
  with:
    upload-artifact: false
```

> **This repository has no tags or releases.** Pinning to `@v1` will fail
> because that ref does not exist. Until a release is published, reference
> `@main` or a specific commit SHA. A SHA is safer because a branch ref can
> change, and this action executes a Docker build.

To enable DAST, add a `url`:

```yaml
- name: Warden scan
  uses: maltemindedal/warden@main
  with:
    url: http://host.docker.internal:3000
    upload-artifact: false
```

Start the target application in an earlier step; the action does not start it
for you. A `target_url` in the repository's own `.warden.yaml` is **not** used by the
action (it could come from a pull request, and it starts an active scan): DAST is
requested only through an explicit `url` input or `config-dast: true` with
an external `config`. Both grant the scanner container control of the Docker
daemon. Reserve them for trusted, isolated jobs and authorized targets.

**Migration.** To retain external-config DAST, explicitly set `config-dast: true`.
Without that authorization, an enabled target from external config is
refused and makes coverage incomplete. To retain report uploads, opt in only
after reviewing artifact access. No files are written back to the checkout.

### Action inputs

| Input | Default | Effect |
| --- | --- | --- |
| `url` | none | Authorize and request DAST against this target. |
| `config-dast` | `"false"` | Set to `"true"` to require the target from an external `config`. Incompatible with `url`. |
| `config` | none | Path to a `.warden.yaml` **outside the checkout**, validated with `--strict-config` and used instead of the repository's own. See [Gating pull requests](#gating-pull-requests). |
| `semgrep-rules` | `"auto"` | Select registry rules or pass the absolute path to a [reviewed JSON bundle](#local-semgrep-rules) outside the checkout. |
| `scanner-timeout` | `"600"` | Seconds per scanner. Accepts positive numbers up to 4,294,967, including fractions. Empty or invalid values stop the CLI with exit `2`. |
| `max-report-bytes` | unset | Optional [raw JSON limit](../reference/report-format.md#input-files) per scanner. Empty uses the CLI default of 64 MiB. |
| `strict` | `"true"` | Exit `3` when a scanner that ran left no usable report. `false` passes `--no-strict`. Accepts lower-case, title-case or upper-case `true` or `false`, or empty, which counts as `true`; anything else fails the step, so a misspelling cannot switch the check off. |
| `upload-artifact` | `"false"` | Upload only the current aggregate. It can contain sensitive data. |
| `artifact-name` | `"warden-report"` | Name of the uploaded artifact. |

The `image-id` output identifies the built image on this runner. Consume
the gate result via the step's exit status. A disabled or missing target
when DAST was requested counts as incomplete.

### Local Semgrep rules

To use local rules, have a trusted workflow place a reviewed
[bundle](../reference/cli.md#local-semgrep-rules) in a runner-controlled
directory. Set `semgrep-rules` to its canonical absolute path, for example
`${{ runner.temp }}/rules.json`. Use a regular `.json` file with no symlinks
in the path. Keep it and its parent stable throughout the job.

The Action mounts the file read-only and passes it to Warden. Semgrep
metrics and version checks are disabled in this mode. An empty or invalid
input fails the step without falling back to registry rules. Omit the
input or use `auto` for registry selection. Other tools can still use the
network.

For pull request gates, also supply a trusted external `config` to keep
the checkout from choosing exclusions. A policy that disables Semgrep
while requesting local rules fails before scanning. The Action rejects
both policy mounts if it cannot resolve the workspace, and rejects
resolved policy paths containing a colon, carriage return or newline.

### Scanner deadlines

The Action now limits each scanner to ten minutes by default. Increase
`scanner-timeout` for jobs that need longer. A timeout makes coverage
incomplete and normally exits `3`. A blocking finding still exits `1`.
Version 2 marks the affected scanner with `timed_out: true`, including
when `strict: false` permits incomplete coverage.

Set a separate job deadline. Three static scans run sequentially, so the
default allows up to 30 minutes of scanner waits. A fourth, authorized
scan adds another ten minutes. Allow time for the image build, shutdown,
report handling and any upload. Cancellation or runner loss can prevent
cleanup and publication. Treat either as a failed gate.

### Gating pull requests

**Warden trusts the files in the tree it scans to say what to scan.** That is right
for a developer scanning their own project, and wrong for a gate on someone else's
pull request: the change under review can switch the gate off. Any of these, added or
edited in the pull request, can turn a failing scan green:

- `.warden.yaml`: `tools: <name>: false`, and `exclude_dirs`;
- the scanners' own files: `trivy.yaml`, `.trivyignore`, `.gitleaks.toml`,
  `.gitleaksignore`, `.semgrepignore`;
- inline suppressions (`gitleaks:allow`, `# nosemgrep`), and Semgrep's silent skip of
  files over 1 MB.

The `config` input covers the first. Point it at a file that does not come from the
change, and the workspace's own `.warden.yaml` is not read at all (the action refuses a
path inside the checkout, symlinks resolved, and one that is not a file):

```yaml
- name: Trusted Warden settings
  run: |
    cat > "$RUNNER_TEMP/warden.yaml" <<'EOF'
    exclude_dirs:
      - node_modules/
    EOF
- uses: maltemindedal/warden@<commit sha>
  with:
    config: ${{ runner.temp }}/warden.yaml
```

**Migration for external policies.** Correct any warnings, duplicate
settings or ambiguous values in the [policy file](../reference/configuration.md#validating-an-explicit-policy).
A rejected policy exits `1` before scanning and produces no artifact, even
with `strict: false`. An empty file still requests the default static scan.
Omitting the input keeps the checkout's usual warning behavior.

It only helps if the workflow that names it is not itself taken from the change: a
pull request can edit a `pull_request` workflow, including the step that writes the
trusted file or the `config:` line that uses it, so run the gate from a workflow the
change cannot alter. Use a protected required workflow where available.
Keep the runner ephemeral and unprivileged. Never check out untrusted PR
code in a privileged `pull_request_target` job.

It does not cover the scanners' own files or inline suppressions: Warden runs Trivy,
Semgrep and Gitleaks over the checkout as they find it, so a reviewer of a pull request
has to read changes to those files as changes to the gate. Leave `strict` at its
default, so a scanner that the change broke fails the run instead of passing it.

### What the action does

1. Builds the bundled image and records its immutable ID for this attempt.
2. Mounts the checkout read-only at `/src` and a fresh private output root
   under the runner's temp directory. Static runs get no Docker socket.
   Authorized active runs receive the socket and host report path.
3. Runs Warden with `--report-version 2` and `--output-dir`. Only a fresh
   aggregate from an exit of 0, 1 or 3 is eligible for upload. Exit 1 can
   also mean an operational error with no report. A successful process
   without a report fails the step.
4. If requested, uploads only `security_audit.json` with seven-day retention.
   The raw reports remain on the runner. Use ephemeral runners and restrict
   artifact readers. Gitleaks redaction does not sanitize filenames, scanner
   messages or target URLs.

## Other CI systems

Nothing in Warden is GitHub-specific. Any runner that can build a container and
read an exit code will work:

```bash
docker build -t warden:ci .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" warden:ci
```

The non-zero exit fails the job. For DAST, add the socket mount and
`WARDEN_HOST_WORKSPACE` as described in
[Running with Docker](running-with-docker.md#report-paths-across-containers).

The protection the action gives a `target_url` does not travel with this recipe. It
keys on `GITHUB_WORKSPACE`, which the action passes into the container and a plain
`docker run` does not, so here a `target_url` in the repository's own `.warden.yaml`
is honored, and on a pull request it can start an active ZAP scan of an address the
change chose. Mount a `.warden.yaml` from outside the change and pass it with
`--config` (or set `tools: zap: false` in it), so the repository's own file is not
read.
