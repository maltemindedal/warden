# Getting started

By the end of this tutorial you will have Warden installed and a
`security_audit.json` report for a project of your choice. It takes about ten
minutes, most of which is downloading scanner binaries.

## What Warden does

Warden runs four security scanners over a project and merges their output into
one report with one exit code:

| Tool | Finds |
| --- | --- |
| Trivy | Vulnerable dependencies |
| Semgrep | Insecure code patterns (SAST) |
| Gitleaks | Secrets in the working tree (no Git history) |
| OWASP ZAP | Optional DAST for vulnerabilities in a *running* web app |

The first three read your files. ZAP needs the URL of a running application, so
it only runs when you give it one.

## Prerequisites

- **Python 3.11 or newer.** The installers download 3.11 for you.
- **Git**, to clone the repository.
- **Docker** only for the optional ZAP scan or to run Warden as a container.
  You can install Warden and run all three static scanners without it.

Semgrep arrives as a Python dependency. If the installer cannot install
Trivy or Gitleaks, install the missing tool manually. An incomplete scan
fails the default strict gate.
Warden looks for Semgrep on `PATH` first and falls back to the scripts
directory of its own Python environment, including an isolated uv tool install. A Trivy you
install yourself must be 0.37 or newer.

## Step 1: Install

Clone the repository and run the installer for your platform.
For an existing native install, update the checkout and rerun the installer
to pick up the patched wcmatch dependency. A separate Semgrep on your
`PATH` still takes precedence and needs its own updates.

Intel Macs are not supported because Semgrep does not publish a build for them.

On Linux or an Apple Silicon Mac:

```bash
git clone https://github.com/maltemindedal/warden.git
cd warden
./install.sh
```

On Windows, in PowerShell:

```powershell
git clone https://github.com/maltemindedal/warden.git
cd warden
.\install.ps1
```

The installer installs [uv](https://docs.astral.sh/uv/) if needed, tries
to install missing copies of Trivy and Gitleaks, then installs Warden as
a uv tool. It also adds `~/.local/bin` to your `PATH` if it isn't already there.

If uv is missing, Warden verifies its release archive against a pinned
SHA-256 before extraction and installs only `uv` in `~/.local/bin`.
It stops on a download or checksum failure. This does not install
`uvx` or configure uv self-updates. An existing uv is reused.

On Linux, Trivy and Gitleaks are installed only if each release archive
matches a SHA-256 recorded in `install.sh` (on Apple Silicon Macs they come from
Homebrew, on Windows from Scoop or Chocolatey, at whatever version those carry).
Warden's own dependencies are resolved when you install, not taken from `uv.lock`.

If you already have Gitleaks, check that `gitleaks dir --help` works.
The installer keeps an existing executable. Upgrade older installations
to a release with the directory command (8.19.0 or newer), or use the
[Docker image](guides/running-with-docker.md).

If the installer says it added a directory to your `PATH`, or that your shell
profile already does, restart your terminal before continuing.

## Step 2: Confirm the install

```bash
warden --help
```

You should see:

```
usage: warden [-h] [-u URL] [--project-root PROJECT_ROOT] [--config CONFIG]
              [--strict-config] [--strict] [--no-strict] [--timeout SECONDS]
              [--report-version {1,2}] [--output-dir OUTPUT_DIR]
              [--dast {auto,disabled,required}] [--max-report-bytes BYTES]

Run the Warden security audit.
```

If the command is not found, see
[Troubleshooting](guides/troubleshooting.md#the-warden-command-is-not-found).

## Step 3: Run your first scan

Change into any project directory and run:

```bash
cd /path/to/your/project
warden
```

Warden prints its progress as it works through the tools:

```
STARTING SECURITY AUDIT
   Target: /path/to/your/project

[1/4] Running Trivy...
   -> Done.
[2/4] Running Semgrep...
   -> Done.
[3/4] Running Gitleaks...
   -> Done.
[4/4] Skipping ZAP (no URL provided or disabled).

[*] Generating Final Report...
Generated /path/to/your/project/security_audit.json with 4 issues.
```

The first Semgrep run downloads its rule set, so it is slower than later runs.

`[4/4] Skipping ZAP` is expected because you have not given it a URL yet.

## Step 4: Read the result

Warden finishes with a summary table and a verdict:

```
--------------------------------------------------
SCAN COMPLETE
--------------------------------------------------
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━┓
┃ Severity ┃ Count ┃ Breakdown  ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━┩
│ Critical │     1 │ Secrets: 1 │
│ High     │     1 │ Deps: 1    │
│ Medium   │     2 │            │
└──────────┴───────┴────────────┘
--------------------------------------------------
FAIL: High/Critical issues found. See security_audit.json
```

Two things to understand about this output:

- **Only Critical and High cause a failure.** Medium, Low, and Info findings are
  counted and reported, but they do not change the verdict.
- **The verdict sets the exit code.** `FAIL` exits `1`, `PASS` exits `0`. That is
  what makes Warden usable as a CI gate.
- **A scanner that did not run fails the scan too.** If one left no usable report
  and nothing failed the build, the verdict line reads `INCOMPLETE` rather than
  `PASS`, and Warden prints a `STRICT:` line naming the scanner and exits `3`. Pass `--no-strict` to accept the incomplete scan.

Full details are in `security_audit.json` next to your project, and each tool's
raw output is in `.security_reports/`. If your project has a `.gitignore`, Warden adds
`.security_reports/` to it automatically so those files are not committed. If it
cannot (an unwritable, non-text or over-1-MiB `.gitignore`) it warns and carries on; add the line
yourself. Without a `.gitignore` it creates none.

## Step 5: Add a DAST scan (optional)

To also scan a *running* application, start it, then pass its URL:

```bash
warden --url "http://localhost:3000"
```

This step needs the Docker CLI and access to a running Docker daemon to
launch OWASP ZAP in a container.
Warden rewrites a URL host of `localhost` or `127.0.0.1` to
`host.docker.internal` so the container can reach an app running on your machine.

A full ZAP scan takes minutes rather than seconds.

## Where to go next

- Exclude directories or turn tools off: [Configuring scans](guides/configuring-scans.md)
- Run it in CI: [Using Warden in CI](guides/ci-github-actions.md)
- Every flag and exit code: [CLI reference](reference/cli.md)
- Understand the report structure: [Report format](reference/report-format.md)
