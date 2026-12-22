# Warden

Warden orchestrates Trivy, Semgrep, Gitleaks, and OWASP ZAP, merges their
output into a single report, and exits non-zero when it finds anything Critical
or High. Each of those tools has its own flags, output format, and severity
vocabulary; Warden reconciles them so you can gate a build on one exit code
instead of four. It runs on Linux (x86_64, arm64), macOS on Apple Silicon, and
Windows, locally or in CI. Intel Macs are not supported.

| Tool | Finds |
| --- | --- |
| [Trivy](https://trivy.dev) | Vulnerable dependencies |
| [Semgrep](https://semgrep.dev) | Insecure code patterns (SAST) |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets in the working tree (no Git history) |
| [OWASP ZAP](https://www.zaproxy.org) | Vulnerabilities in a running web app (DAST, optional and experimental) |

## Quick start

Use **Git** to clone Warden. The installer sets up **Python 3.11** with uv
and tries to install missing copies of Trivy and Gitleaks. Native static
scans run without Docker. You need Docker for the optional ZAP scan or
to run Warden as a container.

If Gitleaks is already installed, use a version with the [directory command](https://github.com/gitleaks/gitleaks#dir)
(8.19.0 or newer).

```bash
git clone https://github.com/maltemindedal/warden.git
cd warden
./install.sh          # Windows: .\install.ps1
```

Then scan any project:

```bash
cd /path/to/your/project
warden
```

```
[1/4] Running Trivy...
   -> Done.
[2/4] Running Semgrep...
   -> Done.
[3/4] Running Gitleaks...
   -> Done.
[4/4] Skipping ZAP (no URL provided or disabled).

[*] Generating Final Report...
Generated security_audit.json with 4 issues.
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

Full findings land in `security_audit.json`; raw scanner output in
`.security_reports/`.

## Usage

Scan the current directory:

```bash
warden
```

A missing scanner, unexpected scanner exit or unusable report makes the scan
incomplete. Warden exits `3` unless a blocking finding already makes it `1`.
Use `--report-version 2` for machine-readable coverage. Use `--output-dir`
with a new path outside the project to isolate concurrent scans. On a machine without Trivy or Gitleaks, pass
`--no-strict` to let the scan pass with a warning:

```bash
warden --no-strict
```

Add an experimental DAST scan against a running application you are
authorized to attack:

```bash
warden --url "http://localhost:3000"
```

Or without installing anything, using the bundled container:

```bash
docker build -t warden:local .
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd):/src" warden:local
```

Configure per-project with a `.warden.yaml`:

```yaml
target_url: "http://localhost:3000"
exclude_dirs:
  - "node_modules/"
tools:
  gitleaks: false
```

## Status and limits

- **Source only.** Warden is not published as a package or an image, and has no
  releases. Clone it, or pin the GitHub Action to a commit SHA.
- **Not a gate for untrusted pull requests.** A change can switch off scanners or
  suppress its own findings through files and comments that the scanners honor.
  Read [Gating pull requests](docs/guides/ci-github-actions.md#gating-pull-requests)
  before you rely on the exit code for code from people you do not trust.
- **DAST is experimental.** The automated tests never run the real ZAP. On Linux
  the ZAP container may be unable to reach an app on the host or write its report.
  Such a scan exits `3`, not `0`, unless you pass `--no-strict`.

## Documentation

| Guide | For |
| --- | --- |
| [Getting started](docs/getting-started.md) | First install and first scan, start to finish |
| [Configuring scans](docs/guides/configuring-scans.md) | Excluding directories, disabling tools, setting a DAST target |
| [Running with Docker](docs/guides/running-with-docker.md) | Containerised scans, including the DAST setup |
| [Using Warden in CI](docs/guides/ci-github-actions.md) | GitHub Actions, and other CI systems |
| [Troubleshooting](docs/guides/troubleshooting.md) | Skipped tools, permission errors, config that won't take |
| [CLI reference](docs/reference/cli.md) | Every command, flag, and exit code |
| [Configuration reference](docs/reference/configuration.md) | Every config key and environment variable |
| [Report format](docs/reference/report-format.md) | The `security_audit.json` schema and severity mapping |
| [Architecture](docs/architecture/overview.md) | How it fits together and why |

Full index: [docs/README.md](docs/README.md).

## Project structure

```
src/warden/    Typed Python package and CLI implementation
bin/          Shell and PowerShell wrappers for running from a checkout
tests/        Pytest suite, with scanner output fixtures
docs/         Documentation
action.yml    Composite GitHub Action
Dockerfile    Container bundling Warden with the scanners
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and
the quality gate (`ruff`, `ty`, `pytest`).

## License

MIT. See [LICENSE](LICENSE).
