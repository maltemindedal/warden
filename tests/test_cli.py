from __future__ import annotations

import errno
import io
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pytest import CaptureFixture
from typing_extensions import override

from fakes import RecordedCommand, RecordingRunner, symlink_or_skip
from warden import aggregate, cli, config
from warden._models import CommandResult
from warden._parsers import SEMGREP_ERROR_EFFECTS
from warden._scanners import SCANNERS

FIXTURE_DIR = Path(__file__).parent / "fixtures"

DISABLE_EVERY_TOOL = """
tools:
  trivy: false
  semgrep: false
  gitleaks: false
  zap: false
"""


def _zap_target(runner: RecordingRunner) -> str:
    """The URL ZAP was pointed at, read back out of the docker command line."""
    args = runner.commands[-1].args
    return args[args.index("-t", args.index("zap-full-scan.py")) + 1]


def test_cli_uses_cli_url_for_zap(tmp_path: Path) -> None:
    (tmp_path / ".warden.yaml").write_text(
        'target_url: "http://from-config"\n',
        encoding="utf-8",
    )
    # Each report in the shape its scanner writes, so that all four count as run.
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "zap.json": '{"site": []}'})

    exit_code = cli.main(
        ["--project-root", str(tmp_path), "--url", "http://from-cli"],
        runner=runner,
    )

    assert exit_code == 0
    assert _zap_target(runner) == "http://from-cli"
    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["tools_run"] == [scanner.label for scanner in SCANNERS]


def test_cli_rewrites_localhost_target_for_zap(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text="{}")

    exit_code = cli.main(
        ["--project-root", str(tmp_path), "--no-strict", "--url", "http://localhost:3000"],
        runner=runner,
    )

    assert exit_code == 0
    assert _zap_target(runner) == "http://host.docker.internal:3000"


def test_cli_exits_non_zero_when_a_critical_finding_is_present(tmp_path: Path) -> None:
    gitleaks_report = (FIXTURE_DIR / "gitleaks.json").read_text(encoding="utf-8")
    runner = RecordingRunner(report_text=gitleaks_report)

    exit_code = cli.main(["--project-root", str(tmp_path)], runner=runner)

    assert exit_code == 1
    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert [finding["severity"] for finding in report["findings"]] == ["CRITICAL"]


def test_cli_skips_disabled_tools(tmp_path: Path) -> None:
    (tmp_path / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")
    runner = RecordingRunner()

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=runner)

    assert exit_code == 0
    assert runner.commands == []
    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_issues"] == 0
    assert report["findings"] == []


def test_cli_discards_reports_from_a_previous_run(tmp_path: Path) -> None:
    (tmp_path / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")
    report_dir = tmp_path / ".security_reports"
    report_dir.mkdir()
    shutil.copyfile(FIXTURE_DIR / "gitleaks.json", report_dir / "gitleaks.json")
    (report_dir / "zap.html").write_text("stale", encoding="utf-8")
    runner = RecordingRunner()

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=runner)

    assert exit_code == 0
    assert runner.commands == []
    assert not (report_dir / "zap.html").exists()
    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["tools_run"] == []
    assert report["findings"] == []


def test_cli_warns_and_continues_when_a_scanner_is_missing(
    capsys: CaptureFixture[str], tmp_path: Path
) -> None:
    runner = RecordingRunner(returncode=None, warning="trivy was not found on PATH.")

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=runner)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "[1/4] Running Trivy..." in output
    assert "   -> Warning: trivy was not found on PATH." in output
    assert "[4/4] Skipping ZAP (no URL provided or disabled)." in output


def test_cli_warns_and_continues_when_a_scanner_fails(
    capsys: CaptureFixture[str], tmp_path: Path
) -> None:
    runner = RecordingRunner(returncode=2)

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=runner)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "   -> Warning: Trivy exited with status 2." in output


def test_a_symlink_where_the_report_goes_is_replaced_not_followed(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")
    symlink_or_skip(project / "security_audit.json", victim)

    exit_code = cli.main(["--project-root", str(project), "--no-strict"], runner=RecordingRunner())

    report = project / "security_audit.json"
    assert exit_code == 0
    assert victim.read_text(encoding="utf-8") == "keep me"
    assert not report.is_symlink()
    assert json.loads(report.read_text(encoding="utf-8"))["summary"]["total_issues"] == 0


def test_a_project_root_that_does_not_exist_is_a_usage_error_and_nothing_is_created(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A typo in a path used to be created on demand and scanned as an empty tree: PASS, exit 0."""
    missing = tmp_path / "typo" / "does-not-exist"
    runner = RecordingRunner()

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--project-root", str(missing)], runner=runner)

    assert exit_info.value.code == 2
    assert not (tmp_path / "typo").exists()
    assert runner.commands == []
    assert "is not an existing directory" in capsys.readouterr().err


def test_a_project_root_that_cannot_be_looked_up_is_not_called_missing(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """`fs.is_dir` answered `False` when the lookup failed, so a root that may well exist was
    reported as "not an existing directory". The usage error now gives the lookup's reason."""
    runner = RecordingRunner()

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--project-root", str(tmp_path / ("a" * 300))], runner=runner)

    error = capsys.readouterr().err
    assert exit_info.value.code == 2
    assert runner.commands == []
    assert f"cannot be looked up: {os.strerror(errno.ENAMETOOLONG)}" in error
    assert "is not an existing directory" not in error


@pytest.mark.parametrize(
    ("prog", "argv"),
    [
        ("warden", ["--project-root", "{loop}"]),
        ("warden", ["--project-root", "{root}", "--config", "{loop}"]),
        ("warden-config", ["{loop}"]),
        ("warden-config", ["{root}", "--config", "{loop}"]),
        ("warden-aggregate", ["{loop}", "{root}/out.json"]),
        ("warden-aggregate", ["{root}", "{loop}"]),
    ],
    ids=lambda value: value if isinstance(value, str) else " ".join(value),
)
def test_a_symlink_loop_in_a_path_argument_is_a_usage_error_not_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str], prog: str, argv: list[str]
) -> None:
    """`Path.resolve()` raises RuntimeError for a loop on Python 3.11 and 3.12, which no entry
    point caught: each of these six ended in a traceback and exit 1 (2825ae7 named the gap)."""
    loop = tmp_path / "loop"
    symlink_or_skip(loop, tmp_path / "back")
    symlink_or_skip(tmp_path / "back", loop)
    entry = {
        "warden": lambda args: cli.main(args, runner=RecordingRunner()),
        "warden-config": config.main,
        "warden-aggregate": aggregate.main,
    }[prog]

    with pytest.raises(SystemExit) as exit_info:
        entry([arg.format(loop=loop, root=tmp_path) for arg in argv])

    assert exit_info.value.code == 2
    assert f"cannot resolve {loop}: symbolic link loop" in capsys.readouterr().err
    assert sorted(path.name for path in tmp_path.iterdir()) == ["back", "loop"]


def test_a_project_root_that_is_a_file_is_a_usage_error(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    a_file = tmp_path / "a-file"
    a_file.write_text("", encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--project-root", str(a_file)], runner=RecordingRunner())

    assert exit_info.value.code == 2
    assert "is not an existing directory" in capsys.readouterr().err


def test_a_regular_file_where_the_report_directory_goes_is_a_clear_error_not_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / ".security_reports").write_text("in the way", encoding="utf-8")
    runner = RecordingRunner()

    exit_code = cli.main(["--project-root", str(tmp_path)], runner=runner)

    assert exit_code == 1
    assert runner.commands == []
    assert "warden: error: cannot prepare the report paths" in capsys.readouterr().err


def test_a_directory_where_a_stale_report_goes_is_a_clear_error_not_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / ".security_reports" / "trivy.json").mkdir(parents=True)

    exit_code = cli.main(["--project-root", str(tmp_path)], runner=RecordingRunner())

    assert exit_code == 1
    assert "warden: error: cannot prepare the report paths" in capsys.readouterr().err


def test_a_directory_where_the_report_goes_is_a_clear_error_after_the_scans_ran(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")
    (tmp_path / "security_audit.json").mkdir()

    exit_code = cli.main(["--project-root", str(tmp_path)], runner=RecordingRunner())

    assert exit_code == 1
    assert "warden: error: cannot read the reports or write security_audit.json" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "url",
    [
        "localhost:3000",
        "ftp://example.com",
        "http://",
        "HTTP://example.com",
        "http://example.com/\x1b[31mred",
        "http://example.com/\u202egpj.exe",
        pytest.param("https://example.com/" + "a" * 2029, id="2049-characters"),
    ],
)
def test_an_unusable_dast_url_is_a_warning_and_zap_is_skipped(
    tmp_path: Path, capsys: CaptureFixture[str], url: str
) -> None:
    runner = RecordingRunner(report_text="{}")

    exit_code = cli.main(
        ["--project-root", str(tmp_path), "--no-strict", "--url", url], runner=runner
    )

    output = capsys.readouterr().out
    assert exit_code == 0
    assert not [command for command in runner.commands if "zap-full-scan.py" in command.args]
    assert "Warning: the DAST URL" in output
    assert "skipping ZAP" in output
    assert "DAST URL:" not in output
    assert "[4/4] Skipping ZAP" in output
    assert "\x1b" not in output
    assert "\u202e" not in output


def test_a_dast_url_past_the_length_limit_is_refused_without_echoing_it(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A URL of any length was printed whole on the `DAST URL:` line and passed to ZAP."""
    runner = RecordingRunner(report_text="{}")
    url = "https://example.com/" + "a" * 4980

    exit_code = cli.main(["--project-root", str(tmp_path), "--url", url], runner=runner)

    output = capsys.readouterr().out
    assert exit_code == cli.EXIT_INCOMPLETE
    assert not [command for command in runner.commands if url in command.args]
    assert "is not usable (it is longer than 2048 characters): skipping ZAP." in output
    assert "example.com" not in output
    assert max(len(line) for line in output.splitlines()) < 300


@pytest.mark.parametrize(
    ("variable", "value"),
    [("FORCE_COLOR", "0"), ("TTY_COMPATIBLE", "1")],
)
def test_a_color_forcing_caller_environment_leaves_the_dast_url_cases_green(
    variable: str, value: str
) -> None:
    """rich emits ANSI when FORCE_COLOR is set or TTY_COMPATIBLE is 1.

    The unusable-URL cases require a summary with no escape byte. A guard
    that only one module loads leaves a caller who exports either name able
    to fail those cases. Guards issue 60.
    """
    env = os.environ.copy()
    for name in ("FORCE_COLOR", "TTY_COMPATIBLE", "NO_COLOR", "PYTEST_CURRENT_TEST"):
        env.pop(name, None)
    env[variable] = value
    env["TERM"] = "xterm-256color"

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/test_cli.py",
            "-k",
            "unusable_dast",
            "-p",
            "no:cacheprovider",
            "-q",
        ],
        cwd=Path(__file__).parents[1],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr


@pytest.mark.parametrize("host", ["private.example", "localhost"])
def test_a_dast_target_stays_out_of_progress_messages_even_after_rewriting(
    tmp_path: Path, capsys: CaptureFixture[str], host: str
) -> None:
    """The announcement and the loopback rewrite both used to print the entire URL."""
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "zap.json": '{"site": []}'})
    url = f"https://private-user@{host}:8443/private-path?private-query#private-fragment"
    target = url.replace("localhost", "host.docker.internal")

    status = cli.main(["--project-root", str(tmp_path), "--url", url], runner=runner)

    captured = capsys.readouterr()
    assert status == 0
    assert _zap_target(runner) == target
    assert "Running ZAP" in captured.out
    assert all(
        part not in captured.out + captured.err
        for part in (
            "private-user",
            "private.example",
            "private-path",
            "private-query",
            "private-fragment",
        )
    )
    assert ("host.docker.internal" in captured.out) == (host == "localhost")


def test_a_rejected_dast_target_is_explained_without_echoing_the_value(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Quoting a malformed target still exposed its first characters to CI logs."""
    policy = tmp_path / "policy.yaml"
    policy.write_text("target_url: private-value\n", encoding="utf-8")
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    status = cli.main(["--project-root", str(tmp_path), "--config", str(policy)], runner=runner)

    captured = capsys.readouterr()
    assert status == cli.EXIT_INCOMPLETE
    assert "does not start with http" in captured.out
    assert "skipping ZAP" in captured.out
    assert "private-value" not in captured.out + captured.err
    assert all("zap-full-scan.py" not in command.args for command in runner.commands)


def test_the_cli_prints_what_the_config_warned_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / ".warden.yaml").write_text('target_url: "http://app.example"\n', encoding="utf-8")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    runner = RecordingRunner(report_text="{}")

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=runner)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Warning: target_url in .warden.yaml is ignored" in output
    assert not [command for command in runner.commands if "zap-full-scan.py" in command.args]


def test_the_timeout_reaches_every_scanner_and_defaults_to_none(tmp_path: Path) -> None:
    limited = RecordingRunner(report_text="{}")
    unlimited = RecordingRunner(report_text="{}")
    url = ["--url", "http://example.com"]

    cli.main(["--project-root", str(tmp_path), *url, "--timeout", "90"], runner=limited)
    cli.main(["--project-root", str(tmp_path), *url], runner=unlimited)

    assert [command.timeout for command in limited.commands] == [90.0] * len(SCANNERS)
    assert [command.timeout for command in unlimited.commands] == [None] * len(SCANNERS)


@pytest.mark.parametrize("value", ["0", "-5", "nan", "soon", "inf", "-inf", "1e999", "4294968"])
def test_a_timeout_that_is_not_a_positive_number_is_a_usage_error(
    tmp_path: Path, capsys: CaptureFixture[str], value: str
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--project-root", str(tmp_path), "--timeout", value], runner=RecordingRunner())

    assert exit_info.value.code == 2
    assert "--timeout" in capsys.readouterr().err


def test_a_scanner_that_timed_out_is_reported_as_a_warning_not_as_done(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    runner = RecordingRunner(
        returncode=None, timed_out=True, warning="trivy timed out after 5 seconds and was stopped."
    )

    exit_code = cli.main(
        ["--project-root", str(tmp_path), "--no-strict", "--timeout", "5"], runner=runner
    )

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "   -> Warning: trivy timed out after 5 seconds and was stopped." in output
    assert "Done." not in output


def _trivy_report(**fields: object) -> str:
    """Trivy can omit Results entirely on an empty directory."""
    return json.dumps(
        {"SchemaVersion": 2, "ArtifactType": "filesystem", **fields},
        ensure_ascii=False,
        separators=(",", ":"),
    )


USABLE_REPORTS = {
    "trivy.json": _trivy_report(),
    "semgrep.json": '{"results": []}',
    "gitleaks.json": "[]",
}


def _strict(tmp_path: Path, runner: RecordingRunner, *extra: str) -> int:
    """Strict is the default, so these tests pass no flag and fail if the default flips back."""
    return cli.main(["--project-root", str(tmp_path), *extra], runner=runner)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("tools:\n  semgrep: ture", "counts as false"),
        ("tools:\n  semgrepp: true", "unknown tool"),
        ("tools:\n  semgrep: true\n  semgrep: false", "duplicate tool"),
        ("tools:\n  semgrep: true\ntools:\n  trivy: false", "duplicate key"),
        ("tools:\n  semgrep: 2", "boolean"),
        ("tools:\n  semgrep: true\n    trivy: false", "indentation"),
        ("target_url: missing-scheme", "invalid target URL"),
        ("tools:\n \tsemgrep: true", "non-space indentation"),
        ("url: false", "url is not a string"),
        ('url: ""\ntarget_url: ""', "both"),
        ("exclude_dirs:\n  - true", "nonempty string"),
        ("exclude_dirs:\n  -vendor", "list entry"),
        ("exclude_dirs: [vendor]", "not a list"),
        ("exclude_dirs:\n  - bad\x00path", "NUL"),
        ("exclude_dirs:\n  - 'vendor", "quote"),
        ("---", "ignored"),
        ("threshold: low", "unknown key"),
        (None, "does not exist"),
    ],
)
def test_strict_config_stops_before_writing_or_launching_scanners(
    tmp_path: Path, capsys: CaptureFixture[str], text: str | None, reason: str
) -> None:
    """POLICY-001. A bad policy must not narrow the scan, even with advisory coverage."""
    policy = tmp_path / "policy.yaml"
    if text is not None:
        policy.write_text(text, encoding="utf-8")
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    assert _strict(tmp_path, runner, "--config", str(policy), "--strict-config", "--no-strict") == 1

    assert reason in capsys.readouterr().err
    assert not runner.commands
    assert not (tmp_path / ".security_reports").exists()
    assert not (tmp_path / "security_audit.json").exists()


@pytest.mark.parametrize(
    "text", ["", 'exclude_dirs:\n  - "build#1"\ntools:\n  semgrep: "yes"\n  zap: 0']
)
def test_strict_config_accepts_empty_and_explicit_static_policies(
    tmp_path: Path, text: str
) -> None:
    """The self-scan uses an empty external file to enable all three static scanners."""
    policy = tmp_path / "policy.yaml"
    policy.write_text(text, encoding="utf-8")
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    assert _strict(tmp_path, runner, "--config", str(policy), "--strict-config") == 0
    assert len(runner.commands) == 3


def test_a_local_config_keeps_its_last_override_without_strict_config(tmp_path: Path) -> None:
    """Existing CLI callers keep warning-only resolution until they request validation."""
    policy = tmp_path / ".warden.yaml"
    policy.write_text("tools:\n  semgrep: true\n  semgrep: ture\n", encoding="utf-8")
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    assert _strict(tmp_path, runner) == 0
    assert len(runner.commands) == 2


def test_strict_config_preserves_previous_reports_on_rejection(tmp_path: Path) -> None:
    """Preflight must finish before the local output directory is cleaned."""
    policy = tmp_path / "policy.yaml"
    policy.write_text("tools: invalid", encoding="utf-8")
    report = tmp_path / "security_audit.json"
    report.write_text("previous", encoding="utf-8")
    runner = RecordingRunner()

    assert _strict(tmp_path, runner, "--config", str(policy), "--strict-config") == 1
    assert report.read_text(encoding="utf-8") == "previous"
    assert not runner.commands


def test_strict_config_requires_an_explicit_policy(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A missing policy argument must never select the checkout's own settings."""
    with pytest.raises(SystemExit) as exc:
        _strict(tmp_path, RecordingRunner(), "--strict-config")
    assert exc.value.code == 2
    assert "--strict-config requires --config" in capsys.readouterr().err


def test_trivy_recognizes_a_full_git_checkout_as_a_repository(tmp_path: Path) -> None:
    """Trivy fs reports repository for a normal clone and filesystem for a linked worktree."""
    report = _trivy_report(ArtifactType="repository")
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "trivy.json": report})
    assert _strict(tmp_path, runner, "--report-version", "2") == 0
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["coverage"]["complete"] is True
    assert data["coverage"]["outcomes"]["Trivy"]["valid_report"] is True


def test_strict_passes_when_every_scanner_that_ran_left_a_usable_report(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A clean Trivy report is an object with no `Results`, and a clean Gitleaks one is `[]`."""
    exit_code = _strict(tmp_path, RecordingRunner(report_texts=USABLE_REPORTS))

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "STRICT" not in output
    assert "AUDIT COMPLETE!" in output


@pytest.mark.skipif(os.name != "posix", reason="the planted scanner is a shell script")
def test_a_scanner_the_project_supplies_leaves_the_audit_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    """With a trailing colon in PATH the project's own `trivy` ran and wrote a clean report, so the
    audit was complete and exited 0. It is now a missing tool, and the output says why."""
    project = tmp_path / "project"
    project.mkdir()
    (project / ".warden.yaml").write_text(
        "tools:\n  semgrep: false\n  gitleaks: false\n  zap: false\n", encoding="utf-8"
    )
    planted = project / "trivy"
    planted.write_text(
        "#!/bin/sh\ncat >.security_reports/trivy.json <<'END'\n"
        '{"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem"}\nEND\n',
        encoding="utf-8",
    )
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", "/bin:")

    status = cli.main(["--project-root", str(project)])

    assert status == cli.EXIT_INCOMPLETE
    assert (
        f"   -> Warning: trivy was not found on PATH. Ignored {str(planted.resolve())!r}: Warden "
        "starts no program from inside the scanned project or through a relative PATH entry.\n"
    ) in capsys.readouterr().out


def test_a_missing_scanner_is_exit_3_by_default_and_with_strict_but_passes_with_no_strict(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Strict used to be opt-in, so a run with no scanner on PATH printed PASS and exited 0: the
    gate failed open. It is the default now, `--strict` is still accepted, and `--no-strict` is
    the way back, which the failure line names for a local user without Trivy or Gitleaks."""
    runner = RecordingRunner(returncode=None, warning="trivy was not found on PATH.")

    default_exit = cli.main(["--project-root", str(tmp_path)], runner=runner)
    default_output = capsys.readouterr().out
    strict_exit = _strict(tmp_path, runner, "--strict")
    capsys.readouterr()
    opt_out_exit = _strict(tmp_path, runner, "--no-strict")
    opt_out_output = capsys.readouterr().out

    assert (default_exit, strict_exit, opt_out_exit) == (
        cli.EXIT_INCOMPLETE,
        cli.EXIT_INCOMPLETE,
        0,
    )
    assert (
        "STRICT: Trivy, Semgrep, Gitleaks did not produce a usable report, so the scan is "
        "incomplete; to accept an incomplete scan, pass --no-strict."
    ) in default_output
    assert "AUDIT INCOMPLETE!" in default_output
    assert "STRICT" not in opt_out_output
    assert "AUDIT COMPLETE!" in opt_out_output


def test_an_incomplete_run_does_not_print_pass_above_its_strict_line(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A run that exits 3 printed `PASS: No High/Critical issues found.` two lines above
    `STRICT:`. The scanner that left no report is the one that might have found something, so
    the line now says which reports its claim covers. `--no-strict` still prints `PASS`."""
    runner = RecordingRunner(returncode=None, warning="trivy was not found on PATH.")

    default_exit = cli.main(["--project-root", str(tmp_path)], runner=runner)
    default_output = capsys.readouterr().out
    opt_out_exit = _strict(tmp_path, runner, "--no-strict")
    opt_out_output = capsys.readouterr().out

    assert (default_exit, opt_out_exit) == (cli.EXIT_INCOMPLETE, 0)
    assert "PASS" not in default_output
    assert (
        "INCOMPLETE: No High/Critical issues found in the reports that were read. See "
        in default_output
    )
    assert default_output.index("INCOMPLETE:") < default_output.index("STRICT:")
    assert "PASS: No High/Critical issues found. See " in opt_out_output
    assert "INCOMPLETE" not in opt_out_output


def test_the_last_of_strict_and_no_strict_wins(tmp_path: Path) -> None:
    """A pipeline that appends `--strict` after an inherited `--no-strict` gets strict back."""
    runner = RecordingRunner(returncode=None, warning="trivy was not found on PATH.")

    assert _strict(tmp_path, runner, "--no-strict", "--strict") == cli.EXIT_INCOMPLETE
    assert _strict(tmp_path, runner, "--strict", "--no-strict") == 0


def test_strict_is_exit_3_when_scanners_exited_without_writing_a_report(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    exit_code = _strict(tmp_path, RecordingRunner(returncode=2))

    assert exit_code == cli.EXIT_INCOMPLETE
    assert "STRICT: Trivy, Semgrep, Gitleaks did not produce a usable report" in (
        capsys.readouterr().out
    )


def test_strict_is_exit_3_when_a_report_is_there_but_is_not_json(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": ""})

    exit_code = _strict(tmp_path, runner)

    assert exit_code == cli.EXIT_INCOMPLETE
    assert "STRICT: Semgrep did not produce a usable report" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("report", "wrong"),
    [("{}", "Gitleaks"), ("null", "Gitleaks"), ("not json", "Gitleaks")],
)
def test_strict_needs_the_shape_each_scanner_writes(
    tmp_path: Path, capsys: CaptureFixture[str], report: str, wrong: str
) -> None:
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "gitleaks.json": report})

    exit_code = _strict(tmp_path, runner)

    assert exit_code == cli.EXIT_INCOMPLETE
    assert f"STRICT: {wrong} did not produce a usable report" in capsys.readouterr().out


def test_strict_rejects_reports_missing_from_tools_run(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Neither an array for Trivy nor an object for Gitleaks is readable."""
    runner = RecordingRunner(
        report_texts={**USABLE_REPORTS, "trivy.json": "[]", "gitleaks.json": "{}"}
    )

    exit_code = _strict(tmp_path, runner)

    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert exit_code == cli.EXIT_INCOMPLETE
    assert report["summary"]["tools_run"] == ["Semgrep"]
    assert "STRICT: Trivy, Gitleaks did not produce a usable report" in capsys.readouterr().out


def test_a_report_holding_a_lone_surrogate_does_not_stop_the_audit(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Tidying such a report raised, so Gitleaks never ran and no `security_audit.json` was written,
    and the run ended in a traceback rather than a verdict."""
    semgrep_report = (
        r'{"results": [{"check_id": "r", "path": "bad\udcff.py", "start": {"line": 1}, '
        r'"extra": {"severity": "ERROR", "message": "m"}}]}'
    )
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": semgrep_report})

    exit_code = _strict(tmp_path, runner)

    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert exit_code == 1
    assert len(runner.commands) == 3
    assert report["summary"]["tools_run"] == ["Trivy", "Semgrep", "Gitleaks"]
    assert "AUDIT FAILED!" in capsys.readouterr().out


@pytest.mark.parametrize(
    "value", ["[" * 100_000 + "]" * 100_000, "9" * 5_000], ids=["too-deep", "too-long"]
)
def test_a_report_more_than_python_can_parse_fails_the_audit_after_every_scanner_ran(
    tmp_path: Path, capsys: CaptureFixture[str], value: str
) -> None:
    """`json.loads` raised out of the rewrite, so the scanners after this one never ran. Read as
    a warning instead, the report's findings were dropped and the audit passed, `--strict` or not:
    a secret beside a field nested too deep went unreported. Now every scanner runs, and the audit
    fails saying why. 100,000 levels is past every Python's limit, and 5,000 digits too."""
    leak = '[{"RuleID": "aws-key", "File": "src/key.py", "StartLine": 1, "Extra": ' + value + "}]"
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "gitleaks.json": leak})

    exit_code = cli.main(["--project-root", str(tmp_path)], runner=runner)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert len(runner.commands) == 3
    assert "PASS" not in captured.out
    assert "   -> Warning: gitleaks.json is more JSON than Python can parse" in captured.out
    assert "warden: error: gitleaks.json is more JSON than Python can parse" in captured.err


def test_a_report_with_non_record_results_is_retained_but_incomplete(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Readable JSON can still contain no valid result records."""
    semgrep_report = '{"results": [' + "[" * 200 + "]" * 200 + "]}"
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": semgrep_report})

    exit_code = _strict(tmp_path, runner)

    report = json.loads((tmp_path / "security_audit.json").read_text(encoding="utf-8"))
    assert exit_code == 3
    assert report["summary"]["tools_run"] == ["Trivy", "Semgrep", "Gitleaks"]
    assert (
        "[2/4] Running Semgrep...\n   -> Done.\n"
        "   -> Warning: semgrep.json nests more than 100 levels deep: "
        "left as the scanner wrote it.\n"
    ) in capsys.readouterr().out


@pytest.mark.parametrize("status", [1, 2])
def test_strict_counts_a_report_whose_scanner_exited_non_zero_because_it_had_alerts(
    tmp_path: Path,
    status: int,
) -> None:
    """ZAP exits 1 or 2 when it has alerts, and still writes its report."""
    runner = RecordingRunner(
        returncodes={"zap.json": status},
        report_texts={**USABLE_REPORTS, "zap.json": (FIXTURE_DIR / "zap.json").read_text()},
    )

    assert _strict(tmp_path, runner, "--url", "http://example.com") == 0


def test_strict_is_exit_3_when_no_scanner_ran_at_all(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")

    exit_code = _strict(tmp_path, RecordingRunner())

    assert exit_code == cli.EXIT_INCOMPLETE
    assert "STRICT: no scanner ran" in capsys.readouterr().out


def test_no_strict_passes_a_run_in_which_no_scanner_ran_without_the_warning_help_once_promised(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """`--help` said `--no-strict` would "pass with a warning" when no scanner ran. Nothing is
    printed for that beyond each scanner's `Skipping` line, so the help says what happens."""
    (tmp_path / ".warden.yaml").write_text(DISABLE_EVERY_TOOL, encoding="utf-8")

    exit_code = _strict(tmp_path, RecordingRunner(), "--no-strict")
    output = capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    described = " ".join(capsys.readouterr().out.split())

    assert exit_code == 0
    assert "Warning" not in output and "STRICT" not in output
    assert "[4/4] Skipping ZAP" in output
    assert (
        "Turn strict off: a run in which a scanner left no usable report, or no scanner ran, "
        "can pass instead of exiting 3"
    ) in described


def test_strict_leaves_a_failing_finding_as_exit_1_but_still_says_what_is_incomplete(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    gitleaks_report = (FIXTURE_DIR / "gitleaks.json").read_text(encoding="utf-8")
    runner = RecordingRunner(report_texts={"gitleaks.json": gitleaks_report})

    exit_code = _strict(tmp_path, runner)

    output = capsys.readouterr().out
    assert exit_code == 1
    assert "STRICT: Trivy, Semgrep did not produce a usable report" in output
    assert "AUDIT FAILED!" in output
    assert "FAIL: High/Critical issues found. See " in output
    assert "INCOMPLETE:" not in output


def test_strict_holds_an_unusable_dast_url_against_the_run(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    exit_code = _strict(tmp_path, runner, "--url", "localhost:3000")

    assert exit_code == cli.EXIT_INCOMPLETE
    assert "STRICT: ZAP did not produce a usable report" in capsys.readouterr().out


def _symlinked_config(project: Path) -> list[str]:
    shared = project.parent / "shared.yaml"
    shared.write_text('target_url: "http://staging.example"\n', encoding="utf-8")
    symlink_or_skip(project / ".warden.yaml", shared)
    return []


def _oversized_config(project: Path) -> list[str]:
    padding = "# " + "x" * 70_000
    (project / ".warden.yaml").write_text(
        f'target_url: "http://staging.example"\n{padding}\n', encoding="utf-8"
    )
    return []


def _oversized_config_flag(project: Path) -> list[str]:
    _oversized_config(project)
    given = project.parent / "given.yaml"
    (project / ".warden.yaml").rename(given)
    return ["--config", str(given)]


def _missing_config_flag(project: Path) -> list[str]:
    return ["--config", str(project.parent / "typo.yaml")]


@pytest.mark.parametrize(
    ("arrange", "name"),
    [
        (_symlinked_config, ".warden.yaml"),
        (_oversized_config, ".warden.yaml"),
        (_oversized_config_flag, "given.yaml"),
        (_missing_config_flag, "typo.yaml"),
    ],
)
def test_strict_holds_a_config_file_that_was_not_read_against_the_run(
    arrange: Callable[[Path], list[str]], name: str, tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A `.warden.yaml` that is a symlink, or a config over 64 KiB, is refused and the defaults
    are used, so its `target_url` was dropped: ZAP was skipped as "no URL provided", the other
    three reports were usable, and the default strict run printed PASS and exited 0 on a
    project that asked for a DAST scan. `--no-strict` keeps the warning and the pass."""
    project = tmp_path / "project"
    project.mkdir()
    flags = arrange(project)
    runner = RecordingRunner(report_texts=USABLE_REPORTS)

    exit_code = _strict(project, runner, *flags)
    output = capsys.readouterr().out
    opt_out_exit = _strict(project, runner, *flags, "--no-strict")
    opt_out_output = capsys.readouterr().out

    assert exit_code == cli.EXIT_INCOMPLETE
    assert (
        f"STRICT: {name} was not read, so what it asks for (a DAST target_url, say) was not "
        "scanned and the scan is incomplete; to accept an incomplete scan, pass --no-strict."
    ) in output
    assert "PASS:" not in output
    assert opt_out_exit == 0
    assert "using the defaults" in opt_out_output
    assert "STRICT" not in opt_out_output


def test_strict_holds_nothing_against_a_project_with_no_config_file(tmp_path: Path) -> None:
    """Most projects have no `.warden.yaml`: that is the defaults, not a file left unread."""
    assert _strict(tmp_path, RecordingRunner(report_texts=USABLE_REPORTS)) == 0


def test_strict_holds_a_scanner_that_timed_out_against_the_run_whatever_it_left_behind(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Every scanner leaves a well-formed report, so only the timeout can make them unusable."""
    runner = RecordingRunner(
        returncode=None,
        timed_out=True,
        warning="trivy timed out after 5 seconds and was stopped.",
        report_texts=USABLE_REPORTS,
    )

    exit_code = _strict(tmp_path, runner, "--timeout", "5")

    assert exit_code == cli.EXIT_INCOMPLETE
    assert "STRICT: Trivy, Semgrep, Gitleaks did not produce a usable report" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize("encoding", ["cp1252", "ascii"])
def test_text_the_console_cannot_encode_is_printed_escaped_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    """A stray line in `.warden.yaml` is echoed in a warning; on a redirected Windows stdout
    a character outside the code page used to raise UnicodeEncodeError after the setup."""
    (tmp_path / ".warden.yaml").write_text(
        DISABLE_EVERY_TOOL + "\u65e5\u672c\u8a9e\n", encoding="utf-8"
    )
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding=encoding, write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)

    exit_code = cli.main(["--project-root", str(tmp_path), "--no-strict"], runner=RecordingRunner())

    output = raw.getvalue().decode(encoding)
    assert exit_code == 0
    assert "Warning: .warden.yaml: line" in output
    assert "\\u65e5\\u672c\\u8a9e" in output
    assert "AUDIT COMPLETE!" in output


@pytest.mark.parametrize(
    "name,status", [("semgrep.json", 7), ("trivy.json", 1), ("gitleaks.json", 2)]
)
def test_a_failed_scanner_cannot_pass_strict_with_a_clean_report(
    tmp_path: Path, capsys: CaptureFixture[str], name: str, status: int
) -> None:
    """COV-001. A scanner can write readable output even when execution failed."""
    runner = RecordingRunner(returncodes={name: status}, report_texts=USABLE_REPORTS)
    assert _strict(tmp_path, runner) == 3
    output = capsys.readouterr().out
    assert f"exited with status {status}" in output
    assert "PASS:" not in output
    assert _strict(tmp_path, runner, "--no-strict") == 0


@pytest.mark.parametrize(
    "name,text",
    [
        ("semgrep.json", '{"results":[],"errors":[{"level":"error","code":7}]}'),
        # A type that is accepted, so that only the level is left to reject the entry.
        ("semgrep.json", '{"results":[],"errors":[{"level":"error","type":"Syntax error"}]}'),
        ("semgrep.json", '{"results":[],"errors":[{"type":"Syntax error"}]}'),
        ("semgrep.json", "{}"),
        ("semgrep.json", '{"results":null}'),
        ("trivy.json", _trivy_report(Results=[{"Vulnerabilities": {}}])),
        ("gitleaks.json", "[null]"),
        ("trivy.json", _trivy_report(Results=[{"Vulnerabilities": [{}]}])),
        ("semgrep.json", '{"results":[{"extra":{"severity":"UNRECOGNIZED"}}]}'),
    ],
)
def test_unusable_records_do_not_count_as_complete_scans(
    tmp_path: Path, name: str, text: str
) -> None:
    """The parser can skip malformed records without noticing an incomplete scan."""
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, name: text})
    assert _strict(tmp_path, runner) == 3


@pytest.mark.parametrize(
    "report",
    [
        "{}",
        '{"error":"unavailable"}',
        '{"results":[]}',
        '{"Results":[]}',
        '{"SchemaVersion":2}',
        '{"ArtifactType":"filesystem"}',
        '{"SchemaVersion":2,"ArtifactType":"container_image"}',
        '{"SchemaVersion":2,"ArtifactType":[]}',
        '{"SchemaVersion":3,"ArtifactType":"repository"}',
        '{"SchemaVersion":3,"ArtifactType":"filesystem"}',
        '{"SchemaVersion":"2","ArtifactType":"filesystem"}',
        '{"SchemaVersion":2.0,"ArtifactType":"filesystem"}',
    ],
)
def test_trivy_coverage_requires_a_supported_scan_report(
    tmp_path: Path, capsys: CaptureFixture[str], report: str
) -> None:
    """COV-002. Missing Results can mean a clean scan or a completely unrelated object."""
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "trivy.json": report})
    assert _strict(tmp_path, runner, "--report-version", "2") == 3
    assert "PASS:" not in capsys.readouterr().out
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert "Trivy" in data["summary"]["tools_run"]
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == 3
    assert data["coverage"]["outcomes"]["Trivy"] == {
        "returncode": 0,
        "accepted": True,
        "valid_report": False,
    }


@pytest.mark.parametrize("extra", [[], ["--no-strict"]])
@pytest.mark.parametrize("severity", ["HIGH", "LOW"])
def test_an_unrecognized_trivy_schema_preserves_findings(
    tmp_path: Path, severity: str, extra: list[str]
) -> None:
    """A later schema may carry readable findings even though coverage is uncertain."""
    report = {
        "SchemaVersion": 3,
        "ArtifactType": "filesystem",
        "Results": [{"Vulnerabilities": [{"Severity": severity}]}],
    }
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "trivy.json": json.dumps(report)})
    status = 1 if severity == "HIGH" else (0 if extra else 3)
    assert _strict(tmp_path, runner, "--report-version", "2", *extra) == status
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["summary"]["total_issues"] == 1
    assert data["findings"][0]["severity"] == severity
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == status


def test_a_failed_scanner_keeps_blocking_findings_and_incomplete_coverage(tmp_path: Path) -> None:
    """GATE-001. The report and exit must preserve both independent facts."""
    runner = RecordingRunner(
        returncodes={"semgrep.json": 7},
        report_texts={
            **USABLE_REPORTS,
            "semgrep.json": '{"results":[null,{"extra":{"severity":"HIGH"}}]}',
        },
    )
    assert _strict(tmp_path, runner, "--report-version", "2") == 1
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["summary"]["total_issues"] == 1
    assert data["summary"]["tools_run"] == ["Trivy", "Semgrep", "Gitleaks"]
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == 1
    assert data["coverage"]["outcomes"]["Semgrep"] == {
        "returncode": 7,
        "accepted": False,
        "valid_report": False,
        "counts": {
            "files_scanned": None,
            "files_not_fully_parsed": 0,
            "unfinished_rules": 0,
            "data_flow_timeouts": None,
        },
    }


def _semgrep_report(*types: object, level: str = "warn", results: str = "[]") -> str:
    """One diagnostic per type, with the fields Semgrep 1.189.0 writes for a file."""
    errors = [
        {"code": 2, "level": level, "type": kind, "message": "RULE on FILE", "path": f"FILE{n}"}
        for n, kind in enumerate(types)
    ]
    return f'{{"results":{results},"errors":{json.dumps(errors)}}}'


def _semgrep_mode(tmp_path: Path, mode: str) -> tuple[list[str], int]:
    """The flags for auto or local rules, and how Semgrep exits when a rule does not finish.

    Only local rules run with Semgrep's `--strict`, which turns such a diagnostic into exit 2."""
    if mode == "auto":
        return [], 0
    rules = tmp_path / "rules.json"
    rules.write_text('{"rules":[{"id":"r"}]}')
    return ["--semgrep-rules", str(rules)], 2


@pytest.mark.parametrize(("extra", "status"), [([], 3), (["--no-strict"], 0)])
@pytest.mark.parametrize("mode", ["auto", "local"])
@pytest.mark.parametrize(
    "kind", [name for name, effect in SEMGREP_ERROR_EFFECTS.items() if effect == "unfinished"]
)
def test_a_semgrep_rule_that_did_not_finish_makes_the_run_incomplete(
    tmp_path: Path,
    capsys: CaptureFixture[str],
    kind: str,
    mode: str,
    extra: list[str],
    status: int,
) -> None:
    """Semgrep exits 0 and calls a timeout a warning, so a rule that never finished on a file,
    or a file whose findings Semgrep threw away, counted as complete and printed PASS."""
    project = tmp_path / "project"
    project.mkdir()
    flags, returncode = _semgrep_mode(tmp_path, mode)
    runner = RecordingRunner(
        returncodes={"semgrep.json": returncode},
        report_texts={**USABLE_REPORTS, "semgrep.json": _semgrep_report(kind, "Syntax error")},
    )

    assert _strict(project, runner, "--report-version", "2", *flags, *extra) == status

    data = json.loads((project / "security_audit.json").read_text())
    assert data["summary"]["tools_run"] == ["Trivy", "Semgrep", "Gitleaks"]
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == status
    assert data["coverage"]["outcomes"]["Semgrep"]["returncode"] == returncode
    assert data["coverage"]["outcomes"]["Semgrep"]["valid_report"] is False
    output = capsys.readouterr().out
    assert "Warning: Semgrep left at least 1 rule unfinished" in output
    # Under Semgrep's --strict the unparsed file alone would leave the run incomplete as well.
    also = "Semgrep did not produce a usable report and " if mode == "local" else ""
    assert (f"STRICT: {also}Semgrep left at least 1 rule unfinished, so" in output) is (status == 3)
    assert "malformed records" not in output
    assert "RULE" not in output and "FILE" not in output


def test_an_unfinished_semgrep_rule_keeps_blocking_findings_and_names_every_gap(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Findings win over the rules that did not finish, and one gap must not hide another."""
    report = _semgrep_report("Timeout", "Timeout", results='[{"extra":{"severity":"ERROR"}}]')
    runner = RecordingRunner(
        returncodes={"trivy.json": 7}, report_texts={**USABLE_REPORTS, "semgrep.json": report}
    )

    assert _strict(tmp_path, runner, "--report-version", "2") == 1

    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["summary"]["total_issues"] == 1
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == 1
    assert (
        "STRICT: Trivy did not produce a usable report and Semgrep left at least 2 rules "
        "unfinished, so the scan is incomplete; to accept an incomplete scan, pass --no-strict."
    ) in capsys.readouterr().out


@pytest.mark.parametrize(
    ("other", "returncode", "named"),
    [
        (None, 0, False),
        (None, 2, False),  # what Semgrep's --strict makes of the timeout
        (None, -9, True),
        (None, 7, True),
        ("Missing plugin", 0, False),
        ("Missing plugin", 2, True),
        ("Syntax error", 0, False),
        ("Syntax error", 2, True),  # --strict exits with the code of the last entry, 2 or 3
        ("Syntax error", 3, True),
        ("Fatal error", 2, True),
        ("Rule parse error", 0, True),
        ("Timeout of a new kind", 0, True),
    ],
)
def test_an_unfinished_semgrep_rule_does_not_hide_that_semgrep_failed_too(
    tmp_path: Path, capsys: CaptureFixture[str], other: str | None, returncode: int, named: bool
) -> None:
    """The output told the user to split the slow file and named nothing else, so the next run
    failed again, for the reason that had been there all along."""
    report = _semgrep_report("Timeout", *([] if other is None else [other]))
    runner = RecordingRunner(
        returncodes={"semgrep.json": returncode},
        report_texts={**USABLE_REPORTS, "semgrep.json": report},
    )

    assert _strict(tmp_path, runner) == 3

    failed = "Semgrep did not produce a usable report and " if named else ""
    output = capsys.readouterr().out
    assert f"STRICT: {failed}Semgrep left at least 1 rule unfinished, so" in output
    assert "Warning: Semgrep left at least 1 rule unfinished" in output
    broken = other not in (None, "Missing plugin", "Syntax error")
    assert ("Warning: Semgrep reported errors or malformed records." in output) is broken


def test_files_semgrep_cannot_parse_and_rules_it_cannot_run_stay_complete(tmp_path: Path) -> None:
    """A broken YAML file or a rule for another Semgrep is ordinary, so it must not exit 3."""
    report = _semgrep_report(
        "Syntax error",
        "Other syntax error",
        "Lexical error",
        ["PartialParsing", [{"path": "a.js"}]],
        "Missing plugin",
        ["IncompatibleRule", {"rule_id": "r"}],
    )
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner, "--report-version", "2") == 0
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["coverage"]["complete"] is True


def _internal_error(reason: str, *, path: str = ".github/workflows/ci.yml") -> str:
    """A Semgrep report with one internal matching error, worded as Semgrep 1.189.0 words it."""
    message = (
        f"Internal matching error when running r on {path}:\n An error occurred while invoking the "
        "Semgrep engine. Please help us fix this by creating an issue at "
        f"https://github.com/semgrep/semgrep\n\n{reason}"
    )
    entry = {"level": "warn", "type": "Internal matching error", "rule_id": "r", "path": path}
    return json.dumps({"results": [], "errors": [{**entry, "message": message}]})


_POWERSHELL_AS_BASH = (
    "rule r: metavariable-pattern failed when parsing $SHELL's content as Bash: "
    "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n"
)


def test_a_workflow_step_semgrep_cannot_read_as_bash_stays_complete(tmp_path: Path) -> None:
    """Two registry rules read every `run:` step as Bash. One PowerShell step made the self-scan
    exit 3, yet the rule goes on and still reports the other steps: only that step is unchecked."""
    runner = RecordingRunner(
        report_texts={**USABLE_REPORTS, "semgrep.json": _internal_error(_POWERSHELL_AS_BASH)}
    )

    assert _strict(tmp_path, runner, "--report-version", "2") == 0
    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["complete"] is True
    counts = coverage["outcomes"]["Semgrep"]["counts"]
    assert (counts["files_not_fully_parsed"], counts["unfinished_rules"]) == (1, 0)


@pytest.mark.parametrize(
    "report",
    [
        _internal_error("Not_found"),
        _internal_error("Not_found", path=f"a on b:\n\n\n{_POWERSHELL_AS_BASH}"),
        _internal_error(f"Failure: {_POWERSHELL_AS_BASH}"),
        _internal_error(_POWERSHELL_AS_BASH.replace("rule r:", "rule other:")),
        json.dumps(
            {"results": [], "errors": [{"level": "warn", "type": "Internal matching error"}]}
        ),
    ],
    ids=["another reason", "file name", "quoted code", "another rule", "no message"],
)
def test_any_other_internal_semgrep_error_is_an_unfinished_rule(
    tmp_path: Path, report: str
) -> None:
    """The project picks file names and code, and both are quoted in the message, so neither may
    pass a crashed rule off as a step that could not be parsed."""
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner) == 3


@pytest.mark.parametrize(
    "kind",
    [
        None,
        7,
        True,
        {"Syntax error": 1},
        [],
        ["PartialParsing"],
        [["PartialParsing", []], []],
        [{}, {}],
        "",
        "syntax error",
        "Timeout of a new kind",
        "x" * 1_000_000,
        "Rule parse error",
    ],
    ids=lambda kind: ascii(kind)[:30],
)
def test_a_semgrep_diagnostic_of_no_known_type_is_a_gap_and_not_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str], kind: object
) -> None:
    """`type` is a string or a pair in Semgrep's schema. Anything else, or a type a later Semgrep
    adds, may mean an unfinished rule, and a list is not hashable."""
    runner = RecordingRunner(
        report_texts={**USABLE_REPORTS, "semgrep.json": _semgrep_report(kind, level="info")}
    )

    assert _strict(tmp_path, runner, "--report-version", "2") == 3
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["coverage"]["outcomes"]["Semgrep"]["valid_report"] is False
    output = capsys.readouterr().out
    assert "Warning: Semgrep reported errors or malformed records." in output
    assert "STRICT: Semgrep did not produce a usable report" in output


def test_version_2_names_disabled_scanners_and_what_semgrep_counted(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """`complete` was true with nothing in the report to show that a scanner was turned off or
    that a file could not be parsed. Neither changes the verdict, and version 1 stays as it was."""
    (tmp_path / ".warden.yaml").write_text("tools:\n  gitleaks: false\n  zap: false\n")
    errors = [
        {"level": "warn", "type": "Syntax error", "path": "a.json"},
        {"level": "warn", "type": ["PartialParsing", []], "path": "b.js"},
        {"level": "warn", "type": ["PartialParsing", []], "path": "b.js"},
        {"level": "info", "type": "Missing plugin", "path": "rules.json"},
    ]
    report = {
        "results": [],
        "errors": errors,
        "paths": {"scanned": ["a.json", "b.js", "c.py"]},
        "time": {"fixpoint_timeouts": [{"error_type": "Fixpoint timeout"}] * 2},
    }
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": json.dumps(report)})

    assert _strict(tmp_path, runner, "--report-version", "2") == 0

    output = capsys.readouterr().out
    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["complete"] is True
    assert coverage["disabled"] == ["Gitleaks", "ZAP"]
    assert "counts" not in coverage["outcomes"]["Trivy"]
    assert coverage["outcomes"]["Semgrep"]["counts"] == {
        "files_scanned": 3,
        "files_not_fully_parsed": 2,
        "unfinished_rules": 0,
        "data_flow_timeouts": 2,
    }
    assert "Semgrep could not fully parse 2 files, so code in them went unchecked.\n" in output
    assert (
        "Semgrep gave up on the data flow of a function 2 times, "
        "so rules that follow data may have missed findings there.\n"
    ) in output
    assert "scanned 0 files" not in output

    assert _strict(tmp_path, runner) == 0
    assert (tmp_path / "security_audit.json").read_text() == (
        '{\n  "summary": {\n    "total_issues": 0,\n    "tools_run": [\n      "Trivy",\n'
        '      "Semgrep"\n    ]\n  },\n  "findings": []\n}'
    )


def test_a_scan_in_which_semgrep_read_no_file_says_so_and_still_passes(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """An ignore file of `*` printed the same `Done.` and PASS as a scan of the code. A project
    without code gives the same count, so it stays a line to read and not a failure."""
    report = '{"results":[],"errors":[],"paths":{"scanned":[]}}'
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner, "--report-version", "2") == 0

    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["complete"] is True
    assert coverage["disabled"] == []
    assert coverage["outcomes"]["Semgrep"]["counts"]["files_scanned"] == 0
    assert capsys.readouterr().out.count("Semgrep scanned 0 files: ") == 1


def test_wardens_own_reports_do_not_count_as_files_semgrep_scanned(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Trivy's report is already in the project when Semgrep starts, and the registry has rules for
    every file, so a project without code had a positive count and no line. The project's own
    files in that directory still count."""
    own = [*(f".security_reports{os.sep}{s.report_file}" for s in SCANNERS), "security_audit.json"]
    for others in ([], [f".security_reports{os.sep}a.py", "sub/security_audit.json", "trivy.json"]):
        report = {"results": [], "errors": [], "paths": {"scanned": [*own, *others]}}
        runner = RecordingRunner(
            report_texts={**USABLE_REPORTS, "semgrep.json": json.dumps(report)}
        )

        assert _strict(tmp_path, runner, "--report-version", "2") == 0

        coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
        assert coverage["outcomes"]["Semgrep"]["counts"]["files_scanned"] == len(others)
        assert ("Semgrep scanned 0 files" in capsys.readouterr().out) is (not others)


@pytest.mark.parametrize(
    ("returncode", "errors"), [(2, "[]"), (0, '[{"type":"Fatal error","level":"error"}]')]
)
def test_no_harmless_reason_is_given_for_zero_files_when_semgrep_failed(
    tmp_path: Path, capsys: CaptureFixture[str], returncode: int, errors: str
) -> None:
    """The line said that Semgrep found no file to scan, right above the warning that it failed."""
    report = f'{{"results":[],"errors":{errors},"paths":{{"scanned":[]}}}}'
    runner = RecordingRunner(
        returncodes={"semgrep.json": returncode},
        report_texts={**USABLE_REPORTS, "semgrep.json": report},
    )

    assert _strict(tmp_path, runner, "--report-version", "2") == 3

    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["outcomes"]["Semgrep"]["counts"]["files_scanned"] == 0
    assert "scanned 0 files" not in capsys.readouterr().out


def test_a_report_of_a_scanner_that_is_turned_off_adds_no_outcome(tmp_path: Path) -> None:
    """Another scanner, or the project's own process, can write a file by that name during the run.
    Its counts belong to no attempt, and adding them to one that is not there was a `KeyError`."""
    (tmp_path / ".warden.yaml").write_text("tools:\n  semgrep: false\n")

    def run(args: list[str], *, cwd: Path, **options: Any) -> CommandResult:
        reports = tmp_path / ".security_reports"
        (reports / "semgrep.json").write_text(USABLE_REPORTS["semgrep.json"])
        return usable(args, cwd=cwd, **options)

    usable = RecordingRunner(report_texts=USABLE_REPORTS)
    argv = ["--project-root", str(tmp_path), "--report-version", "2"]

    assert cli.main(argv, runner=run) == 0
    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert list(coverage["outcomes"]) == ["Trivy", "Gitleaks"]


@pytest.mark.parametrize(
    "paths",
    [
        "",
        ',"paths":null',
        ',"paths":[]',
        ',"paths":{}',
        ',"paths":{"scanned":7}',
        ',"paths":{"scanned":"abc"}',
        ',"paths":{"scanned":{"a":1}}',
        ',"paths":{"scanned":["a.py",[],{}]}',
    ],
)
def test_a_file_count_semgrep_did_not_write_is_unknown_and_never_zero(
    tmp_path: Path, capsys: CaptureFixture[str], paths: str
) -> None:
    """The count comes from a report a project can influence. A number made up from another shape
    would be evidence of a scan, or of an empty one, that nothing supports."""
    errors = '[{"type":"Syntax error","path":[]},{"type":"Syntax error"},{"type":"Timeout"},3]'
    report = f'{{"results":[],"errors":{errors}{paths}}}'
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner, "--report-version", "2") == 3

    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["outcomes"]["Semgrep"]["counts"] == {
        "files_scanned": None,
        "files_not_fully_parsed": 2,
        "unfinished_rules": 1,
        "data_flow_timeouts": None,
    }
    assert "scanned 0 files" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("time", "count"),
    [
        ("null", None),
        ("[]", None),
        ("{}", None),
        ('{"fixpoint_timeouts":3}', None),
        ('{"fixpoint_timeouts":[{},7]}', None),
        ('{"fixpoint_timeouts":[]}', 0),
        ('{"fixpoint_timeouts":[{}]}', 1),
    ],
)
def test_data_flow_that_semgrep_gave_up_on_is_reported_and_still_passes(
    tmp_path: Path, capsys: CaptureFixture[str], time: str, count: int | None
) -> None:
    """Semgrep lists these outside `errors`, so a lost finding left a complete report and nothing
    on the terminal. Ordinary code has them, so they are a line to read and not a failure."""
    report = f'{{"results":[],"errors":[],"time":{time}}}'
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner, "--report-version", "2") == 0

    coverage = json.loads((tmp_path / "security_audit.json").read_text())["coverage"]
    assert coverage["complete"] is True
    assert coverage["outcomes"]["Semgrep"]["counts"]["data_flow_timeouts"] == count
    assert ("gave up on the data flow of a function 1 time," in capsys.readouterr().out) is (
        count == 1
    )


def test_a_semgrep_diagnostic_without_a_type_is_a_gap(tmp_path: Path) -> None:
    """Semgrep's schema requires `type`, so without one nothing says the rules finished."""
    report = '{"results":[],"errors":[{"level":"warning"}]}'
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": report})

    assert _strict(tmp_path, runner) == 3


def test_private_output_is_exclusive_and_never_touches_the_source(tmp_path: Path) -> None:
    """IO-001. A new attempt cannot publish a previous attempt's aggregate."""
    source = tmp_path / "source"
    source.mkdir()
    (source / ".gitignore").write_text("bin/")
    (source / "security_audit.json").write_text("old")
    dest = tmp_path / "run"
    runner = RecordingRunner(report_texts=USABLE_REPORTS)
    assert _strict(source, runner, "--output-dir", str(dest), "--report-version", "2") == 0
    assert (source / ".gitignore").read_text() == "bin/"
    assert (source / "security_audit.json").read_text() == "old"
    assert not (source / ".security_reports").exists()
    assert (dest / ".security_reports/semgrep.json").is_file()
    data = json.loads((dest / "security_audit.json").read_text())
    assert data["coverage"]["complete"] is True
    second = RecordingRunner()
    assert _strict(source, second, "--output-dir", str(dest)) == 1
    assert not second.commands
    with pytest.raises(SystemExit) as exc:
        _strict(source, second, "--output-dir", str(source / "nested"))
    assert exc.value.code == 2


@pytest.mark.parametrize("policy", ["disabled", "required"])
def test_a_dast_policy_conflict_is_incomplete_without_starting_zap(
    tmp_path: Path, policy: str
) -> None:
    """AUTH-001. Configuration cannot turn a static job active or waive required DAST."""
    config_path = tmp_path / "external.yaml"
    config_path.write_text(
        "target_url: https://example.test\n" if policy == "disabled" else "tools:\n  zap: false\n"
    )
    runner = RecordingRunner(report_texts=USABLE_REPORTS)
    assert _strict(tmp_path, runner, "--config", str(config_path), "--dast", policy) == 3
    assert len(runner.commands) == 3


def test_advisory_pass_does_not_claim_complete_coverage(tmp_path: Path) -> None:
    """Coverage describes the evidence even when the caller opts out of enforcement."""
    runner = RecordingRunner(returncodes={"semgrep.json": 7}, report_texts=USABLE_REPORTS)
    assert _strict(tmp_path, runner, "--no-strict", "--report-version", "2") == 0
    report = json.loads((tmp_path / "security_audit.json").read_text())
    assert report["schema_version"] == 2
    assert report["coverage"]["exit_code"] == 0
    assert report["coverage"]["complete"] is False
    assert report["coverage"]["strict"] is False


def test_explicit_unknown_and_warning_diagnostics_preserve_complete_coverage(
    tmp_path: Path,
) -> None:
    """A recognized UNKNOWN and an ordinary warning are valid, nonblocking evidence."""
    runner = RecordingRunner(
        report_texts={
            **USABLE_REPORTS,
            "trivy.json": _trivy_report(Results=[{"Vulnerabilities": [{"Severity": "UNKNOWN"}]}]),
            "semgrep.json": '{"results":[],"errors":[{"level":"warn","type":"Syntax error"}]}',
        }
    )
    assert _strict(tmp_path, runner) == 0
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["findings"][0]["severity"] == "UNKNOWN"
    assert set(data) == {"summary", "findings"}


def test_an_unknown_zap_risk_is_retained_and_marks_the_run_incomplete(tmp_path: Path) -> None:
    """An unfamiliar risk code may be a new blocking level."""
    runner = RecordingRunner(
        report_texts={
            **USABLE_REPORTS,
            "zap.json": '{"site":[{"alerts":[{"riskcode":"4"}]}]}',
        }
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text("target_url: https://example.test\n")
    assert _strict(tmp_path, runner, "--config", str(policy), "--dast", "required") == 3
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["findings"][0]["severity"] == "UNKNOWN"


@pytest.mark.parametrize("extra", [[], ["--no-strict"]])
def test_an_oversized_report_fails_after_the_remaining_scanners_run(
    tmp_path: Path, capsys: CaptureFixture[str], extra: list[str]
) -> None:
    """IO-002. A byte budget cannot turn even advisory runs green by hiding findings."""
    text = '{"Results":[]}' + " " * 20
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "trivy.json": text})

    assert _strict(tmp_path, runner, "--max-report-bytes", "32", *extra) == 1

    captured = capsys.readouterr()
    assert "trivy.json" in captured.err and "larger than 32 bytes" in captured.err
    assert "PASS" not in captured.out
    assert len(runner.commands) == 3
    assert (tmp_path / ".security_reports/trivy.json").read_text() == text
    assert not (tmp_path / "security_audit.json").exists()


def test_a_rewrite_that_would_exceed_the_budget_preserves_the_original(tmp_path: Path) -> None:
    """UTF-8 expansion and indentation must not make an otherwise readable report unusable."""
    compact = _trivy_report(Results=[], Name="é")
    pretty = json.dumps(json.loads(compact), indent=2, ensure_ascii=False)
    text = compact.ljust(len(pretty) - 1)  # encoded pretty JSON is one byte over budget
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "trivy.json": text})

    assert _strict(tmp_path, runner, "--max-report-bytes", str(len(text.encode()))) == 0
    assert (tmp_path / ".security_reports/trivy.json").read_bytes() == text.encode()
    assert (tmp_path / "security_audit.json").is_file()


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "1073741825"])
def test_both_commands_refuse_invalid_report_limits(tmp_path: Path, value: str) -> None:
    """A bad limit must stop the run before output preparation."""
    args = ["--max-report-bytes", value]
    with pytest.raises(SystemExit) as scan:
        _strict(tmp_path, RecordingRunner(), *args)
    with pytest.raises(SystemExit) as saved:
        aggregate.main([str(tmp_path), str(tmp_path / "out.json"), *args])
    assert scan.value.code == saved.value.code == 2
    assert not (tmp_path / ".security_reports").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_aggregation_rejects_a_pipe_without_waiting_for_a_writer(tmp_path: Path) -> None:
    """The subprocess deadline keeps a blocking open from hanging the suite."""
    os.mkfifo(tmp_path / "trivy.json")
    target = tmp_path / "out.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from warden.aggregate import main; raise SystemExit(main())",
            str(tmp_path),
            str(target),
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert proc.returncode == 1
    assert "named pipe" in proc.stderr
    assert not target.exists()


def test_aggregation_rejects_a_link_instead_of_reading_its_target(tmp_path: Path) -> None:
    """A saved report name cannot substitute a file from another directory."""
    original = tmp_path / "other.json"
    original.write_text("{}")
    symlink_or_skip(tmp_path / "trivy.json", original)
    target = tmp_path / "out.json"

    assert aggregate.main([str(tmp_path), str(target)]) == 1
    assert not target.exists()


def test_a_rewrite_over_budget_keeps_findings_under_excluded_directories(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A skipped rewrite must not drop a secret by handing aggregation partial JSON."""
    (tmp_path / ".warden.yaml").write_text("exclude_dirs:\n  - vendor\n")
    text = (
        '[{"RuleID":"key","File":"vendor/a"},{"RuleID":"key","File":"b","Extra":['
        + "0," * 40
        + "0]}]"
    )
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "gitleaks.json": text})

    assert _strict(tmp_path, runner, "--max-report-bytes", str(len(text))) == 1
    assert "Indenting gitleaks.json" in capsys.readouterr().out
    assert (tmp_path / ".security_reports/gitleaks.json").read_text() == text
    report = json.loads((tmp_path / "security_audit.json").read_text())
    assert {finding["file"] for finding in report["findings"]} == {"vendor/a", "b"}


@pytest.mark.parametrize(("extra", "status"), [([], 3), (["--no-strict"], 0)])
def test_a_timeout_is_identifiable_in_coverage_even_in_advisory_mode(
    tmp_path: Path, extra: list[str], status: int
) -> None:
    """LIVE-001. A timeout and a missing executable used to give identical evidence."""
    options = ["--report-version", "2", "--timeout=0.5", *extra]
    missing = RecordingRunner(returncode=None)
    assert _strict(tmp_path, missing, *options) == status
    report = tmp_path / "security_audit.json"
    absent = json.loads(report.read_text())["coverage"]["outcomes"]["Trivy"]
    assert absent == {"returncode": None, "accepted": False, "valid_report": False}

    stopped = RecordingRunner(returncode=None, timed_out=True, report_texts=USABLE_REPORTS)
    assert _strict(tmp_path, stopped, *options) == status
    data = json.loads(report.read_text())
    assert data["coverage"]["complete"] is False
    assert data["coverage"]["exit_code"] == status
    assert data["coverage"]["outcomes"] == {
        name: {**absent, "timed_out": True} for name in ("Trivy", "Semgrep", "Gitleaks")
    }
    assert data["summary"]["tools_run"] == []
    assert [cmd.timeout for cmd in stopped.commands] == [0.5] * 3


def test_a_late_report_from_a_timed_out_scanner_cannot_reenter_the_audit(tmp_path: Path) -> None:
    """A surviving worker can finish a stale report after the timeout cleanup."""

    class LateWriter(RecordingRunner):
        @staticmethod
        @override
        def _write_report(command: RecordedCommand, text: str) -> None:
            RecordingRunner._write_report(command, text)
            if RecordingRunner._report_name(command) == "semgrep.json":
                (tmp_path / ".security_reports/trivy.json").write_text(_trivy_report())

    runner = LateWriter(
        timed_out_reports=frozenset({"trivy.json"}),
        report_texts=USABLE_REPORTS,
    )
    assert _strict(tmp_path, runner, "--report-version", "2", "--timeout=1") == 3
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["summary"]["tools_run"] == ["Semgrep", "Gitleaks"]
    assert data["coverage"]["outcomes"]["Trivy"] == {
        "returncode": None,
        "accepted": False,
        "valid_report": False,
        "timed_out": True,
    }


def test_a_timeout_cannot_hide_a_blocking_finding_from_another_scanner(tmp_path: Path) -> None:
    """The blocking result takes precedence over incomplete coverage."""
    runner = RecordingRunner(
        timed_out_reports=frozenset({"trivy.json"}),
        report_texts={
            **USABLE_REPORTS,
            "semgrep.json": '{"results":[{"extra":{"severity":"HIGH"}}]}',
        },
    )
    assert _strict(tmp_path, runner, "--report-version", "2", "--timeout=1") == 1
    data = json.loads((tmp_path / "security_audit.json").read_text())
    assert data["coverage"]["outcomes"]["Trivy"]["timed_out"] is True
    assert data["coverage"]["complete"] is False
    assert data["summary"]["total_issues"] == 1


def test_an_explicit_rule_bundle_replaces_auto_without_touching_the_other_scanners(
    tmp_path: Path,
) -> None:
    """A local policy must never also select registry rules or inherit metrics opt-in."""
    project = tmp_path / "source"
    project.mkdir()
    rules = tmp_path / "my rules.json"
    rules.write_text('{"rules":[{"id":"local"}]}', encoding="utf-8")
    runner = RecordingRunner(report_texts=USABLE_REPORTS)
    status = cli.main(
        ["--project-root", str(project), "--semgrep-rules", str(rules)], runner=runner
    )

    assert status == 0
    assert len(runner.commands) == 3
    command = runner.commands[1]
    assert [a for a in command.args if a.startswith("--config")] == [f"--config={rules.resolve()}"]
    assert {"--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids", "--strict"} <= set(
        command.args
    )
    for other in (runner.commands[0], runner.commands[2]):
        assert not any(str(rules) in arg for arg in other.args)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not-json",
        b"\xff",
        b'{"rules":[]}',
        b'{"rules":[null]}',
        b'{"rules":[{}]}',
        b'{"rules":[{"id":"x"},{"id":"x"}]}',
        b'{"rules":[{"id":"x","metadata":NaN}]}',
        b'{"rules":[{"id":"x","metadata":1e999}]}',
        b'{"rules":[{"id":"x"}],"rules":[]}',
        b'{"rules":[],"rules":[{"id":"x"}]}',
        b"[" * 12000 + b"]" * 12000,
        pytest.param(b" " * (4 * 1024 * 1024) + b'{"rules":[{"id":"x"}]}', id="over-limit"),
    ],
    ids=lambda value: repr(value[:35]),
)
def test_a_bad_rule_bundle_stops_before_any_scanner_or_write_even_in_advisory_mode(
    tmp_path: Path, content: bytes, capsys: CaptureFixture[str]
) -> None:
    """An empty Semgrep rule list can return zero with no findings or diagnostics."""
    rules = tmp_path / "rules.json"
    rules.write_bytes(content)
    project = tmp_path / "source"
    project.mkdir()
    runner = RecordingRunner()
    status = cli.main(
        ["--project-root", str(project), "--semgrep-rules", str(rules), "--no-strict"],
        runner=runner,
    )
    assert status == 1
    assert "--semgrep-rules" in capsys.readouterr().err
    assert not runner.commands
    assert not list(project.iterdir())


@pytest.mark.parametrize("kind", ["missing", "directory", "project-link", "disabled"])
def test_a_local_rules_request_cannot_be_ignored_or_controlled_by_the_checkout(
    tmp_path: Path, kind: str, capsys: CaptureFixture[str]
) -> None:
    """Resolve links before checking policy location and reject a disabled scanner."""
    project = tmp_path / "source"
    project.mkdir()
    rules = tmp_path / "rules.json"
    bundle = '{"rules":[{"id":"local"}]}'
    if kind == "directory":
        rules.mkdir()
    elif kind == "project-link":
        target = project / "rules.json"
        target.write_text(bundle, encoding="utf-8")
        symlink_or_skip(rules, target)
    elif kind == "disabled":
        rules.write_text(bundle, encoding="utf-8")
        (project / ".warden.yaml").write_text("tools:\n  semgrep: false\n", encoding="utf-8")
    runner = RecordingRunner()
    status = cli.main(
        ["--project-root", str(project), "--semgrep-rules", str(rules)], runner=runner
    )
    assert status == 1
    assert "--semgrep-rules" in capsys.readouterr().err
    assert not runner.commands
    assert not (project / ".security_reports").exists()


@pytest.mark.parametrize("extra", [[], ["--no-strict"]])
def test_duplicate_report_keys_cannot_erase_findings_during_tidying(
    tmp_path: Path, capsys: CaptureFixture[str], extra: list[str]
) -> None:
    """DATA-002. A second results array used to replace a High finding before aggregation."""
    raw = (
        '{"results":[{"path":"sample.py","extra":{"severity":"ERROR","message":"synthetic"}}],'
        '"results":[]}'
    )
    runner = RecordingRunner(report_texts={**USABLE_REPORTS, "semgrep.json": raw})

    assert _strict(tmp_path, runner, *extra) == 1

    captured = capsys.readouterr()
    assert "semgrep.json contains a duplicate JSON key" in captured.err
    assert "PASS" not in captured.out
    assert len(runner.commands) == 3
    assert (tmp_path / ".security_reports/semgrep.json").read_bytes() == raw.encode()
    assert not (tmp_path / "security_audit.json").exists()
