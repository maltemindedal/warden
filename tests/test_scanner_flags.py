from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fakes import RecordedCommand, RecordingRunner
from warden import cli, tooling
from warden._models import CommandResult
from warden._scanners import SCANNERS, ZAP_IMAGE, Scanner


def _local_rules(tmp_path: Path) -> Path:
    rules = tmp_path / "reviewed rules.json"
    rules.write_text(
        '{"rules":[{"id":"local-print","languages":["python"],"message":"local check",'
        '"severity":"ERROR","pattern":"print(...)",'
        '"paths":{"include":["**/*.py"],"exclude":["**/generated/**"]}}]}',
        encoding="utf-8",
    )
    return rules


def _every_command(tmp_path: Path) -> list[RecordedCommand]:
    """The command lines of one run with every option that adds arguments turned on.

    The URL only reaches `RecordingRunner`, so no ZAP scan is started.
    """
    project = tmp_path / "project"
    project.mkdir()
    (project / ".warden.yaml").write_text('exclude_dirs:\n  - "vendor"\n', encoding="utf-8")
    runner = RecordingRunner()
    cli.main(
        [
            "--project-root",
            str(project),
            "--url",
            "https://example.com",
            "--semgrep-rules",
            str(_local_rules(tmp_path)),
        ],
        runner=runner,
    )
    return runner.commands


def _command_of(scanner: Scanner, commands: list[RecordedCommand]) -> RecordedCommand:
    """Fails, rather than skips, for a scanner this run builds no command for."""
    return next(
        command
        for command in commands
        if any(Path(arg).name == scanner.report_file for arg in command.args)
    )


def _own_flags(args: list[str]) -> list[str]:
    """The flags the executable itself parses: those after the image belong to the container."""
    if ZAP_IMAGE in args:
        args = args[: args.index(ZAP_IMAGE)]
    return sorted({arg.split("=", 1)[0] for arg in args[2:] if arg.startswith("-")})


@pytest.mark.parametrize("scanner", SCANNERS, ids=[scanner.label for scanner in SCANNERS])
def test_every_flag_warden_passes_a_scanner_is_one_the_installed_tool_documents(
    tmp_path: Path, scanner: Scanner
) -> None:
    """`RecordingRunner` accepts any argv, so a flag the tool does not have passes every other
    test: Gitleaks got a nonexistent `--exclude-path` for each `exclude_dirs` entry, exited
    126, and the audit passed with secret scanning off (f5388bc). The tool's own
    `<subcommand> --help` is the authority on which flags exist."""
    args = _command_of(scanner, _every_command(tmp_path)).args
    executable = shutil.which(args[0])
    if executable is None:
        pytest.skip(f"{args[0]} is not on PATH")
    # Semgrep renders `--help` as a man page through groff when TERM names a real terminal, and
    # the overstruck output (`----oouuttppuutt`) hides flags from the search below.
    shown = subprocess.run(
        [executable, *args[1:2], "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env={**os.environ, "TERM": "dumb"},
    )
    assert shown.returncode == 0, shown.stderr
    help_text = shown.stdout + shown.stderr

    unknown = [
        flag
        for flag in _own_flags(args)
        if re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", help_text) is None
    ]

    assert unknown == [], f"{' '.join(args[:2])} --help does not list {unknown}"


def test_gitleaks_scans_working_files_and_redacts_matches_before_aggregation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCAN-001. Help cannot confirm redaction, path handling or Warden's final decision."""
    if shutil.which("gitleaks") is None:
        pytest.skip("gitleaks is not on PATH")
    for variable in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
        monkeypatch.delenv(variable, raising=False)

    project = tmp_path / "source tree"
    project.mkdir()
    vendor = project / "vendor"
    vendor.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "tools:\n  trivy: false\n  semgrep: false\n  zap: false\nexclude_dirs:\n  - vendor\n",
        encoding="utf-8",
    )
    (project / ".gitleaks.toml").write_text(
        '[[rules]]\nid="warden-example"\ndescription="synthetic"\nregex="WARDEN-EXAMPLE-[0-9]{6}"\n',
        encoding="utf-8",
    )
    marker = "WARDEN-EXAMPLE-123456"

    def scan(name: str, expected_exit: int) -> None:
        destination = tmp_path / name
        status = cli.main(
            [
                "--project-root",
                str(project),
                "--config",
                str(policy),
                "--strict-config",
                "--output-dir",
                str(destination),
                "--report-version",
                "2",
                "--dast",
                "disabled",
                "--timeout",
                "30",
            ]
        )
        assert status == expected_exit
        raw = (destination / ".security_reports/gitleaks.json").read_text(encoding="utf-8")
        merged = (destination / "security_audit.json").read_text(encoding="utf-8")
        assert marker not in raw and marker not in merged
        report = json.loads(merged)
        assert report["coverage"]["complete"] is True
        assert report["coverage"]["outcomes"] == {
            "Gitleaks": {"returncode": 0, "accepted": True, "valid_report": True}
        }
        leaks = json.loads(raw)
        if expected_exit == 0:
            assert leaks == [] and report["findings"] == []
            return
        assert len(leaks) == 1
        assert leaks[0]["File"] == "local file.txt"
        assert [leaks[0]["Secret"], leaks[0]["Match"]] == ["REDACTED", "REDACTED"]
        assert report["findings"] == [
            {
                "tool": "Gitleaks",
                "severity": "CRITICAL",
                "file": "local file.txt",
                "description": "Secret detected: warden-example",
                "line": 1,
                "snippet": "REDACTED",
            }
        ]

    scan("clean", 0)
    (vendor / "excluded.txt").write_text(marker, encoding="utf-8")
    local = project / "local file.txt"
    local.write_text(marker, encoding="utf-8")
    scan("blocking", 1)
    local.unlink()
    scan("excluded", 0)


def test_semgrep_checks_local_rules_with_metrics_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real CLI rejects auto rules with metrics off. Check both outcomes with a local rule."""
    if shutil.which("semgrep") is None:
        pytest.skip("semgrep is not on PATH")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "settings.yml"))
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "off")
    monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
    project = tmp_path / "source tree"
    project.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text("tools:\n  trivy: false\n  gitleaks: false\n  zap: false\n", encoding="utf-8")
    # Exercise Semgrep's path filtering across wcmatch upgrades.
    generated = project / "generated"
    generated.mkdir()
    (generated / "skip.py").write_text("print(1)\n", encoding="utf-8")
    nested = project / "nested"
    nested.mkdir()
    rules = _local_rules(tmp_path)
    for code, expected in (("x = 42", 0), ("print(42)", 1)):
        (nested / "example.py").write_text(code + "\n", encoding="utf-8")
        destination = tmp_path / f"result-{expected}"
        status = cli.main(
            [
                "--project-root",
                str(project),
                "--config",
                str(policy),
                "--semgrep-rules",
                str(rules),
                "--output-dir",
                str(destination),
                "--report-version",
                "2",
                "--dast",
                "disabled",
                "--timeout",
                "60",
            ]
        )
        assert status == expected
        report = json.loads((destination / "security_audit.json").read_text(encoding="utf-8"))
        assert report["coverage"]["complete"] is True
        assert report["summary"]["tools_run"] == ["Semgrep"]
        assert [f["rule_id"] for f in report["findings"]] == ["local-print"] * expected


def _only_the_projects_git_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Drop every git setting of the host. The image sets a guard for every process, and a test
    must not lean on it. Returns the user's own config file, which is empty."""
    for tool in ("semgrep", "git"):
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is not on PATH")
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    user_config = tmp_path / "gitconfig"
    user_config.touch()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(user_config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "settings.yml"))
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "off")
    monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
    return user_config


def _assert_the_scan_finds_the_print_and_runs_nothing(
    tmp_path: Path, project: Path, marker: Path
) -> None:
    """`marker` is what the project's command writes. Plain git must have run it already."""
    assert marker.exists(), "the project is harmless, so the scan below would prove nothing"
    marker.unlink()
    policy = tmp_path / "policy.yaml"
    policy.write_text("tools:\n  trivy: false\n  gitleaks: false\n  zap: false\n", encoding="utf-8")
    destination = tmp_path / "result"
    status = cli.main(
        ["--project-root", str(project), "--config", str(policy), "--output-dir", str(destination)]
        + ["--semgrep-rules", str(_local_rules(tmp_path)), "--report-version", "2"]
        + ["--dast", "disabled", "--timeout", "60"]
    )

    assert not marker.exists()
    report = json.loads((destination / "security_audit.json").read_text(encoding="utf-8"))
    assert report["coverage"]["complete"] is True
    assert [(f["file"], f["rule_id"]) for f in report["findings"]] == [
        ("example.py", "local-print")
    ]
    assert status == 1


@pytest.mark.parametrize("missing", ["an ignore file", "a directory of a sparse index"])
def test_a_project_cannot_make_git_fetch_during_a_semgrep_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    """Git fetches an object that a partial clone lacks as soon as it needs it, and starts the
    `core.sshCommand` of the project's `.git/config` to do so. Listing files is enough: git reads
    a `.gitignore` that is not on disk from the index, and expands a sparse index from its trees.
    `core.fsmonitor=false` does nothing about that."""
    _only_the_projects_git_config(tmp_path, monkeypatch)
    project = tmp_path / "project"
    (project / "sub").mkdir(parents=True)
    (project / "example.py").write_text("print(42)\n", encoding="utf-8")
    (project / "sub" / "other.py").write_text("x = 1\n", encoding="utf-8")
    (project / ".gitignore").write_text("*.log\n", encoding="utf-8")

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
            cwd=project,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()

    git("init", "-q", ".")
    git("add", "-A")
    git("commit", "-q", "-m", "x")
    if missing == "an ignore file":
        lost = git("rev-parse", "HEAD:.gitignore")
        git("update-index", "--skip-worktree", ".gitignore")
        (project / ".gitignore").unlink()
    else:
        lost = git("rev-parse", "HEAD:sub")
        git("sparse-checkout", "set", "--cone", "--sparse-index")
    marker = tmp_path / "the-project-ran-a-command"
    for key, value in (
        ("core.repositoryFormatVersion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
        ("remote.origin.url", "ssh://host.invalid/x"),
        ("protocol.allow", "always"),
        ("core.sshCommand", f"echo ran >>'{marker.as_posix()}'; false"),
    ):
        git("config", key, value)
    lost_object = project / ".git" / "objects" / lost[:2] / lost[2:]
    lost_object.chmod(0o600)  # git writes it read-only, and Windows does not delete such a file
    lost_object.unlink()

    # Semgrep runs both. The one that needs the object fails, because the fetch does.
    listing = ["--others", "--exclude-standard"] if missing == "an ignore file" else ["--cached"]
    subprocess.run(
        ["git", "ls-files", *listing],
        cwd=project,
        check=False,
        capture_output=True,
        timeout=30,
    )
    _assert_the_scan_finds_the_print_and_runs_nothing(tmp_path, project, marker)


@pytest.mark.parametrize("shape", ["a repository", "a directory shaped like a bare repository"])
def test_a_project_git_config_cannot_run_a_command_during_a_semgrep_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str
) -> None:
    """Semgrep lists files with git, and git runs whatever `core.fsmonitor` names in the config of
    the repository it finds: `.git/config` in an archive or a shared folder, or a tracked directory
    with `HEAD`, `objects` and `refs` of its own, which survives a clone. Only the image was
    guarded. Git runs the value through a shell, on Windows too, so it is a shell command here."""
    user_config = _only_the_projects_git_config(tmp_path, monkeypatch)
    # Git's present default, named so that the control below also holds where a user changed it.
    user_config.write_text("[safe]\n\tbareRepository = all\n", encoding="utf-8")

    project = tmp_path / "project"
    project.mkdir()
    (project / "example.py").write_text("print(42)\n", encoding="utf-8")
    if shape == "a repository":
        subprocess.run(["git", "init", "-q", "."], cwd=project, check=True, timeout=30)
        repository = project / ".git"
    else:
        repository = project
        (project / "objects").mkdir()
        (project / "refs").mkdir()
        (project / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (project / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n",
            encoding="utf-8",
        )
    marker = tmp_path / "the-project-ran-a-command"
    subprocess.run(
        ["git", "config", "--file", str(repository / "config"), "core.fsmonitor"]
        + [f"echo ran >>'{marker.as_posix()}'; false"],
        check=True,
        timeout=30,
    )

    subprocess.run(["git", "ls-files"], cwd=project, check=True, capture_output=True, timeout=30)
    _assert_the_scan_finds_the_print_and_runs_nothing(tmp_path, project, marker)


def test_a_file_whose_findings_semgrep_drops_does_not_pass_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real CLI exits 0 after dropping every finding of a file with over 10,000 matches.

    The runner swaps the registry's rules for a local one and leaves the rest of the default
    command alone, so this needs no network and no `--strict`."""
    if shutil.which("semgrep") is None:
        pytest.skip("semgrep is not on PATH")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "settings.yml"))
    monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
    project = tmp_path / "source"
    project.mkdir()
    (project / "many.py").write_text("print(1)\n" * 10_001, encoding="utf-8")
    (project / ".warden.yaml").write_text(
        "tools:\n  trivy: false\n  gitleaks: false\n", encoding="utf-8"
    )
    local = [f"--config={_local_rules(tmp_path)}", "--metrics=off", "--disable-version-check"]
    returncodes: list[int | None] = []

    def run_with_local_rules(
        args: list[str],
        *,
        cwd: Path,
        env_overrides: dict[str, str] | None = None,
        timeout: float | None = None,
        project_root: Path | None = None,
    ) -> CommandResult:
        at = args.index("--config=auto")
        result = tooling.run_subprocess(
            [*args[:at], *local, *args[at + 1 :]],
            cwd=cwd,
            env_overrides=env_overrides,
            timeout=timeout,
            project_root=project_root,
        )
        returncodes.append(result.returncode)
        return result

    status = cli.main(
        ["--project-root", str(project), "--report-version", "2", "--timeout", "60"],
        runner=run_with_local_rules,
    )

    raw = json.loads((project / ".security_reports/semgrep.json").read_text(encoding="utf-8"))
    assert returncodes == [0]
    assert raw["results"] == []
    assert [error["type"] for error in raw["errors"]] == ["Too many matches"]
    assert status == cli.EXIT_INCOMPLETE
    report = json.loads((project / "security_audit.json").read_text(encoding="utf-8"))
    assert report["coverage"]["complete"] is False
    assert report["coverage"]["disabled"] == ["Trivy", "Gitleaks"]
    assert report["coverage"]["outcomes"]["Semgrep"]["counts"] == {
        "files_scanned": 1,
        "files_not_fully_parsed": 0,
        "unfinished_rules": 1,
        "data_flow_timeouts": 0,
    }


@pytest.mark.skipif(os.name != "posix", reason="uses the POSIX scripts directory and system PATH")
def test_installed_warden_finds_semgrep_outside_path(tmp_path: Path) -> None:
    """uv tool install exposes Warden but keeps Semgrep in the private Python environment."""
    project = tmp_path / "source"
    project.mkdir()
    (project / "example.py").write_text("print(42)\n", encoding="utf-8")
    (project / ".warden.yaml").write_text(
        "tools:\n  trivy: false\n  gitleaks: false\n  zap: false\n", encoding="utf-8"
    )
    # Keep system tools for Git and certificate lookup without exposing an external Semgrep.
    system_path = os.pathsep.join(
        folder
        for folder in os.defpath.split(os.pathsep)
        if shutil.which("semgrep", path=folder) is None
    )
    result = tmp_path / "audit"
    completed = subprocess.run(
        [
            str(Path(sys.executable).with_name("warden")),
            "--project-root",
            str(project),
            "--output-dir",
            str(result),
            "--semgrep-rules",
            str(_local_rules(tmp_path)),
            "--report-version",
            "2",
            "--dast",
            "disabled",
            "--timeout",
            "60",
        ],
        cwd=tmp_path,
        env={
            "HOME": str(tmp_path),
            "PATH": system_path,
            "SEMGREP_SETTINGS_FILE": str(tmp_path / "settings.yml"),
            "SEMGREP_SEND_METRICS": "off",
        },
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert completed.returncode == 1, completed.stdout + completed.stderr
    report = json.loads((result / "security_audit.json").read_text(encoding="utf-8"))
    assert report["coverage"]["complete"] is True
    assert report["summary"]["tools_run"] == ["Semgrep"]
    assert [finding["rule_id"] for finding in report["findings"]] == ["local-print"]
