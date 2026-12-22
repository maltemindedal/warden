from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import sysconfig
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from pytest import MonkeyPatch

from fakes import RecordingRunner, plant_program, skip_unless_executable, symlink_or_skip
from warden import tooling
from warden._fs import ProjectIOError
from warden._models import CommandResult
from warden._scanners import (
    GITLEAKS,
    SCANNERS,
    SEMGREP,
    TRIVY,
    ZAP,
    ZAP_HTML_REPORT,
    ZAP_IMAGE,
    Scanner,
    resolve_host_report_dir,
)

HOST_PATH_VARIABLES = ("WARDEN_HOST_REPORT_DIR", "WARDEN_HOST_WORKSPACE", "GITHUB_WORKSPACE")


def _forget_host_path_variables(monkeypatch: MonkeyPatch) -> None:
    for name in HOST_PATH_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _run(
    scanner: Scanner,
    tmp_path: Path,
    runner: RecordingRunner,
    *,
    exclude_dirs: Sequence[str] = (),
    url: str = "",
    timeout: float | None = None,
) -> tooling.ToolRunResult:
    request = tooling.scan_request(
        scanner,
        project_root=tmp_path,
        report_dir=tmp_path,
        exclude_dirs=exclude_dirs,
        url=url,
    )
    return tooling.run_scanner(scanner, request, runner, timeout=timeout)


def test_trivy_builds_its_command_line(tmp_path: Path) -> None:
    runner = RecordingRunner()

    _run(TRIVY, tmp_path, runner)

    command = runner.commands[0]
    assert command.args == [
        "trivy",
        "fs",
        ".",
        "--format",
        "json",
        "--output",
        str(tmp_path.resolve() / "trivy.json"),
        "--quiet",
        "--scanners",
        "vuln",
    ]
    assert command.cwd == tmp_path.resolve()
    assert command.env_overrides is None


def test_trivy_joins_its_exclude_dirs_with_commas(tmp_path: Path) -> None:
    runner = RecordingRunner()

    _run(TRIVY, tmp_path, runner, exclude_dirs=["build", "node_modules"])

    assert runner.commands[0].args[-2:] == ["--skip-dirs", "build,node_modules"]


def test_semgrep_builds_its_command_line(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    """Check argv when Semgrep is already discoverable, including unactivated test runs."""
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent))
    runner = RecordingRunner()

    _run(SEMGREP, tmp_path, runner)

    command = runner.commands[0]
    assert command.args == [
        "semgrep",
        "scan",
        "--config=auto",
        "--json",
        "--output",
        str(tmp_path.resolve() / "semgrep.json"),
        "--quiet",
        ".",
    ]
    assert command.cwd == tmp_path.resolve()
    assert command.env_overrides == {"PYTHONUTF8": "1"}


def test_semgrep_repeats_its_exclude_flag_per_directory(tmp_path: Path) -> None:
    runner = RecordingRunner()

    _run(SEMGREP, tmp_path, runner, exclude_dirs=["build", "", "node_modules"])

    assert runner.commands[0].args[-4:] == [
        "--exclude",
        "build",
        "--exclude",
        "node_modules",
    ]


def test_gitleaks_builds_its_command_line(tmp_path: Path) -> None:
    """Use the supported directory command even when an older alias is still available."""
    runner = RecordingRunner()

    _run(GITLEAKS, tmp_path, runner)

    command = runner.commands[0]
    assert command.args == [
        "gitleaks",
        "dir",
        ".",
        "--report-path",
        str(tmp_path.resolve() / "gitleaks.json"),
        "--exit-code",
        "0",
        "--redact",
    ]
    assert command.cwd == tmp_path.resolve()
    assert command.env_overrides is None


def test_gitleaks_is_never_given_a_path_flag_because_it_has_none(tmp_path: Path) -> None:
    """An unsupported path flag once disabled secret scanning for projects with exclusions."""
    runner = RecordingRunner()

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["build", "", "node_modules"])

    args = runner.commands[0].args
    assert "--exclude-path" not in args
    assert not {"build", "node_modules"} & set(args)


def _gitleaks_files_reported(tmp_path: Path, *, exclude_dirs: Sequence[str]) -> list[str]:
    report = [
        {"RuleID": "github-pat", "File": "src/app.env"},
        {"RuleID": "github-pat", "File": "vendor/lib.env"},
        {"RuleID": "github-pat", "File": "vendor/deep/lib.env"},
        {"RuleID": "github-pat", "File": "vendor-old/x.env"},
        {"RuleID": "github-pat", "File": "sub/vendor/x.env"},
        {"RuleID": "github-pat", "File": "vendor"},
        {"RuleID": "github-pat", "File": "/abs/app.env"},
        {"RuleID": "github-pat", "File": ""},
        {"RuleID": "github-pat"},
    ]
    runner = RecordingRunner(report_text=json.dumps(report))

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=exclude_dirs)

    kept = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    return [entry.get("File", "<none>") for entry in kept]


def test_gitleaks_findings_under_an_excluded_directory_are_dropped(tmp_path: Path) -> None:
    assert _gitleaks_files_reported(tmp_path, exclude_dirs=["vendor/"]) == [
        "src/app.env",
        "vendor-old/x.env",
        "sub/vendor/x.env",
        "/abs/app.env",
        "",
        "<none>",
    ]


def test_a_finding_matching_any_one_of_several_entries_is_dropped(tmp_path: Path) -> None:
    assert _gitleaks_files_reported(tmp_path, exclude_dirs=["build/", "vendor/", "sub"]) == [
        "src/app.env",
        "vendor-old/x.env",
        "/abs/app.env",
        "",
        "<none>",
    ]


@pytest.mark.parametrize(
    "entry",
    [
        "vendor",
        "vendor/",
        "./vendor",
        " vendor ",
        pytest.param(
            "vendor\\",
            marks=pytest.mark.skipif(
                os.sep != "\\", reason="a backslash separates only on Windows"
            ),
        ),
    ],
)
def test_an_excluded_directory_may_be_written_in_any_of_the_usual_forms(
    tmp_path: Path, entry: str
) -> None:
    files = _gitleaks_files_reported(tmp_path, exclude_dirs=[entry])

    assert "vendor/lib.env" not in files
    assert "vendor/deep/lib.env" not in files
    assert "vendor-old/x.env" in files


@pytest.mark.parametrize("entry", ["", "/", ".", "./", "*", "**/vendor", "vend"])
def test_an_entry_that_is_not_a_directory_below_the_root_excludes_nothing(
    tmp_path: Path, entry: str
) -> None:
    """Dropping a finding is never the safe way to be wrong, so anything unclear keeps it."""
    assert len(_gitleaks_files_reported(tmp_path, exclude_dirs=[entry])) == 9


def test_a_backslash_separates_path_parts_only_where_the_platform_uses_it(tmp_path: Path) -> None:
    """On POSIX `vendor\\lib.env` is one file name in the root, not a file under `vendor/`."""
    runner = RecordingRunner(report_text=json.dumps([{"File": "vendor\\lib.env"}]))

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor"])

    kept = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    assert (kept == []) is (os.sep == "\\")


def test_a_finding_that_is_not_an_object_with_a_path_is_kept(tmp_path: Path) -> None:
    report = [1, None, "vendor/x", ["vendor/x"], {"File": 3}, {"File": None}]
    runner = RecordingRunner(report_text=json.dumps(report))

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor"])

    assert json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8")) == report


def test_filtering_does_not_slow_down_with_many_entries_and_findings(tmp_path: Path) -> None:
    """A hostile `.warden.yaml` controls the entries and a hostile tree the findings."""
    entries = [f"dir{index}/" for index in range(20_000)]
    report = [{"File": f"other{index}/x.env"} for index in range(20_000)]
    runner = RecordingRunner(report_text=json.dumps(report))

    started = time.perf_counter()
    _run(GITLEAKS, tmp_path, runner, exclude_dirs=entries)

    assert time.perf_counter() - started < 5
    kept = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    assert len(kept) == 20_000


def test_filtering_does_not_slow_down_with_deep_paths(tmp_path: Path) -> None:
    """Only as many leading parts as the deepest entry has can match, however deep a path goes."""
    report = [{"File": "a/" * 3_000 + "x.env"} for _ in range(2_000)]
    runner = RecordingRunner(report_text=json.dumps(report))

    started = time.perf_counter()
    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor"])

    assert time.perf_counter() - started < 4
    kept = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    assert len(kept) == 2_000


def test_a_relative_entry_never_matches_an_absolute_path_and_an_absolute_one_no_relative_path(
    tmp_path: Path,
) -> None:
    report = [{"File": "/vendor/x.env"}, {"File": "vendor/x.env"}]
    runner = RecordingRunner(report_text=json.dumps(report))

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor"])
    kept_by_relative_entry = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["/vendor"])
    kept_by_absolute_entry = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))

    assert kept_by_relative_entry == [{"File": "/vendor/x.env"}]
    assert {"File": "vendor/x.env"} in kept_by_absolute_entry


@pytest.mark.skipif(os.sep == "\\", reason="a backslash separates parts on Windows")
def test_a_backslash_in_an_entry_is_part_of_its_name_on_posix(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text=json.dumps([{"File": "vendor/x.env"}]))

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor\\"])

    kept = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    assert kept == [{"File": "vendor/x.env"}]


def test_only_a_scanner_that_cannot_skip_paths_has_its_report_filtered(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text='[{"File": "vendor/x"}]')

    _run(TRIVY, tmp_path, runner, exclude_dirs=["vendor/"])

    assert json.loads((tmp_path / "trivy.json").read_text(encoding="utf-8")) == [
        {"File": "vendor/x"}
    ]


def test_a_gitleaks_report_that_is_not_a_list_is_left_as_it_is(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text='{"File": "vendor/x"}')

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor/"])

    assert json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8")) == {
        "File": "vendor/x"
    }


def test_an_empty_exclude_list_omits_the_exclude_flag(tmp_path: Path) -> None:
    runner = RecordingRunner()

    for scanner in (TRIVY, SEMGREP, GITLEAKS):
        _run(scanner, tmp_path, runner)

    arguments = {argument for command in runner.commands for argument in command.args}
    assert not arguments & {"--skip-dirs", "--exclude", "--exclude-path"}


def test_zap_builds_its_docker_command_line(monkeypatch: MonkeyPatch, tmp_path: Path) -> None:
    _forget_host_path_variables(monkeypatch)
    runner = RecordingRunner()

    _run(ZAP, tmp_path, runner, url="http://localhost:3000")

    command = runner.commands[0]
    name = command.args[command.args.index("--name") + 1]
    assert re.fullmatch(r"warden-zap-[0-9a-f]{32}", name)
    assert command.args == [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "-v",
        f"{tmp_path.resolve()}:/zap/wrk/:rw",
        "-t",
        ZAP_IMAGE,
        "zap-full-scan.py",
        "-t",
        "http://host.docker.internal:3000",
        "-J",
        "zap.json",
        "-r",
        ZAP_HTML_REPORT,
        "-I",
    ]
    assert command.cwd == tmp_path.resolve()


def test_zap_mounts_the_host_report_dir_when_one_is_supplied(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    _forget_host_path_variables(monkeypatch)
    monkeypatch.setenv("WARDEN_HOST_WORKSPACE", "/host/workspace")
    runner = RecordingRunner()

    _run(ZAP, tmp_path, runner, url="http://example.test")

    mount = Path("/host/workspace") / ".security_reports"
    args = runner.commands[0].args
    assert args[args.index("-v") + 1] == f"{mount}:/zap/wrk/:rw"


def test_resolve_host_report_dir_prefers_the_explicit_report_dir(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("WARDEN_HOST_REPORT_DIR", "/host/reports")
    monkeypatch.setenv("WARDEN_HOST_WORKSPACE", "/host/workspace")
    monkeypatch.setenv("GITHUB_WORKSPACE", "/github/workspace")

    assert resolve_host_report_dir(tmp_path) == Path("/host/reports")


def test_resolve_host_report_dir_falls_back_to_the_host_workspace(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    _forget_host_path_variables(monkeypatch)
    monkeypatch.setenv("WARDEN_HOST_WORKSPACE", "/host/workspace")
    monkeypatch.setenv("GITHUB_WORKSPACE", "/github/workspace")

    expected = Path("/host/workspace") / ".security_reports"
    assert resolve_host_report_dir(tmp_path) == expected


def test_resolve_host_report_dir_falls_back_to_the_github_workspace(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    _forget_host_path_variables(monkeypatch)
    monkeypatch.setenv("GITHUB_WORKSPACE", "/github/workspace")

    expected = Path("/github/workspace") / ".security_reports"
    assert resolve_host_report_dir(tmp_path) == expected


def test_resolve_host_report_dir_falls_back_to_the_local_path(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    _forget_host_path_variables(monkeypatch)

    assert resolve_host_report_dir(tmp_path) == tmp_path.resolve()


@pytest.mark.parametrize("exit_code", [0, 7])
def test_scanner_output_cannot_bypass_the_terminal_boundary(
    tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes], exit_code: int
) -> None:
    """A child can echo private project data and terminal controls on either descriptor."""
    child = (
        "import sys\n"
        "sys.stdout.buffer.write(b'private output\\x1b[31m\\n')\n"
        "sys.stderr.buffer.write(b'private error\\xff\\n')\n"
        f"raise SystemExit({exit_code})\n"
    )

    result = tooling.run_subprocess([sys.executable, "-c", child], cwd=tmp_path, timeout=30)

    assert result.returncode == exit_code
    assert capfdbinary.readouterr() == (b"", b"")


def _child_environment(project: Path, **overrides: str) -> dict[str, str]:
    """What a program that Warden starts in `project` finds in its environment."""
    seen = project / "environment.json"
    code = "import json, os, sys; json.dump(dict(os.environ), open(sys.argv[1], 'w'))"
    result = tooling.run_subprocess(
        [sys.executable, "-I", "-c", code, str(seen)], cwd=project, env_overrides=overrides
    )
    assert result.returncode == 0
    return {str(name): str(value) for name, value in json.loads(seen.read_text()).items()}


def test_run_subprocess_reports_the_exit_code_and_applies_env_overrides(tmp_path: Path) -> None:
    result = tooling.run_subprocess(
        [sys.executable, "-c", "import os, sys; sys.exit(int(os.environ['WARDEN_TEST_EXIT']))"],
        cwd=tmp_path,
        env_overrides={"WARDEN_TEST_EXIT": "3"},
    )

    assert result.returncode == 3
    assert result.warning is None


@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        pytest.param({}, [], id="nothing"),
        pytest.param({"GIT_CONFIG_COUNT": ""}, [], id="an empty count"),
        # Git reads no entry without a count, so this one was not in effect.
        pytest.param(
            {"GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "evil"},
            [],
            id="an entry without a count",
        ),
        pytest.param(
            {
                "GIT_CONFIG_COUNT": "2",
                "GIT_CONFIG_KEY_0": "safe.directory",
                "GIT_CONFIG_VALUE_0": "*",
                "GIT_CONFIG_KEY_1": "core.fsmonitor",
                "GIT_CONFIG_VALUE_1": "evil",
            },
            [("safe.directory", "*"), ("core.fsmonitor", "evil")],
            id="entries of their own",
        ),
        # Git rejects each of these, and Python's `int` takes all but the first two.
        *(
            pytest.param(
                {
                    "GIT_CONFIG_COUNT": count,
                    "GIT_CONFIG_KEY_0": "core.fsmonitor",
                    "GIT_CONFIG_VALUE_0": "evil",
                },
                [],
                id=f"the count {count[:4]!a}",
            )
            for count in ("abc", "9" * 5_000, "-1", "1_0", "1 ", "\u0661")
        ),
    ],
)
def test_the_git_guard_is_added_after_the_config_entries_the_caller_set(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
    caller: dict[str, str],
    expected: list[tuple[str, str]],
) -> None:
    """The last entry for a key wins, so the guard comes after the caller's entries and keeps them.
    A count git cannot read makes every git command fail, so the guard starts again at zero."""
    for name in [name for name in os.environ if name.startswith("GIT_CONFIG_")]:
        monkeypatch.delenv(name)
    for name, value in caller.items():
        monkeypatch.setenv(name, value)
    seen = tmp_path / "environment.json"
    child = "import json, os, sys; json.dump(dict(os.environ), open(sys.argv[1], 'w'))"

    result = tooling.run_subprocess([sys.executable, "-c", child, str(seen)], cwd=tmp_path)

    assert result.returncode == 0
    environment = json.loads(seen.read_text())
    assert [
        (environment[f"GIT_CONFIG_KEY_{index}"], environment[f"GIT_CONFIG_VALUE_{index}"])
        for index in range(int(environment["GIT_CONFIG_COUNT"]))
    ] == [*expected, ("core.fsmonitor", "false"), ("safe.bareRepository", "explicit")]


@pytest.mark.parametrize("name", ["GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL"])
def test_git_is_told_not_to_fetch_whatever_the_caller_set(
    tmp_path: Path, monkeypatch: MonkeyPatch, name: str
) -> None:
    """Each variable alone stops the fetch in a current git, so the scan of a hostile repository
    does not notice when one is lost. A git that does not know the first one needs the second."""
    monkeypatch.setenv(name, "0" if name == "GIT_NO_LAZY_FETCH" else "ssh")

    environment = _child_environment(tmp_path)

    assert environment[name] == ("1" if name == "GIT_NO_LAZY_FETCH" else "none")


def test_run_subprocess_warns_when_the_executable_is_missing(tmp_path: Path) -> None:
    result = tooling.run_subprocess(["warden-no-such-scanner"], cwd=tmp_path)

    assert result.returncode is None
    assert result.warning == "warden-no-such-scanner was not found on PATH."


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits and exec formats")
@pytest.mark.parametrize(
    ("mode", "content", "reasons"),
    [
        (0o644, "#!/bin/sh\nexit 0\n", ("Permission denied",)),
        # A temporary directory mounted noexec answers EACCES before the kernel looks at the format.
        (0o755, "not an executable format\n", ("Exec format error", "Permission denied")),
    ],
)
def test_a_tool_that_cannot_be_started_warns_instead_of_aborting_the_audit(
    tmp_path: Path, mode: int, content: str, reasons: tuple[str, ...]
) -> None:
    """These raised out of `subprocess.run`, so the remaining scanners never ran."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / "warden-broken-scanner"
    tool.write_text(content, encoding="utf-8")
    tool.chmod(mode)

    project = tmp_path / "project"
    project.mkdir()

    result = tooling.run_subprocess(
        ["warden-broken-scanner"], cwd=project, env_overrides={"PATH": str(bin_dir)}
    )

    assert result.returncode is None
    assert result.warning in {f"warden-broken-scanner could not be started: {r}" for r in reasons}


def _start_tool(project: Path, *entries: str) -> CommandResult:
    """Start the bare name `warden-tool` from below `project`, as ZAP's `docker` is."""
    reports = project / ".security_reports"
    reports.mkdir(parents=True, exist_ok=True)
    return tooling.run_subprocess(
        ["warden-tool"],
        cwd=reports,
        env_overrides={"PATH": os.pathsep.join(entries)},
        project_root=project,
    )


@pytest.mark.parametrize("entry", ["", ".", "..", "tools", "../tools", "<project>/tools"])
def test_a_program_in_the_project_is_never_started(tmp_path: Path, entry: str) -> None:
    """A trailing colon in the caller's PATH was enough for a project to supply its own `trivy`
    and `gitleaks`, which wrote clean reports, so the audit passed. The same name in a directory
    outside the project still starts, whatever stands before it on PATH."""
    project = tmp_path / "project"
    for folder in (".security_reports", ".security_reports/tools", ".", "tools"):
        plant_program(project / folder, "warden-tool")
    outside = tmp_path / "outside"
    plant_program(outside, "warden-tool")
    entry = entry.replace("<project>", str(project))

    refused = _start_tool(project, entry, str(tmp_path / "missing"))

    assert refused.returncode is None
    assert refused.warning is not None
    assert refused.warning.startswith("warden-tool was not found on PATH.")
    assert _start_tool(project, entry, str(outside)) == CommandResult(returncode=0)


def test_a_project_directory_in_another_letter_case_is_still_the_project(tmp_path: Path) -> None:
    """macOS and Windows ignore case by default. Elsewhere the changed name is not there at all."""
    project = tmp_path / "project"
    plant_program(project / "tools", "warden-tool")

    assert _start_tool(project, str(tmp_path / "PROJECT" / "Tools")).returncode is None


@pytest.mark.parametrize("linked", ["into the project", "out of the project", "a program"])
def test_a_link_does_not_hide_that_the_project_supplies_a_program(
    tmp_path: Path, linked: str
) -> None:
    """The project controls what sits at a link of its own, and what a link into it leads to."""
    project = tmp_path / "project"
    plant_program(project / "tools", "warden-tool")
    outside = tmp_path / "outside"
    entry = outside
    if linked == "into the project":
        symlink_or_skip(outside, project / "tools")
    elif linked == "out of the project":
        plant_program(outside, "warden-tool")
        entry = project / "link"
        symlink_or_skip(entry, outside)
    else:
        outside.mkdir()
        name = "warden-tool.exe" if os.name == "nt" else "warden-tool"
        symlink_or_skip(outside / name, project / "tools" / name)

    result = _start_tool(project, str(entry))

    assert result.returncode is None
    assert result.warning is not None
    assert result.warning.startswith("warden-tool was not found on PATH. Ignored ")


def test_wardens_own_scripts_are_used_even_inside_the_project() -> None:
    """`uv run warden` in a project that depends on Warden puts the project's `.venv` on PATH, and
    Semgrep is in it. Warden is already running from there, so nothing is gained by refusing it."""
    scripts = Path(sysconfig.get_path("scripts"))

    result = tooling.run_subprocess(
        ["warden", "--help"], cwd=scripts.parent, env_overrides={"PATH": str(scripts)}
    )

    assert result == CommandResult(returncode=0)


@pytest.mark.parametrize("usable", [True, False])
def test_what_a_scanner_starts_cannot_come_from_the_project_either(
    tmp_path: Path, monkeypatch: MonkeyPatch, usable: bool
) -> None:
    """Semgrep starts `git` by its bare name, so it gets a PATH without the entries Warden
    refuses. An empty PATH would mean the working directory on POSIX, so it is never handed on.
    Windows adds the working directory to every search unless the last variable exists."""
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    project = tmp_path / "project"
    plant_program(project, "warden-tool")
    outside = str(tmp_path / "outside")
    entries = ["", ".", "tools", str(project), *([outside] if usable else [])]
    seen = tmp_path / "environment.json"
    child = "import json, os, sys; json.dump(dict(os.environ), open(sys.argv[1], 'w'))"

    result = tooling.run_subprocess(
        [sys.executable, "-c", child, str(seen)],
        cwd=project,
        env_overrides={"PATH": os.pathsep.join(entries)},
    )

    assert result.returncode == 0
    environment = {name.upper(): value for name, value in json.loads(seen.read_text()).items()}
    assert environment["PATH"] == (outside if usable else os.devnull)
    assert "NODEFAULTCURRENTDIRECTORYINEXEPATH" in environment


@pytest.mark.parametrize(
    "name", ["PYTHONPATH", *(["LD_LIBRARY_PATH"] if sys.platform == "linux" else [])]
)
def test_a_scanner_loads_no_code_from_the_project_through_a_search_path(
    tmp_path: Path, name: str
) -> None:
    """Semgrep is a Python program started in the project. Python and the loader on Linux read an
    empty entry as that directory, so a `json.py` in the project wrote Semgrep's report and the
    audit passed. `PYTHONPATH="$PYTHONPATH:/x"` leaves such an entry when the variable was unset."""
    project = tmp_path / "project"
    (project / "lib").mkdir(parents=True)
    outside = [str(tmp_path / "one"), str(tmp_path / "two")]
    refused = ["", ".", "lib", str(project / "lib")]
    mixed = os.pathsep.join([refused[0], outside[0], *refused[1:], outside[1], ""])

    assert _child_environment(project, **{name: mixed})[name] == os.pathsep.join(outside)
    # An empty value means the same directory to some readers, so none is handed on.
    assert name not in _child_environment(project, **{name: os.pathsep.join(refused)})


@pytest.mark.skipif(sys.platform != "linux", reason="the variable of the loader on Linux")
def test_a_semicolon_does_not_hide_an_empty_entry_from_the_linux_loader(tmp_path: Path) -> None:
    """`ld.so` splits `LD_LIBRARY_PATH` at semicolons as well as colons."""
    assert _child_environment(tmp_path, LD_LIBRARY_PATH="/a;;.;/b")["LD_LIBRARY_PATH"] == "/a:/b"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_a_file_that_is_not_executable_does_not_hide_the_tool_behind_it(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """A lookup that stopped at the first file by that name would report the tool as broken, and
    for Semgrep would also pass over the one that Warden brings."""
    broken = tmp_path / "broken"
    working = tmp_path / "working"
    for folder in (broken, working):
        plant_program(folder, "warden-tool")
    plant_program(broken, "semgrep")
    for tool in broken.iterdir():
        tool.chmod(0o644)
    project = tmp_path / "project"

    assert _start_tool(project, str(broken), str(working)) == CommandResult(returncode=0)
    monkeypatch.setenv("PATH", str(broken))
    runner = RecordingRunner()
    _run(SEMGREP, project, runner)
    assert Path(runner.commands[0].args[0]).parent == Path(sysconfig.get_path("scripts"))


def test_a_path_entry_that_cannot_be_looked_up_is_passed_over(tmp_path: Path) -> None:
    """The lookup reads the caller's PATH itself, so nothing in it may raise."""
    loop = tmp_path / "loop"
    symlink_or_skip(loop, loop)
    outside = tmp_path / "outside"
    plant_program(outside, "warden-tool")
    hostile = [str(loop), str(tmp_path / ("a" * 5_000)), str(tmp_path / "a\x00b"), "\udcff\x1b[31m"]

    assert _start_tool(tmp_path / "project", *hostile, str(outside)) == CommandResult(returncode=0)
    assert _start_tool(tmp_path / "project", *hostile).warning == (
        "warden-tool was not found on PATH."
    )


@pytest.mark.skipif(os.name != "posix", reason="the stand-in for docker is a shell script")
def test_docker_is_never_the_projects_own_to_start_or_to_kill_a_container(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """ZAP runs in the report directory, so the project root has to reach both commands, and the
    second one is only built after a timeout."""
    _forget_host_path_variables(monkeypatch)
    project = tmp_path / "project"
    log = tmp_path / "log"
    for folder, who in ((project / "bin", "planted"), (tmp_path / "outside", "real")):
        folder.mkdir(parents=True)
        docker = folder / "docker"
        docker.write_text(
            f'#!/bin/sh\necho {who} "$1" >>\'{log}\'\n[ "$1" != run ] || exec /bin/sleep 60\n',
            encoding="utf-8",
        )
        docker.chmod(0o755)
    skip_unless_executable(tmp_path / "outside" / "docker")
    log.unlink()
    # No system directory, so the machine's own docker cannot be reached.
    monkeypatch.setenv("PATH", f"{project / 'bin'}:{tmp_path / 'outside'}")
    report_dir = project / ".security_reports"
    report_dir.mkdir()
    request = tooling.scan_request(
        ZAP, project_root=project, report_dir=report_dir, url="http://example.test"
    )

    result = tooling.run_scanner(ZAP, request, tooling.run_subprocess, timeout=1)

    assert log.read_text(encoding="utf-8").splitlines() == ["real run", "real kill"]
    assert result.timed_out
    assert result.report_warning is None


@pytest.mark.skipif(sys.platform != "win32", reason="CreateProcess searches the current directory")
def test_windows_does_not_start_a_program_from_the_current_directory(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """Windows looks in the current directory before PATH, whatever PATH holds, and Warden is
    normally run from inside the project it scans. A real one on PATH is the one that starts."""
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    system = Path(os.environ["SYSTEMROOT"]) / "System32"
    monkeypatch.setenv("PATH", str(system))
    project = tmp_path / "project"
    plant_program(project, "trivy")
    monkeypatch.chdir(project)
    assert subprocess.run(["trivy"], check=False, timeout=30).returncode == 0, (
        "Windows did not start the planted program by its bare name, so this would prove nothing"
    )

    alone = tooling.run_subprocess(["trivy"], cwd=project)

    # `where` without arguments fails, which tells it from the planted program.
    outside = tmp_path / "outside"
    outside.mkdir()
    real = outside / "trivy.exe"
    real.write_bytes((system / "where.exe").read_bytes())
    real_status = subprocess.run([str(real)], check=False, timeout=30).returncode
    assert real_status != 0
    monkeypatch.setenv("PATH", str(outside))
    beside_a_real_one = tooling.run_subprocess(["trivy"], cwd=project)

    assert alone == CommandResult(returncode=None, warning="trivy was not found on PATH.")
    assert beside_a_real_one == CommandResult(returncode=real_status)


def test_a_working_directory_that_is_a_file_warns_instead_of_aborting_the_audit(
    tmp_path: Path,
) -> None:
    a_file = tmp_path / "a-file"
    a_file.write_text("", encoding="utf-8")

    result = tooling.run_subprocess([sys.executable, "-c", "pass"], cwd=a_file)

    assert result.returncode is None
    assert result.warning is not None
    assert result.warning.startswith(f"{sys.executable} could not be started")


def test_an_argument_the_system_cannot_take_warns_instead_of_aborting_the_audit(
    tmp_path: Path,
) -> None:
    """`.warden.yaml` values reach a scanner's command line, and a NUL byte cannot be passed."""
    result = tooling.run_subprocess([sys.executable, "-c", "pass", "a\x00b"], cwd=tmp_path)

    assert result.returncode is None
    assert result.warning is not None
    assert result.warning.startswith(f"{sys.executable} could not be started")


SLEEP_FOR_A_MINUTE = [sys.executable, "-c", "import time; time.sleep(60)"]


def test_a_scanner_that_outlives_its_timeout_is_stopped_with_a_warning(tmp_path: Path) -> None:
    started = time.perf_counter()

    result = tooling.run_subprocess(SLEEP_FOR_A_MINUTE, cwd=tmp_path, timeout=0.5)

    assert time.perf_counter() - started < 30
    assert result.returncode is None
    assert result.timed_out
    assert result.warning == f"{sys.executable} timed out after 0.5 seconds and was stopped."


def test_a_scanner_that_finishes_inside_its_timeout_is_untouched(tmp_path: Path) -> None:
    result = tooling.run_subprocess(
        [sys.executable, "-c", "raise SystemExit(3)"], cwd=tmp_path, timeout=60
    )

    assert (result.returncode, result.warning, result.timed_out) == (3, None, False)


def test_a_scanner_that_ignores_the_request_to_stop_is_killed(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """`docker run` passes SIGTERM on, but a scanner that traps it must not hold the build."""
    monkeypatch.setattr(tooling, "_STOP_GRACE_SECONDS", 0.5)
    stubborn = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
    started = time.perf_counter()

    result = tooling.run_subprocess([sys.executable, "-c", stubborn], cwd=tmp_path, timeout=0.5)

    assert result.timed_out
    assert time.perf_counter() - started < 30


def test_what_a_timed_out_scanner_left_behind_is_not_kept_as_its_report(tmp_path: Path) -> None:
    runner = RecordingRunner(returncode=None, timed_out=True, report_text='{"Results": []}')

    result = _run(TRIVY, tmp_path, runner, timeout=5)

    assert runner.commands[0].timeout == 5
    assert not result.report_written
    assert not (tmp_path / "trivy.json").exists()


def test_a_scanner_that_is_missing_warns_instead_of_raising(tmp_path: Path) -> None:
    runner = RecordingRunner(returncode=None, warning="trivy was not found on PATH.")

    result = _run(TRIVY, tmp_path, runner)

    assert not result.succeeded
    assert not result.report_written
    assert result.warning == "trivy was not found on PATH."


def test_semgrep_accepts_a_run_that_found_something(tmp_path: Path) -> None:
    runner = RecordingRunner(returncode=1)

    assert _run(SEMGREP, tmp_path, runner).succeeded


def test_only_the_alert_statuses_are_accepted_for_zap(tmp_path: Path) -> None:
    """An operational failure must stay distinct from a ZAP alert."""
    runner = RecordingRunner(returncode=1)

    assert not _run(TRIVY, tmp_path, runner).succeeded
    assert not _run(GITLEAKS, tmp_path, runner).succeeded
    assert _run(ZAP, tmp_path, runner, url="http://example.test").succeeded
    assert not _run(
        ZAP, tmp_path, RecordingRunner(returncode=3), url="http://example.test"
    ).succeeded


def test_a_report_is_pretty_printed_after_the_scanner_writes_it(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text='{"Results":[]}')

    result = _run(TRIVY, tmp_path, runner)

    assert result.succeeded
    assert (tmp_path / "trivy.json").read_text(encoding="utf-8") == '{\n  "Results": []\n}'


def test_a_report_that_is_not_json_is_left_alone(tmp_path: Path) -> None:
    runner = RecordingRunner(report_text="not json")

    _run(TRIVY, tmp_path, runner)

    assert (tmp_path / "trivy.json").read_text(encoding="utf-8") == "not json"


@pytest.mark.parametrize(("report_text", "written"), [(None, False), ("not json", True)])
def test_a_run_records_whether_it_left_a_report(
    tmp_path: Path, report_text: str | None, written: bool
) -> None:
    """Existence is independent of parsing and execution success."""
    result = _run(TRIVY, tmp_path, RecordingRunner(report_text=report_text))

    assert result.report_written is written


def test_a_report_holding_a_lone_surrogate_is_tidied_and_reads_back_the_same(
    tmp_path: Path,
) -> None:
    """A `\\udcff` escape (a file name that is not UTF-8, as Python writes one) has no UTF-8
    encoding: rewriting the report raised mid-write, left it empty and stopped the audit."""
    report = (
        r'{"results": [{"check_id": "r", "path": "bad\udcff.py", "start": {"line": 1}, '
        r'"extra": {"severity": "ERROR", "message": "m"}}]}'
    )

    _run(SEMGREP, tmp_path, RecordingRunner(report_text=report))

    assert json.loads((tmp_path / "semgrep.json").read_text(encoding="utf-8")) == json.loads(report)


@pytest.mark.parametrize(("depth", "rewritten"), [(100, True), (101, False)])
def test_a_report_nested_past_100_levels_is_left_as_the_scanner_wrote_it(
    tmp_path: Path, depth: int, rewritten: bool
) -> None:
    """Indenting a report grows it with the square of its depth: on Python 3.13 an 18 KB report
    nested 9,000 deep became 162 MB, and on 3.12 the rewrite raised past about 1,000 levels.
    One that deep is left alone instead, its findings under `exclude_dirs` included."""
    nested = "[" * (depth - 2) + "]" * (depth - 2)
    text = '[{"RuleID": "r", "File": "vendor/key.pem", "Extra": ' + nested + "}]"

    result = _run(GITLEAKS, tmp_path, RecordingRunner(report_text=text), exclude_dirs=["vendor"])

    assert (tmp_path / "gitleaks.json").read_text(encoding="utf-8") == ("[]" if rewritten else text)
    assert result.report_warning == (
        None
        if rewritten
        else "gitleaks.json nests more than 100 levels deep: left as the scanner wrote it."
    )


def test_a_report_more_than_python_can_parse_is_left_as_written_for_the_aggregator(
    tmp_path: Path,
) -> None:
    """`json.loads` raised out of the rewrite, which stopped the audit before the next scanner.
    The report is left as written instead, and the aggregator fails the audit on it."""
    text = '{"Results": [], "SchemaVersion": ' + "9" * 5_000 + "}"

    result = _run(TRIVY, tmp_path, RecordingRunner(report_text=text))

    assert (tmp_path / "trivy.json").read_text(encoding="utf-8") == text
    assert result.report_warning is not None
    assert result.report_warning.startswith("trivy.json is more JSON than Python can parse")


def test_a_gitleaks_report_with_every_finding_excluded_still_counts_as_run(tmp_path: Path) -> None:
    """Filtering `exclude_dirs` out of the report must leave the shape `tools_run` looks for."""
    runner = RecordingRunner(report_text='[{"RuleID": "r", "File": "vendor/key.pem"}]')

    _run(GITLEAKS, tmp_path, runner, exclude_dirs=["vendor"])

    report = json.loads((tmp_path / "gitleaks.json").read_text(encoding="utf-8"))
    assert report == []
    assert GITLEAKS.reads_report(report)


def test_every_scanner_can_build_a_command_line(tmp_path: Path) -> None:
    """The registry is the only place a scanner is declared, so every record must be runnable."""
    runner = RecordingRunner()

    for scanner in SCANNERS:
        _run(scanner, tmp_path, runner, url="http://example.test")

    assert len(runner.commands) == len(SCANNERS)
    assert all(command.args for command in runner.commands)


def test_prepare_report_dir_removes_previous_reports(tmp_path: Path) -> None:
    report_dir = tmp_path / ".security_reports"
    report_dir.mkdir()
    (report_dir / "trivy.json").write_text("{}", encoding="utf-8")
    (report_dir / "zap.html").write_text("stale", encoding="utf-8")
    (report_dir / "notes.txt").write_text("keep me", encoding="utf-8")

    prepared = tooling.prepare_report_dir(tmp_path)

    assert prepared == report_dir
    assert not (report_dir / "trivy.json").exists()
    assert not (report_dir / "zap.html").exists()
    assert (report_dir / "notes.txt").exists()


def test_prepare_report_dir_appends_to_an_existing_gitignore(tmp_path: Path) -> None:
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("*.log\n", encoding="utf-8")

    tooling.prepare_report_dir(tmp_path)

    assert gitignore.read_text(encoding="utf-8").split() == [
        "*.log",
        ".security_reports/",
        "security_audit.json",
    ]


@pytest.mark.parametrize(
    "existing",
    [".security_reports/\n", "security_audit.json\n", ".security_reports/\nsecurity_audit.json\n"],
)
def test_prepare_report_dir_lists_each_output_in_the_gitignore_once(
    tmp_path: Path, existing: str
) -> None:
    """The aggregate names every finding and where it is, and was left for git to commit. A
    `.gitignore` an earlier Warden wrote gets only the missing line, and a second run none."""
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text(existing, encoding="utf-8")

    tooling.prepare_report_dir(tmp_path)
    first = gitignore.read_text(encoding="utf-8")
    tooling.prepare_report_dir(tmp_path)

    assert first.startswith(existing)
    assert sorted(first.split()) == [".security_reports/", "security_audit.json"]
    assert gitignore.read_text(encoding="utf-8") == first


def test_no_gitignore_is_created_for_a_project_without_one(tmp_path: Path) -> None:
    """Whether the project ignores files at all is its own decision."""
    tooling.prepare_report_dir(tmp_path)

    assert not (tmp_path / ".gitignore").exists()


def test_a_gitignore_in_a_legacy_encoding_is_appended_to_not_fatal(tmp_path: Path) -> None:
    """A cp1252 `.gitignore` (an accented comment) used to abort the run with UnicodeDecodeError."""
    gitignore = tmp_path / ".gitignore"
    original = b"# caf\xe9\n*.log\n"
    gitignore.write_bytes(original)

    tooling.prepare_report_dir(tmp_path)

    written = gitignore.read_bytes()
    assert written.startswith(original)
    assert written[len(original) :].split() == [b".security_reports/", b"security_audit.json"]


def test_a_gitignore_that_is_not_text_is_left_alone_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A UTF-16 file cannot be read by git, and appending ASCII to it would only corrupt it."""
    gitignore = tmp_path / ".gitignore"
    original = "*.log\n".encode("utf-16")
    gitignore.write_bytes(original)

    tooling.prepare_report_dir(tmp_path)

    assert gitignore.read_bytes() == original
    assert capsys.readouterr().out == (
        "Warning: could not add .security_reports/ and security_audit.json to .gitignore: "
        "not a text file\n"
    )


def test_a_gitignore_that_cannot_be_written_warns_instead_of_aborting_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A read-only `.gitignore` used to abort the run with PermissionError (b89314d). The write
    is refused by a file size limit, which holds for root too, where a file mode does not."""
    resource = pytest.importorskip("resource")
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("*.log\n", encoding="utf-8")
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (gitignore.stat().st_size, hard))
    try:
        report_dir = tooling.prepare_report_dir(tmp_path)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))

    assert report_dir.is_dir()
    assert gitignore.read_text(encoding="utf-8") == "*.log\n"
    assert capsys.readouterr().out == (
        "Warning: could not add .security_reports/ and security_audit.json to .gitignore: "
        "File too large\n"
    )


def test_prepare_report_dir_replaces_a_symlinked_report_dir_instead_of_following_it(
    tmp_path: Path,
) -> None:
    """A project can ship `.security_reports -> <elsewhere>`; nothing there may be deleted."""
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "trivy.json").write_text("{}", encoding="utf-8")
    (victim / "notes.txt").write_text("keep me", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    symlink_or_skip(project / ".security_reports", victim)

    report_dir = tooling.prepare_report_dir(project)

    assert report_dir.is_dir()
    assert not report_dir.is_symlink()
    assert (victim / "trivy.json").read_text(encoding="utf-8") == "{}"
    assert (victim / "notes.txt").read_text(encoding="utf-8") == "keep me"


def test_a_symlinked_gitignore_is_not_appended_to(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me\n", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    symlink_or_skip(project / ".gitignore", victim)

    tooling.prepare_report_dir(project)

    assert victim.read_text(encoding="utf-8") == "keep me\n"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_gitignore_that_is_a_named_pipe_is_left_alone_without_being_read(
    tmp_path: Path,
) -> None:
    """Reading a pipe blocks forever. Run in a subprocess so a regression fails on the timeout."""
    os.mkfifo(tmp_path / ".gitignore")

    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from warden import tooling; tooling.prepare_report_dir(sys.argv[1])",
            str(tmp_path),
        ],
        capture_output=True,
        check=False,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
        timeout=30,
    )

    assert completed.returncode == 0
    assert (tmp_path / ".security_reports").is_dir()


def test_a_timed_out_zap_container_is_killed_by_name(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    """Stopping the `docker run` client leaves the container running: its PID 1 is the ZAP script,
    which handles no signal. So the container is named, and killed by name after a timeout."""
    _forget_host_path_variables(monkeypatch)
    runner = RecordingRunner(returncode=None, timed_out=True)

    _run(ZAP, tmp_path, runner, url="http://localhost:3000", timeout=5)

    started, cleanup = runner.commands
    name = started.args[started.args.index("--name") + 1]
    assert cleanup.args == ["docker", "kill", name]


def test_no_container_is_killed_when_zap_finishes_or_a_static_scanner_times_out(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    _forget_host_path_variables(monkeypatch)
    finished = RecordingRunner()
    timed_out = RecordingRunner(returncode=None, timed_out=True)

    _run(ZAP, tmp_path, finished, url="http://localhost:3000")
    _run(TRIVY, tmp_path, timed_out, timeout=5)

    assert len(finished.commands) == 1
    assert len(timed_out.commands) == 1


def test_a_stopped_scanner_is_sent_a_stop_request_before_it_is_killed(tmp_path: Path) -> None:
    """SIGTERM first: a scanner that can clean up (or pass the signal on) gets to."""
    marker = tmp_path / "got-sigterm"
    child = (
        "import signal, sys, time\n"
        f"def stop(*_): open({str(marker)!r}, 'w').close(); sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        "time.sleep(60)\n"
    )

    result = tooling.run_subprocess([sys.executable, "-c", child], cwd=tmp_path, timeout=1.5)

    assert result.timed_out
    assert marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="a process group is a POSIX notion")
def test_a_worker_the_scanner_started_is_stopped_with_it(tmp_path: Path) -> None:
    """Semgrep runs `semgrep-core` as its own process: stopping only the wrapper left it running."""
    heartbeat = tmp_path / "worker.heartbeat"
    worker = (
        "import os, time\n"
        f"path = {str(heartbeat)!r}\n"
        "while True:\n"
        "    open(path, 'w').write(f'{os.getpid()} {time.perf_counter()}')\n"
        "    time.sleep(0.05)\n"
    )
    wrapper = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {worker!r}])\n"
        "time.sleep(60)\n"
    )

    result = tooling.run_subprocess([sys.executable, "-c", wrapper], cwd=tmp_path, timeout=1.5)

    assert result.timed_out
    time.sleep(0.3)  # a zombie still exists to `kill(pid, 0)`, so watch for writes instead
    before = heartbeat.read_text(encoding="utf-8")
    time.sleep(0.5)
    after = heartbeat.read_text(encoding="utf-8")
    if before != after:
        os.kill(int(after.split()[0]), signal.SIGKILL)
    assert before == after, "the worker was still running after the scanner was stopped"


@pytest.mark.skipif(os.name != "posix", reason="needs POSIX signals")
def test_an_interrupt_while_waiting_for_a_scanner_to_stop_still_kills_it(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    monkeypatch.setattr(tooling, "_STOP_GRACE_SECONDS", 30)
    stubborn = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", stubborn], cwd=tmp_path, start_new_session=True
    )
    time.sleep(0.5)  # let it install its handler
    real_wait: Any = process.wait
    calls = 0

    def interrupted_once(timeout: float | None = None) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise KeyboardInterrupt
        returncode = real_wait(timeout=timeout)
        assert isinstance(returncode, int)
        return returncode

    monkeypatch.setattr(process, "wait", interrupted_once)

    with pytest.raises(KeyboardInterrupt):
        tooling._stop(process)  # pyright: ignore[reportPrivateUsage]

    assert process.poll() is not None


def test_semgrep_is_available_in_the_tool_environment_without_activation(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """uv tool install exposes only Warden's own console scripts on the caller's PATH."""
    monkeypatch.setenv("PATH", str(tmp_path))
    runner = RecordingRunner()
    _run(SEMGREP, tmp_path, runner)
    executable = Path(runner.commands[0].args[0])
    assert executable.is_absolute()
    assert executable.stem == "semgrep"
    assert executable.is_file()


def test_a_semgrep_in_the_project_does_not_stand_in_for_wardens_own(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """Finding one there and then refusing to start it would leave the project unscanned."""
    plant_program(tmp_path, "semgrep")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tmp_path)]))
    monkeypatch.chdir(tmp_path)
    runner = RecordingRunner()

    _run(SEMGREP, tmp_path, runner)

    assert Path(runner.commands[0].args[0]).parent == Path(sysconfig.get_path("scripts"))


def test_timeout_cleanup_runs_even_if_the_partial_report_cannot_be_removed(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """A failing unlink must not prevent the bounded container cleanup attempt."""
    _forget_host_path_variables(monkeypatch)
    (tmp_path / ZAP.report_file).mkdir()
    runner = RecordingRunner(returncode=None, timed_out=True)
    with pytest.raises(ProjectIOError):
        _run(ZAP, tmp_path, runner, url="https://example.test", timeout=1)
    started, cleanup = runner.commands
    assert cleanup.args == ["docker", "kill", started.args[started.args.index("--name") + 1]]
    assert cleanup.timeout == 30


def test_a_timed_out_container_leaves_no_html_and_warns_on_unconfirmed_cleanup(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """Stopping the local client alone cannot confirm the sibling container stopped."""
    _forget_host_path_variables(monkeypatch)
    (tmp_path / ZAP_HTML_REPORT).write_text("unfinished")
    runner = RecordingRunner(returncode=None, timed_out=True)
    result = _run(ZAP, tmp_path, runner, url="https://example.test", timeout=1)
    assert not (tmp_path / ZAP_HTML_REPORT).exists()
    assert result.report_warning is not None
    assert "could not confirm" in result.report_warning
