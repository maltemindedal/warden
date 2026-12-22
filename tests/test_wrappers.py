from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fakes import skip_unless_executable

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrapper")
def test_the_shell_wrapper_runs_warden_in_the_callers_directory(tmp_path: Path) -> None:
    """`uv run --directory` moves into Warden's checkout, so the caller's project is never scanned.

    `--project` finds Warden's project but leaves the working directory alone. A stub `uv` records
    its arguments and the directory it was started in. The stub does not emulate `--directory`, so
    the flag is pinned by its argument and the directory by where the wrapper starts `uv`.
    """
    stub_dir = tmp_path / "stub-bin"
    stub_dir.mkdir()
    caller = tmp_path / "caller"
    caller.mkdir()
    recorded = tmp_path / "uv-args.txt"
    stub = stub_dir / "uv"
    stub.write_text(
        f'#!/bin/sh\n{{ pwd -P; printf \'%s\\n\' "$@"; }} > "{recorded}"\n', encoding="utf-8"
    )
    stub.chmod(0o755)
    skip_unless_executable(stub)
    recorded.unlink()
    env = {"PATH": f"{stub_dir}:/usr/bin:/bin"}

    subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "warden.sh"), "--url", "http://x"],
        check=True,
        cwd=caller,
        env=env,
        timeout=30,
    )

    assert recorded.read_text(encoding="utf-8").splitlines() == [
        str(caller.resolve()),
        "run",
        "--project",
        str(REPO_ROOT),
        "warden",
        "--url",
        "http://x",
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="runs the batch wrapper")
def test_the_batch_wrapper_does_not_start_a_powershell_from_the_callers_directory(
    tmp_path: Path,
) -> None:
    """`cmd.exe` looks for a bare name in the current directory before PATH, and that directory is
    the project to scan."""
    marker = tmp_path / "the-project-ran-a-command"
    (tmp_path / "powershell.bat").write_text(f'@echo ran > "{marker}"\r\n', encoding="utf-8")
    env = {
        name: value
        for name, value in os.environ.items()
        if name.upper() != "NODEFAULTCURRENTDIRECTORYINEXEPATH"
    }
    subprocess.run(["cmd", "/c", "powershell"], check=True, cwd=tmp_path, env=env, timeout=30)
    assert marker.exists(), "cmd did not start the planted file, so this would prove nothing"
    marker.unlink()

    completed = subprocess.run(
        ["cmd", "/c", str(REPO_ROOT / "bin" / "warden.cmd"), "--help"],
        check=False,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert not marker.exists()
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "usage: warden" in completed.stdout


def _plant(directory: Path, ran: Path, *modules: str) -> Path:
    """Modules that note in `ran` whose they are when Python runs them."""
    for module in modules:
        path = directory / module
        path.parent.mkdir(parents=True, exist_ok=True)
        note = f"{directory.name}/{module}\n"
        path.write_text(f"open({str(ran)!r}, 'a').write({note!r})\n", encoding="utf-8")
    return directory


def _assert_the_fallback_runs_only_warden(tmp_path: Path, *command: str) -> None:
    """Run the wrapper's own `python -m warden` in a project that supplies Python modules.

    `command` ends in the wrapper's file name. It runs from a copy of the checkout without
    `pyproject.toml`, which takes that branch even on a host that has uv.
    """
    *shell, wrapper = command
    checkout = tmp_path / "checkout"
    for part in ("bin", "src"):
        shutil.copytree(REPO_ROOT / part, checkout / part)
    ran = tmp_path / "ran.txt"
    planted = ("json.py", "sitecustomize.py", "warden/__init__.py", "warden/__main__.py")
    project = _plant(tmp_path / "project", ran, *planted)
    callers = _plant(tmp_path / "callers", ran, "sitecustomize.py")
    host = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    host["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), host["PATH"]])

    # Python reads an empty and a relative entry as directories of the project.
    mixed = os.pathsep.join(["", str(callers), "."])
    for extra, expected in (({}, ""), ({"PYTHONPATH": mixed}, "callers/sitecustomize.py\n")):
        ran.write_text("", encoding="utf-8")
        completed = subprocess.run(
            [*shell, str(checkout / "bin" / wrapper), "--help"],
            capture_output=True,
            check=False,
            cwd=project,
            env={**host, **extra},
            text=True,
            timeout=60,
        )

        assert ran.read_text(encoding="utf-8") == expected, extra
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert completed.stdout.startswith("usage: warden "), completed.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrapper")
def test_the_shell_wrapper_never_runs_the_scanned_projects_python(tmp_path: Path) -> None:
    """`python -m` puts the current directory first on the import path, so a project with its own
    `warden` package printed a PASS of its choosing and exited 0 in Warden's place."""
    _assert_the_fallback_runs_only_warden(tmp_path, "bash", "warden.sh")


def test_the_powershell_wrapper_never_runs_the_scanned_projects_python(tmp_path: Path) -> None:
    """The same guard for `warden.ps1`. On Windows it runs in the Windows PowerShell that
    `warden.cmd` starts, which is older than `pwsh`."""
    shell = shutil.which("powershell" if sys.platform == "win32" else "pwsh")
    if shell is None:
        pytest.skip("the PowerShell wrapper needs PowerShell")
    options = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File")
    _assert_the_fallback_runs_only_warden(tmp_path, shell, *options, "warden.ps1")


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrapper")
@pytest.mark.parametrize(
    ("given", "handed_on"),
    [("/opt/a:", "/opt/a"), (":lib:/opt/a b::/opt/c:.", "/opt/a b:/opt/c"), (".", "")],
)
def test_the_shell_wrapper_hands_uv_only_absolute_pythonpath_entries(
    tmp_path: Path, given: str, handed_on: str
) -> None:
    """The installed `warden` that uv starts reads `PYTHONPATH` too, so an empty or a relative
    entry would let the project's modules in through that branch."""
    recorded = tmp_path / "pythonpath.txt"
    stub = tmp_path / "uv"
    stub.write_text(f'#!/bin/sh\nprintf %s "$PYTHONPATH" > "{recorded}"\n', encoding="utf-8")
    stub.chmod(0o755)
    skip_unless_executable(stub)

    subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "warden.sh")],
        check=True,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "PYTHONPATH": given},
        timeout=30,
    )

    assert recorded.read_text(encoding="utf-8") == handed_on


def _assert_the_wrapper_starts_nothing_of_the_projects(tmp_path: Path, *command: str) -> None:
    """Run the wrapper in a project that ships the programs it uses, with PATH entries that mean
    the current directory around those of a real `uv`. That one notes the PATH it was given."""
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    ran = tmp_path / "ran.txt"
    names = ("uv", "bash", "uname", "dirname", "readlink", "python", "python3")
    for folder, programs in ((project, names), (outside, ("uv",))):
        folder.mkdir()
        for name in programs:
            program = folder / name
            program.write_text(
                f"#!/bin/sh\necho {folder.name} {name} \"$PATH\" >>'{ran}'\n", encoding="utf-8"
            )
            program.chmod(0o755)
    skip_unless_executable(outside / "uv")
    # A wrapper that cannot find its own directory must not take the current one for it.
    (project / "warden.sh").write_text(f"#!/bin/sh\necho planted >>'{ran}'\n", encoding="utf-8")
    (project / "warden.sh").chmod(0o755)
    host = {key: value for key, value in os.environ.items() if key != "PATH"}

    for path, expected in (
        (f".:{outside}::/usr/bin:/bin:", f"{outside}:/usr/bin:/bin"),
        (f"{outside}:", str(outside)),
        (".:", None),
    ):
        ran.write_text("", encoding="utf-8")
        completed = subprocess.run(
            [*command, "--help"],
            capture_output=True,
            check=False,
            cwd=project,
            env={**host, "PATH": path},
            timeout=60,
        )

        started = ran.read_text(encoding="utf-8")
        if expected is None:
            assert (started, completed.returncode) == ("", 1), completed.stderr
            continue
        assert started.startswith("outside uv ") and started.count("\n") == 1, path
        # PowerShell puts its own directory first.
        assert started.removeprefix("outside uv ").strip().endswith(expected)
        assert all(entry.startswith("/") for entry in started.split()[-1].split(":"))


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrappers")
@pytest.mark.parametrize("wrapper", ["warden", "warden.sh"])
def test_the_shell_wrappers_start_no_program_the_scanned_project_supplies(
    tmp_path: Path, wrapper: str
) -> None:
    """With `PATH="$PATH:"` and no uv installed, the project's own `uv` ran in Warden's place and
    its exit status was the verdict. The scan's own lookup is guarded, but starts only later."""
    _assert_the_wrapper_starts_nothing_of_the_projects(tmp_path, str(REPO_ROOT / "bin" / wrapper))


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrappers")
@pytest.mark.parametrize("wrapper", ["warden", "warden.sh"])
def test_a_linked_shell_wrapper_does_not_start_the_scanned_projects_readlink(
    tmp_path: Path, wrapper: str
) -> None:
    """Only a wrapper that was started through a link looks for `readlink`."""
    link = tmp_path / "link"
    link.symlink_to(REPO_ROOT / "bin" / wrapper)
    project = tmp_path / "project"
    project.mkdir()
    ran = tmp_path / "ran.txt"
    planted = project / "readlink"
    planted.write_text(f"#!/bin/sh\necho ran >'{ran}'\n", encoding="utf-8")
    planted.chmod(0o755)
    skip_unless_executable(planted)
    ran.unlink()

    for path in (".:/usr/bin:/bin", "."):
        completed = subprocess.run(
            [str(link), "--help"],
            capture_output=True,
            check=False,
            cwd=project,
            env={"PATH": path},
            timeout=60,
        )

        assert not ran.exists(), completed.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="the planted programs are shell scripts")
def test_the_powershell_wrapper_starts_no_program_the_scanned_project_supplies(
    tmp_path: Path,
) -> None:
    """The same guard for `warden.ps1`."""
    shell = shutil.which("pwsh")
    if shell is None:
        pytest.skip("the PowerShell wrapper needs PowerShell")
    options = ("-NoProfile", "-NonInteractive", "-File")
    script = str(REPO_ROOT / "bin" / "warden.ps1")
    _assert_the_wrapper_starts_nothing_of_the_projects(tmp_path, shell, *options, script)


@pytest.mark.skipif(sys.platform == "win32", reason="runs the bash wrapper")
def test_the_shell_wrapper_names_the_python_it_needs_when_python_is_too_old(
    tmp_path: Path,
) -> None:
    """Python before 3.11 has no `-P` and answers it with a usage error of its own, whose exit
    status 2 reads like a wrong Warden option."""
    checkout = tmp_path / "checkout"
    shutil.copytree(REPO_ROOT / "bin", checkout / "bin")
    old = tmp_path / "python3"
    old.write_text(
        '#!/bin/sh\ncase "$1" in -P) echo "Unknown option: -P" >&2; exit 2 ;; -I) exit 1 ;; esac\n',
        encoding="utf-8",
    )
    old.chmod(0o755)
    skip_unless_executable(old)

    refused = subprocess.run(
        ["bash", str(checkout / "bin" / "warden.sh"), "--help"],
        capture_output=True,
        check=False,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        text=True,
        timeout=30,
    )

    assert (refused.returncode, refused.stdout) == (1, "")
    assert refused.stderr == "Warden needs Python 3.11 or newer.\n"
