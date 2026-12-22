"""Exercise the local verification script without scanning a project or starting Docker."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from fakes import skip_unless_executable, symlink_or_skip

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / ".agents/skills/verify-warden/scripts/verify.sh"
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="runs the bash verifier")


def _stub(directory: Path, name: str, script: str) -> None:
    path = directory / name
    path.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8")
    path.chmod(0o755)


def _verify(tmp_path: Path, step: str) -> subprocess.CompletedProcess[str]:
    _stub(tmp_path, "probe", "exit 0")
    _stub(tmp_path, "python3", 'exec "$PYTHON" "$@"')
    skip_unless_executable(tmp_path / "probe")
    # Keep even system-wide scanner installs out of the preflight and the real CLI.
    for name in ("cat", "dirname", "grep", "id", "mkdir", "mktemp", "sed", "tail"):
        command = shutil.which(name)
        assert command is not None
        symlink_or_skip(tmp_path / name, Path(command))
    return subprocess.run(
        ["/bin/bash", str(VERIFY), step],
        cwd=ROOT,
        env={
            "PATH": str(tmp_path),
            "PYTHON": sys.executable,
            "PYTHONPATH": str(ROOT / "src"),
            "FIXTURES": str(ROOT / "tests/fixtures"),
            "VERIFY_ARTIFACTS": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_concurrent_verifications_keep_their_evidence_private_and_separate(tmp_path: Path) -> None:
    """Runs started in the same second used to share logs and delete each other's fixtures."""
    _stub(tmp_path, "uv", 'case "$*" in *pytest*) echo "1 passed in 0.1s" ;; esac')
    skip_unless_executable(tmp_path / "uv")

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/bash", str(VERIFY), "test"],
            cwd=ROOT,
            env={"PATH": f"{tmp_path}:/usr/bin:/bin", "TMPDIR": str(tmp_path)},
            umask=0o022,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = [pool.submit(run) for _ in range(2)]
        for future in runs:
            result = future.result()
            assert result.returncode == 0, result.stdout + result.stderr

    directories = list(tmp_path.glob("warden-verify.*"))
    assert len(directories) == 2
    for directory in directories:
        assert directory.stat().st_mode & 0o777 == 0o700
        log = directory / "pytest.stdout"
        assert log.read_text().strip() == "1 passed in 0.1s"
        assert log.stat().st_mode & 0o077 == 0


def _stub_static_scan(tmp_path: Path) -> None:
    """Run Warden in the test interpreter and give it a deterministic Semgrep report."""
    _stub(tmp_path, "uv", 'shift 3; exec "$PYTHON" -m warden "$@"')
    _stub(
        tmp_path,
        "semgrep",
        """case "$PWD" in
        */vulnerable) sed s/WARNING/ERROR/ "$FIXTURES/semgrep.json" > "$5" ;;
        *) echo '{"results":[]}' > "$5" ;;
        esac""",
    )


@pytest.mark.parametrize("complete", [False, True])
def test_the_clean_fixture_keeps_default_strict_mode_with_or_without_all_tools(
    tmp_path: Path, complete: bool
) -> None:
    """Use the real CLI with local scanner stand-ins so a silent opt-out changes the exit."""
    _stub_static_scan(tmp_path)
    if complete:
        _stub(
            tmp_path, "trivy", """echo '{"SchemaVersion":2,"ArtifactType":"filesystem"}' > "$6" """
        )
        _stub(
            tmp_path,
            "gitleaks",
            """while [ "$#" -gt 1 ]; do
                if [ "$1" = --report-path ]; then echo '[]' > "$2"; exit; fi
                shift
            done
            exit 2""",
        )
        # A previous invocation in this evidence directory had no Trivy.
        (tmp_path / "trivy.skip").touch()

    run = _verify(tmp_path, "cli")

    assert run.returncode == 0, run.stdout + run.stderr
    assert "--no-strict" not in (tmp_path / "cli-clean.cmd").read_text()
    assert (tmp_path / "cli-clean.exit").read_text().strip() == ("0" if complete else "3")
    report = json.loads(next(tmp_path.glob("fixtures.*/clean/security_audit.json")).read_text())
    assert report["summary"]["tools_run"] == (
        ["Trivy", "Semgrep", "Gitleaks"] if complete else ["Semgrep"]
    )
    assert ("PASS with SKIP" in run.stdout) == (not complete)


def test_one_missing_tool_cannot_hide_a_second_tool_that_left_no_report(tmp_path: Path) -> None:
    """With Gitleaks absent the clean exit is 3 whether or not Trivy succeeded."""
    _stub_static_scan(tmp_path)
    _stub(tmp_path, "trivy", "exit 0")

    run = _verify(tmp_path, "cli")

    assert run.returncode == 1, run.stdout + run.stderr
    assert (tmp_path / "cli-clean.exit").read_text().strip() == "3"
    assert "FAIL clean-json" in run.stdout
    assert "FAIL vulnerable-json" in run.stdout


def test_pytest_skips_are_visible_in_the_verifier_result(tmp_path: Path) -> None:
    """A zero exit can still mean platform-specific tests never ran."""
    _stub(
        tmp_path,
        "uv",
        """case "$*" in
        *pytest*) echo "SKIPPED [1] tests/test_action.py:14: needs Linux"
                  echo "1 passed, 1 skipped in 0.1s" ;;
        esac""",
    )

    run = _verify(tmp_path, "test")

    assert run.returncode == 0, run.stdout + run.stderr
    assert "RESULT: PASS with SKIP" in run.stdout
    assert "needs Linux" in run.stdout


def test_a_skipped_image_flag_check_fails_the_verifier(tmp_path: Path) -> None:
    """CI requires every pinned tool's help, even when the self-scan succeeded."""
    _stub(
        tmp_path,
        "docker",
        """case "$1" in
        build) echo fake-image > "$VERIFY_ARTIFACTS/image.id" ;;
        run) case "$*" in
            *test_scanner_flags.py*) echo "SKIPPED [1] missing trivy"
                                     echo "3 passed, 1 skipped in 0.1s" ;;
            esac ;;
        esac""",
    )

    run = _verify(tmp_path, "image")

    assert run.returncode == 1, run.stdout + run.stderr
    assert "missing trivy" in run.stdout
    assert "RESULT: FAIL" in run.stdout


def test_installed_warden_rejects_an_error_report_from_a_failed_process(tmp_path: Path) -> None:
    """COV-001. A real child process can leave valid JSON after a configuration error."""
    project = tmp_path / "source"
    project.mkdir()
    (project / ".warden.yaml").write_text(
        "tools:\n  trivy: false\n  gitleaks: false\n  zap: false\n"
    )
    _stub(tmp_path, "probe", "exit 0")
    skip_unless_executable(tmp_path / "probe")
    _stub(
        tmp_path,
        "semgrep",
        """echo '{"results":[],"errors":[{"level":"error","code":7}]}' > "$5"
exit 7""",
    )
    output = tmp_path / "result"
    completed = subprocess.run(
        [
            str(Path(sys.executable).with_name("warden")),
            "--project-root",
            str(project),
            "--output-dir",
            str(output),
            "--report-version",
            "2",
            "--dast",
            "disabled",
        ],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 3, completed.stderr
    assert "PASS:" not in completed.stdout
    report = json.loads((output / "security_audit.json").read_text())
    assert report["coverage"]["exit_code"] == 3
    assert report["coverage"]["complete"] is False
    assert report["coverage"]["outcomes"] == {
        "Semgrep": {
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
    }
