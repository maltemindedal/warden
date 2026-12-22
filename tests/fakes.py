from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from warden._models import CommandResult


@dataclass(slots=True, frozen=True)
class RecordedCommand:
    """One command line a `CommandRunner` was asked to run."""

    args: list[str]
    cwd: Path
    env_overrides: dict[str, str] | None
    timeout: float | None = None
    project_root: Path | None = None

    @property
    def report_path(self) -> Path | None:
        """A rules input can also end in .json. Only output flags name reports."""
        for flag, value in zip(self.args, self.args[1:], strict=False):
            if flag in {"--output", "--report-path", "-J"}:
                return self.cwd / value
        return None


@dataclass(slots=True)
class RecordingRunner:
    """A `CommandRunner` that records what it was asked for and returns a scripted result."""

    returncode: int | None = 0
    warning: str | None = None
    returncodes: dict[str, int] = field(default_factory=dict[str, int])
    report_text: str | None = None
    report_texts: dict[str, str] = field(default_factory=dict[str, str])
    """What to write for a given report file name, instead of `report_text`."""
    timed_out: bool = False
    timed_out_reports: frozenset[str] = frozenset()
    commands: list[RecordedCommand] = field(default_factory=list[RecordedCommand])

    def __call__(
        self,
        args: list[str],
        *,
        cwd: Path,
        env_overrides: dict[str, str] | None = None,
        timeout: float | None = None,
        project_root: Path | None = None,
    ) -> CommandResult:
        command = RecordedCommand(
            args=list(args),
            cwd=cwd,
            env_overrides=env_overrides,
            timeout=timeout,
            project_root=project_root,
        )
        self.commands.append(command)
        text = self.report_texts.get(self._report_name(command), self.report_text)
        if text is not None:
            self._write_report(command, text)
        return CommandResult(
            returncode=self.returncodes.get(self._report_name(command), self.returncode),
            warning=self.warning,
            timed_out=self.timed_out or self._report_name(command) in self.timed_out_reports,
        )

    @staticmethod
    def _report_name(command: RecordedCommand) -> str:
        path = command.report_path
        return path.name if path is not None else ""

    @staticmethod
    def _write_report(command: RecordedCommand, text: str) -> None:
        if (path := command.report_path) is not None:
            path.write_text(text, encoding="utf-8")


def symlink_or_skip(link: Path, target: Path) -> None:
    """Symlinks need a privilege on some Windows setups, and the behavior under test needs one."""
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create symlinks")


def plant_program(folder: Path, name: str) -> None:
    """A program that starts and exits 0, for a bare `name` to find in `folder`."""
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        hostname = Path(os.environ["SYSTEMROOT"]) / "System32" / "hostname.exe"
        (folder / f"{name}.exe").write_bytes(hostname.read_bytes())
        return
    script = folder / name
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    skip_unless_executable(script)


def skip_unless_executable(script: Path) -> None:
    """A temporary directory mounted noexec cannot run the stub scripts a test writes there."""
    try:
        runs = subprocess.run([str(script)], check=False, timeout=30).returncode == 0
    except OSError:
        runs = False
    if not runs:
        pytest.skip("this temporary directory cannot execute files")
