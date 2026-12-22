from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, assert_never, cast

from . import _fs as fs
from . import _out as out
from ._json import ReportInputError, as_mapping, get_string, load_json, rewrite_report
from ._models import DEFAULT_REPORT_BYTES, CommandResult
from ._scanners import SCANNERS, Scanner, ScanRequest


class CommandRunner(Protocol):
    """How a built command line reaches the operating system."""

    def __call__(
        self,
        args: list[str],
        *,
        cwd: Path,
        env_overrides: dict[str, str] | None = None,
        timeout: float | None = None,
        project_root: Path | None = None,
    ) -> CommandResult: ...


@dataclass(slots=True, frozen=True)
class ToolRunResult:
    """What running one scanner came to: how it exited, and what it left as its report."""

    scanner: Scanner
    returncode: int | None
    report_written: bool
    warning: str | None = None
    report_warning: str | None = None
    """Why the report was left unchanged or why cleanup could not be confirmed."""
    timed_out: bool = False

    @property
    def succeeded(self) -> bool:
        """Whether the scanner exited with a status its record accepts."""
        return not self.timed_out and self.returncode in self.scanner.accepted_returncodes


def _clear_stale_reports(report_dir: Path) -> None:
    for scanner in SCANNERS:
        for filename in (scanner.report_file, *scanner.extra_artifacts):
            fs.owned_file(report_dir / filename).remove()


_IGNORED = (".security_reports/", "security_audit.json")
"""What an audit leaves in the project: both name every finding and where it is."""


def _ignore_outputs(root: Path) -> None:
    """Best effort: this only keeps the reports out of version control, so a `.gitignore` that
    cannot be read or written must not stop the audit. The first failure ends it: the next line
    would fail for the same reason, and one warning names both."""
    for index, entry in enumerate(_IGNORED):
        match fs.append_line(root / ".gitignore", entry):
            case fs.Appended() | fs.AlreadyThere() | fs.Absent() | fs.NotRegular():
                # No `.gitignore` is created, and a symlinked or special one is left alone:
                # appending would write through the link.
                pass
            case fs.Unlocatable(reason) | fs.Unreadable(reason) | fs.Unwritable(reason):
                missing = " and ".join(_IGNORED[index:])
                out.say(f"Warning: could not add {missing} to .gitignore: {reason}")
                return
            case _ as unreachable:
                assert_never(unreachable)


def prepare_report_dir(project_root: str | Path) -> Path:
    """Create `.security_reports/`, gitignore Warden's outputs, and drop any previous run's reports.

    A project can ship that name as a symlink, and the reports are deleted and written through
    it, so `fs.owned_dir` replaces the link with a real directory rather than follow it.
    """
    root = fs.resolved(project_root)
    report_dir = fs.owned_dir(root / ".security_reports")
    _clear_stale_reports(report_dir)
    _ignore_outputs(root)
    return report_dir


_STOP_GRACE_SECONDS = 10
_OWN_SESSION = os.name == "posix"
"""A scanner is started as the leader of its own process group, so that the workers it starts
(Semgrep runs a separate `semgrep-core`) can be signalled with it. Windows has no such group here,
and only the scanner process itself is stopped there."""


def _signal_group(process: subprocess.Popen[bytes], sig: signal.Signals) -> None:
    try:
        os.killpg(process.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass  # nothing of it is left to signal


def _kill(process: subprocess.Popen[bytes]) -> None:
    """Kill the scanner and whatever it started, without waiting for either."""
    if _OWN_SESSION:
        _signal_group(process, signal.SIGKILL)
    process.kill()


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Ask the scanner and its workers to stop, give them a moment, then kill what is left.

    However this is left, including by an interrupt while waiting, nothing is left running.
    """
    try:
        if _OWN_SESSION:
            _signal_group(process, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=_STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    finally:
        _kill(process)
        process.wait()


_GIT_GUARD: Final = (("core.fsmonitor", "false"), ("safe.bareRepository", "explicit"))
"""Git config for every scanner, because Semgrep runs git in the project and the project can bring
its own config. `core.fsmonitor` names a command git runs when it lists files. The second entry
stops git from taking a directory that is merely shaped like a bare repository for one, whose index
and excludes would otherwise pick the files Semgrep sees."""
_GIT_NO_FETCH: Final = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none"}
"""Git also runs the project's `core.sshCommand`, to fetch an object that a partial clone lacks,
even when it only lists files. The first variable turns that fetch off. The second allows no
transport, for a git that does not know the first. A `protocol.allow` entry would not do: the
project's own `protocol.ssh.allow` is more specific and wins."""


def _guard_git(environment: dict[str, str]) -> None:
    """Add `_GIT_NO_FETCH`, and `_GIT_GUARD` to the config git reads from the environment, which
    outranks every file.

    The last entry for a key wins, so the guard follows the caller's own. On a count such as `abc`
    git refuses to run at all, so for anything but plain digits the guard starts at zero, which
    drops the caller's entries."""
    count = environment.get("GIT_CONFIG_COUNT", "")
    plain = count.isascii() and count.isdigit() and len(count) < 10  # git's limit is an int
    first = int(count) if plain else 0
    for index, (key, value) in enumerate(_GIT_GUARD, start=first):
        environment[f"GIT_CONFIG_KEY_{index}"] = key
        environment[f"GIT_CONFIG_VALUE_{index}"] = value
    environment["GIT_CONFIG_COUNT"] = str(first + len(_GIT_GUARD))
    environment.update(_GIT_NO_FETCH)


_CODE_PATHS: Final = {"PYTHONPATH": os.pathsep, "LD_LIBRARY_PATH": ":;"}
"""Variables that say where a program loads code from, each with the characters that end an entry.
Like PATH, an empty or relative entry means the directory a scanner is started in: the project."""


def _drop_the_projects_code(environment: dict[str, str], project_root: Path) -> None:
    for name, separators in _CODE_PATHS.items():
        value = environment.pop(name, "")
        if kept := fs.outside_entries(value, separators=separators, project_root=project_root):
            environment[name] = kept


def run_subprocess(
    args: list[str],
    *,
    cwd: Path,
    env_overrides: dict[str, str] | None = None,
    timeout: float | None = None,
    project_root: Path | None = None,
) -> CommandResult:
    """The production `CommandRunner`: hand the command line to the operating system.

    A bare program name is looked up here, never by the operating system, which would do it from
    `cwd` and could find a file the project supplies. `project_root` says where the project starts
    when `cwd` is a directory below it."""
    environment = os.environ.copy()
    if env_overrides is not None:
        environment.update(env_overrides)
    _guard_git(environment)
    _drop_the_projects_code(environment, project_root or cwd)
    search = fs.search_path(environment, project_root=project_root or cwd)
    environment["PATH"] = search.for_children()
    # Windows searches the current directory before PATH unless this exists, whatever its value.
    environment["NoDefaultCurrentDirectoryInExePath"] = "1"

    executable: str | None = None
    if Path(args[0]).name == args[0]:
        match search.find(args[0]):
            case fs.Program(path):
                executable = str(path)
            case fs.NoProgram(ignored):
                warning = f"{args[0]} was not found on PATH."
                if ignored is not None:
                    warning += (
                        f" Ignored {out.shown(str(ignored), 500)}: Warden starts no program from"
                        " inside the scanned project or through a relative PATH entry."
                    )
                return CommandResult(returncode=None, warning=warning)
            case _ as unreachable:
                assert_never(unreachable)

    try:
        with subprocess.Popen(  # noqa: S603 - a list of arguments, never a shell string
            args,
            executable=executable,
            cwd=str(cwd),
            env=environment,
            # Children can echo project text and targets outside _out. Reports go to files.
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=_OWN_SESSION,
        ) as process:
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _stop(process)
                return CommandResult(
                    returncode=None,
                    warning=f"{args[0]} timed out after {timeout:g} seconds and was stopped.",
                    timed_out=True,
                )
            except BaseException:
                _kill(process)
                raise
    except FileNotFoundError:
        return CommandResult(returncode=None, warning=f"{args[0]} was not found on PATH.")
    except OSError as error:
        # Present but not runnable: not executable, wrong format, or a working directory that is
        # not one. Like a missing tool this is a warning, so the other scanners still run.
        return CommandResult(
            returncode=None, warning=f"{args[0]} could not be started: {error.strerror or error}"
        )
    except ValueError as error:
        # An argument the operating system cannot take, such as a NUL byte from `.warden.yaml`.
        return CommandResult(returncode=None, warning=f"{args[0]} could not be started: {error}")

    return CommandResult(returncode=returncode)


def _excluded_prefixes(exclude_dirs: Sequence[str]) -> frozenset[str]:
    """Each entry as a directory below the project root; anything that is not one is dropped."""
    prefixes = (
        entry.strip().replace(os.sep, "/").removeprefix("./").rstrip("/") for entry in exclude_dirs
    )
    return frozenset(prefix for prefix in prefixes if prefix)


def _without_excluded(raw_data: object, path_key: str, exclude_dirs: Sequence[str]) -> object:
    """Drop the findings that sit at or under an excluded path, keep everything else.

    An entry matches that path and everything below it, anchored at the project root, and is a
    plain path rather than a glob. Finding paths are relative to it, as Gitleaks writes them, and
    a backslash separates parts only where the platform uses one. A finding is checked against the
    set of entries part by part, and only as far down as the deepest entry, so the cost grows with
    neither the number of entries nor how deep a path goes. A finding
    of an unexpected shape is kept: dropping one is never the safe way to be wrong.
    """
    prefixes = _excluded_prefixes(exclude_dirs)
    if not prefixes or not isinstance(raw_data, list):
        return raw_data
    # No entry is deeper than this, so no longer prefix of a path can match one.
    depth = max(prefix.count("/") for prefix in prefixes) + 1

    def excluded(finding: object) -> bool:
        mapping = as_mapping(finding)
        file = get_string(mapping, path_key) if mapping is not None else None
        if file is None:
            return False
        prefix: str | None = None
        for part in file.replace(os.sep, "/").split("/", depth)[:depth]:
            prefix = part if prefix is None else f"{prefix}/{part}"
            if prefix in prefixes:
                return True
        return False

    return [finding for finding in cast(list[object], raw_data) if not excluded(finding)]


_MAX_TIDY_DEPTH = 100
"""How deeply a report may nest and still be rewritten: Semgrep's nest 5 deep, the fixtures 7.

Indenting writes two spaces per level on every line, so a report's size grows with the square of its
depth: an 18 KB report nested 9,000 deep is rewritten as 162 MB on Python 3.13, and on 3.12 the
indenting encoder cannot go past about 1,000 levels at all, which `json.loads` can."""


def _nested_deeper_than(data: object, limit: int) -> bool:
    """Whether `data` nests lists or objects deeper than `limit` levels, found without recursing.

    The walk keeps one iterator per level it is inside, so it holds at most `limit` of them
    however many values the report has.
    """
    levels: list[Iterator[object]] = [iter((data,))]
    while levels:
        for value in levels[-1]:
            if isinstance(value, dict):
                children: Iterator[object] = iter(cast(dict[str, object], value).values())
            elif isinstance(value, list):
                children = iter(cast(list[object], value))
            else:
                continue
            if len(levels) > limit:
                return True
            levels.append(children)
            break
        else:
            levels.pop()
    return False


def _tidy_report(
    path: Path, *, path_key: str | None = None, exclude_dirs: Sequence[str] = (), max_bytes: int
) -> str | None:
    """Pretty-print the report a scanner left, without the findings under `exclude_dirs`.

    One that is absent or not JSON is left alone. So is one that is too deep to rewrite or more
    than Python can parse, and for those what comes back says so. Either way the report keeps
    every finding, those under `exclude_dirs` too: dropping one is never the safe way to be wrong.
    Aggregation fails on oversized, nonregular, ambiguous and unparseably complex reports.
    """
    try:
        loaded = load_json(path, max_bytes=max_bytes)
    except (ReportInputError, fs.ProjectIOError) as error:
        return f"{error}: left as the scanner wrote it."
    if not loaded.found or loaded.error is not None:
        return None
    if _nested_deeper_than(loaded.data, _MAX_TIDY_DEPTH):
        depth = f"{path.name} nests more than {_MAX_TIDY_DEPTH} levels deep"
        return f"{depth}: left as the scanner wrote it."
    raw_data = loaded.data
    if path_key is not None:
        raw_data = _without_excluded(raw_data, path_key, exclude_dirs)
    if not rewrite_report(path, raw_data, max_bytes=max_bytes):
        return (
            f"Indenting {path.name} would exceed {max_bytes} bytes: left as the scanner wrote it."
        )
    return None


def scan_request(
    scanner: Scanner,
    *,
    project_root: str | Path,
    report_dir: str | Path,
    exclude_dirs: Sequence[str] = (),
    url: str = "",
    semgrep_rules: Path | None = None,
) -> ScanRequest:
    """Everything `scanner.build_command` needs, with the paths already resolved."""
    resolved_report_dir = fs.resolved(report_dir)
    return ScanRequest(
        project_root=fs.resolved(project_root),
        report_dir=resolved_report_dir,
        report_path=resolved_report_dir / scanner.report_file,
        exclude_dirs=tuple(exclude_dirs),
        url=url,
        semgrep_rules=semgrep_rules,
    )


def run_scanner(
    scanner: Scanner,
    request: ScanRequest,
    runner: CommandRunner,
    *,
    timeout: float | None = None,
    max_report_bytes: int = DEFAULT_REPORT_BYTES,
) -> ToolRunResult:
    """Build this scanner's command line, run it, and tidy the report it left."""
    command = scanner.build_command(request)
    report = fs.owned_file(request.report_path)
    result = runner(
        command.args,
        cwd=command.cwd,
        env_overrides=command.env_overrides,
        timeout=timeout,
        project_root=request.project_root,
    )
    if result.timed_out:
        # Stop any sibling writer before unlinking, even when unlinking may fail.
        cleanup_warning = None
        if command.on_timeout is not None:
            cleanup = runner(
                command.on_timeout, cwd=command.cwd, timeout=30, project_root=request.project_root
            )
            if cleanup.returncode != 0 or cleanup.timed_out:
                cleanup_warning = f"could not confirm that the {scanner.label} container stopped."
        report.remove()
        for filename in scanner.extra_artifacts:
            fs.owned_file(request.report_dir / filename).remove()
        return ToolRunResult(
            scanner=scanner,
            returncode=None,
            report_written=False,
            timed_out=True,
            warning=result.warning or f"{scanner.label} timed out.",
            report_warning=cleanup_warning,
        )
    report_warning = _tidy_report(
        request.report_path,
        path_key=scanner.path_key,
        exclude_dirs=request.exclude_dirs,
        max_bytes=max_report_bytes,
    )
    return ToolRunResult(
        scanner=scanner,
        returncode=result.returncode,
        report_written=report.present(),
        warning=result.warning,
        report_warning=report_warning,
    )
