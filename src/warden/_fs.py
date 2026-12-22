"""The only module that touches the file system.

The scanned project is hostile input, and so is every name in it: a symlink, a named pipe, a
directory where a file belongs, a path too long to look up, bytes that are not text. Two rules
keep any of that from ending a run in a traceback:

- A read returns a value. `read_text`, `read_bytes` and `append_line` never raise for anything
  the file system or the file's bytes can do. They return one of a closed set of outcomes, and a
  caller `match`es on it with a last arm of `assert_never`, so ty rejects one that uses the text
  without saying what the other outcomes mean. Whether an outcome is a warning (the config,
  `.gitignore`) or fails the audit closed (a report that cannot be located) is written in the
  caller's `match`, where a reviewer can see it.
- Everything else raises one type. A lookup, a write, a delete or a directory Warden needs either
  works or raises `ProjectIOError`.

`tests/test_boundaries.py` and ruff's `TID251` keep `open`, every name a `Path` has and a
`PurePath` lacks, the `os` functions that touch the disk, `os.path` and `shutil` out of every
other module, and the terminal's names out of this one.

Imports the standard library only.
"""

from __future__ import annotations

import enum
import errno
import io
import os
import re
import stat
import sysconfig
import tempfile
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Literal, cast


class ProjectIOError(Exception):
    """A path Warden needs that the file system would not give it. `str()` is `<path>: <reason>`,
    the form `warden: error: cannot prepare the report paths: ...` prints."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


def _reason(error: OSError) -> str:
    """`strerror` alone when there is one: `str(error)` repeats the path, which the project
    controls."""
    return error.strerror or str(error)


@contextmanager
def _contained(path: Path) -> Generator[None]:
    """Re-raise as `ProjectIOError` what a path operation raises for hostile input: `OSError`
    (every errno), `RuntimeError` (a symlink loop in `resolve()` before Python 3.13) and
    `ValueError` (a NUL byte in the path)."""
    try:
        yield
    except OSError as error:
        named = error.filename
        where = Path(named) if isinstance(named, str) else path
        raise ProjectIOError(where, _reason(error)) from None
    except RuntimeError:
        raise ProjectIOError(path, "symbolic link loop") from None
    except ValueError as error:
        raise ProjectIOError(path, str(error)) from None


_NOT_THERE = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP})
_NOT_THERE_ON_WINDOWS = frozenset({21, 123, 1921})
"""What `Path.exists()` reads as "nothing has this name" on every supported Python. Any other
error means the lookup itself failed."""


def _looked_up(path: Path, *, follow: bool) -> os.stat_result | None:
    """The file's status, or `None` when nothing has this name. Raises `ProjectIOError` when the
    lookup fails, so "not there" is never concluded from an error."""
    try:
        return os.stat(path, follow_symlinks=follow)
    except OSError as error:
        if error.errno in _NOT_THERE or getattr(error, "winerror", None) in _NOT_THERE_ON_WINDOWS:
            return None
        raise ProjectIOError(path, _reason(error)) from None
    except ValueError:  # a NUL byte: no file has such a name
        return None


Kind = Literal["a symbolic link", "a directory", "a named pipe", "a special file"]


def _kind(mode: int) -> Kind:
    """What sits at a name, in Warden's own words: safe to print."""
    if stat.S_ISLNK(mode):
        return "a symbolic link"
    if stat.S_ISDIR(mode):
        return "a directory"
    if stat.S_ISFIFO(mode):
        return "a named pipe"
    return "a special file"


class Accept(enum.Enum):
    """Which kinds of file a read will open. There is no default: the caller says where the
    path came from by choosing one."""

    REGULAR_NO_LINK = enum.auto()
    """A regular file that is not a symlink. For a name inside the project, which the project
    controls: `.warden.yaml`, which could otherwise point at any file the user can read and have
    its lines quoted in a warning, and `.gitignore`, which Warden appends to."""
    USER_GIVEN_OR_WARDEN_OWNED = enum.auto()
    """Whatever is there, through symlinks, a pipe included. Only for an explicit `--config`.
    Scanner reports and project inputs use `REGULAR_NO_LINK` with a byte limit."""


@dataclass(frozen=True, slots=True)
class Text:
    text: str


@dataclass(frozen=True, slots=True)
class Bytes:
    data: bytes


@dataclass(frozen=True, slots=True)
class Absent:
    """Nothing has this name."""


@dataclass(frozen=True, slots=True)
class NotRegular:
    """Something has this name and `accept` rules it out. It was not read."""

    kind: Kind
    """Warden's own words, safe to print. A symlink is never followed to find out more, so one
    that dangles or loops is `a symbolic link` too."""


@dataclass(frozen=True, slots=True)
class Unlocatable:
    """The lookup failed (EACCES on a parent, ENAMETOOLONG), so Warden cannot tell whether there
    is a file. Kept apart from `Unreadable` because a report in this state fails the audit closed
    (2825ae7), while a config in this state falls back to the defaults."""

    reason: str


@dataclass(frozen=True, slots=True)
class Unreadable:
    """There is a file, and opening, reading or decoding it failed."""

    reason: str
    """`strerror`, a codec error or a size diagnostic. Never includes the file's contents."""
    over_limit: bool = False


Problem = Absent | NotRegular | Unlocatable | Unreadable

_NO_FOLLOW = cast(int, getattr(os, "O_NOFOLLOW", 0))
_NO_BLOCK = cast(int, getattr(os, "O_NONBLOCK", 0))
_BINARY = cast(int, getattr(os, "O_BINARY", 0))
"""Windows has neither of the first two, and needs the third. The checks on the status and on
the open descriptor below still hold there."""


@contextmanager
def _opened(path: Path, flags: int, mode: Literal["rb", "ab"]) -> Generator[IO[bytes]]:
    descriptor = os.open(path, flags | _BINARY)
    try:
        handle = os.fdopen(descriptor, mode)
    except OSError:  # a directory, which opens but cannot be read: nothing owns the descriptor
        os.close(descriptor)
        raise
    with handle:
        yield handle


def read_bytes(path: Path, *, accept: Accept, max_bytes: int | None) -> Bytes | Problem:
    """The file's bytes, or why there are none. Never raises for what the file system does.

    `max_bytes` has no default either: a file the project supplies is as large as the project
    likes, so the caller says how much of one it will hold. A longer file is `Unreadable`, and
    no more than `max_bytes + 1` bytes of it are read, so `/dev/zero` ends too. `None` reads
    it all.

    Unless `accept` is `USER_GIVEN_OR_WARDEN_OWNED`, the kind is checked on the open descriptor,
    which is opened without blocking, so a named pipe cannot hang the run and a swap after the
    check changes nothing.
    """
    follow = accept is not Accept.REGULAR_NO_LINK
    try:
        status = _looked_up(path, follow=follow)
    except ProjectIOError as error:
        return Unlocatable(error.reason)
    if status is None:
        return Absent()
    regular_only = accept is not Accept.USER_GIVEN_OR_WARDEN_OWNED
    if regular_only and not stat.S_ISREG(status.st_mode):
        return NotRegular(_kind(status.st_mode))
    flags = os.O_RDONLY | (0 if follow else _NO_FOLLOW) | (_NO_BLOCK if regular_only else 0)
    try:
        with _opened(path, flags, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if regular_only and not stat.S_ISREG(opened.st_mode):
                return NotRegular(_kind(opened.st_mode))
            if max_bytes is None:
                return Bytes(handle.read())
            # Reject large regular files before allocating. The bounded read still catches
            # growth after fstat and streams whose reported size is zero.
            too_large = Unreadable(f"larger than {max_bytes} bytes", over_limit=True)
            if stat.S_ISREG(opened.st_mode) and opened.st_size > max_bytes:
                return too_large
            # A large ceiling should not reserve that much memory for a tiny report.
            data = io.BytesIO()
            while chunk := handle.read(min(64 * 1024, max_bytes + 1 - data.tell())):
                data.write(chunk)
                if data.tell() > max_bytes:
                    return too_large
            return Bytes(data.getvalue())
    except OSError as error:
        if error.errno == errno.ELOOP and not follow:
            return NotRegular("a symbolic link")
        return Unreadable(_reason(error))


def read_text(
    path: Path, *, accept: Accept, max_bytes: int | None, encoding: str
) -> Text | Problem:
    """`read_bytes`, decoded as `Path.read_text` decodes: a line ending is read as `\\n`. Bytes
    that are not `encoding` are `Unreadable`."""
    outcome = read_bytes(path, accept=accept, max_bytes=max_bytes)
    if not isinstance(outcome, Bytes):
        return outcome
    try:
        with io.TextIOWrapper(io.BytesIO(outcome.data), encoding=encoding) as text:
            return Text(text.read())
    except UnicodeDecodeError as error:
        return Unreadable(str(error))


@dataclass(frozen=True, slots=True)
class Appended:
    """The line was not in the file, and is now its last line."""


@dataclass(frozen=True, slots=True)
class AlreadyThere:
    """A line equal to it, once stripped, was in the file. Nothing was written."""


@dataclass(frozen=True, slots=True)
class Unwritable:
    """The file was read, the line was not in it, and appending failed."""

    reason: str


AppendOutcome = Appended | AlreadyThere | Unwritable | Problem


def append_line(path: Path, line: str) -> AppendOutcome:
    """Append `line` to the project's own text file unless it is already there.

    A best-effort edit, so it returns what happened and never raises. The file is read as
    `REGULAR_NO_LINK`: a symlink or a special file is not written through, and a file that is
    absent is not created. One that holds a NUL byte is `Unreadable("not a text file")`. The
    bytes are otherwise left alone (git reads them as bytes, in whatever encoding), and the
    newline the last line lacks is added first.
    """
    outcome = read_bytes(path, accept=Accept.REGULAR_NO_LINK, max_bytes=1024 * 1024)
    if not isinstance(outcome, Bytes):
        return outcome
    if b"\x00" in outcome.data:
        return Unreadable("not a text file")
    lines = outcome.data.decode("utf-8", errors="replace").splitlines()
    if any(existing.strip() == line for existing in lines):
        return AlreadyThere()
    lead = "\n" if lines and lines[-1].strip() else ""
    return _append(path, f"{lead}{line}\n".encode())


def _append(path: Path, data: bytes) -> Appended | NotRegular | Unwritable:
    """Write `data` at the end of the regular file at `path`, which is not created.

    The name was a regular file when `append_line` read it, and the project can swap it since.
    A symlink is not followed, and the open does not block, so a named pipe put there with no
    reader fails it instead of hanging the run. The kind is then checked on the open descriptor
    before anything is written, as `read_bytes` checks it.
    """
    try:
        with _opened(path, os.O_WRONLY | os.O_APPEND | _NO_FOLLOW | _NO_BLOCK, "ab") as handle:
            opened = os.fstat(handle.fileno()).st_mode
            if not stat.S_ISREG(opened):
                return NotRegular(_kind(opened))
            handle.write(data)
    except OSError as error:
        return Unwritable(_reason(error))
    return Appended()


def _own_scripts() -> Path:
    """Where the environment Warden runs in keeps its console scripts."""
    return Path(sysconfig.get_path("scripts"))


def _lies_in(path: Path, top: Path) -> bool:
    """Whether `path` is `top` or below it, as it is written or where its links lead.

    Directories are compared by identity, so another letter case or a short name is the same
    directory. Raises `ProjectIOError` when a lookup fails."""
    wanted = _looked_up(top, follow=True)
    for folder in dict.fromkeys(
        folder for where in (path, resolved(path)) for folder in (where, *where.parents)
    ):
        status = _looked_up(folder, follow=True)
        if folder == top or (status and wanted and os.path.samestat(status, wanted)):
            return True
    return False


def _supplied_by(path: Path, project_root: Path) -> bool:
    """Whether the project decides what is at `path`, or that cannot be told. Warden's own scripts
    are exempt: in a project whose environment holds Warden, that code is already running."""
    try:
        return _lies_in(path, project_root) and not _lies_in(path, _own_scripts())
    except ProjectIOError:
        return True


def _is_file(path: Path) -> bool:
    try:
        status = _looked_up(path, follow=True)
    except ProjectIOError:
        return False
    return status is not None and stat.S_ISREG(status.st_mode)


@dataclass(frozen=True, slots=True)
class Program:
    """The file a bare program name stands for."""

    path: Path


@dataclass(frozen=True, slots=True)
class NoProgram:
    """No entry Warden searches has the program."""

    ignored: Path | None
    """One by that name which Warden will not start, if there is one."""


@dataclass(frozen=True, slots=True)
class SearchPath:
    """The caller's PATH, split into the directories Warden starts programs from and the rest.

    The operating system would do this lookup from the scanned project, where an empty or relative
    entry, and on Windows any PATH at all, finds what the project put there. Build it with
    `search_path`. Nothing here raises."""

    folders: tuple[Path, ...]
    refused: tuple[Path, ...]
    _project_root: Path

    def find(self, name: str) -> Program | NoProgram:
        """The first runnable `name`. When there is only one that is not, it is returned all the
        same, so that starting it gives the reason. On Windows only `.exe` counts, as when Windows
        does the search: a `.bat` would run through `cmd.exe`, which parses arguments again."""
        file = f"{name}.exe" if os.name == "nt" else name
        ignored = next((folder / file for folder in self.refused if _is_file(folder / file)), None)
        blocked = None
        for candidate in (folder / file for folder in self.folders):
            if not _is_file(candidate):
                continue
            if _supplied_by(candidate, self._project_root):
                ignored = ignored or candidate
            elif os.access(candidate, os.X_OK):
                return Program(candidate)
            else:
                blocked = blocked or candidate
        return NoProgram(ignored) if blocked is None else Program(blocked)

    def for_children(self) -> str:
        """The PATH to hand to a program, for what it starts itself. It is never empty, because
        POSIX reads an empty PATH as the working directory."""
        return os.pathsep.join(map(str, self.folders)) or os.devnull


def _is_outside(folder: Path, project_root: Path) -> bool:
    """Whether an entry of a search path names the same directory from everywhere, and one that the
    project does not supply."""
    # `C:tools` and `\\tools` depend on the current drive and directory.
    absolute = bool(folder.root and (folder.drive or os.name != "nt"))
    return absolute and not _supplied_by(folder, project_root)


def outside_entries(value: str, *, separators: str, project_root: Path) -> str:
    """The value of a variable such as PYTHONPATH with only the entries `search_path` would keep.
    It is empty when none is left."""
    entries = re.split(f"[{separators}]", value)
    return os.pathsep.join(entry for entry in entries if _is_outside(Path(entry), project_root))


def search_path(environment: Mapping[str, str], *, project_root: Path) -> SearchPath:
    """Sort the entries of `environment`'s PATH. One that is empty, relative, inside the project
    or not possible to look up is refused."""
    folders: list[Path] = []
    refused: list[Path] = []
    for entry in os.get_exec_path(environment):
        folder = Path(entry.strip('"') if os.name == "nt" else entry)
        if _is_outside(folder, project_root):
            folders.append(folder)
        else:
            refused.append(project_root / folder)
    return SearchPath(tuple(folders), tuple(refused), project_root)


def dependency_command(name: str, *, project_root: Path) -> str:
    """uv tool install puts dependency scripts beside Warden without exporting them."""
    match search_path(os.environ, project_root=project_root).find(name):
        case Program(path) if os.access(path, os.X_OK):
            return name
        case _:
            candidate = _own_scripts() / (f"{name}.exe" if os.name == "nt" else name)
            return str(candidate) if candidate.is_file() else name


def resolved(path: str | Path) -> Path:
    """`Path(path).resolve()`. Raises only `ProjectIOError`.

    A symlink loop raises on every Python: `resolve()` itself raises for one only before 3.13.
    """
    given = Path(path)
    try:
        os.stat(given)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ProjectIOError(given, "symbolic link loop") from None
    except ValueError:  # a NUL byte, which `resolve()` reports below
        pass
    with _contained(given):
        return given.resolve()


def is_dir(path: Path) -> bool:
    """Whether `path` is a directory, following links. Raises `ProjectIOError` when the lookup
    itself fails, as `WritableFile.present` does: "not a directory" is never concluded from an
    error."""
    status = _looked_up(path, follow=True)
    return status is not None and stat.S_ISDIR(status.st_mode)


def fresh_dir(path: Path) -> None:
    """Reserve this attempt's output exclusively, even when two callers start together."""
    with _contained(path):
        path.mkdir(mode=0o700)


def owned_dir(path: Path) -> Path:
    """Make `path` a real directory that Warden owns: a symlink there is replaced rather than
    followed, and missing parents are created. Running it twice is the same as running it once."""
    with _contained(path):
        if path.is_symlink():
            path.unlink()
        path.mkdir(parents=True, exist_ok=True)
    return path


class _OnLink(enum.Enum):
    REPLACE = enum.auto()
    FOLLOW = enum.auto()


@dataclass(frozen=True, slots=True)
class WritableFile:
    """A path Warden may write, with the decision about a symlink or pipe sitting there already
    made. The only way to write or delete a file: build one with `owned_file` or `as_given`.
    Building one touches nothing on disk."""

    path: Path
    _on_link: _OnLink

    def present(self) -> bool:
        """Whether something has this name, following links. Raises `ProjectIOError` when the
        lookup itself fails, so "no report" is never concluded from an error."""
        return _looked_up(self.path, follow=True) is not None

    def make_way(self) -> None:
        """Apply the link policy now. An owned name that is a symlink or a named pipe is
        unlinked, since writing would follow the one and block forever on the other; a regular
        file is left for `write` to replace. A name taken as given is left alone. `write` calls
        this first, so calling it early only moves the failure earlier."""
        if self._on_link is _OnLink.FOLLOW:
            return
        status = _looked_up(self.path, follow=False)
        if status is not None and (stat.S_ISLNK(status.st_mode) or stat.S_ISFIFO(status.st_mode)):
            with _contained(self.path):
                self.path.unlink()

    def write(self, text: str) -> None:
        """Create missing parents, then write `text` as UTF-8. A lone surrogate, which has no
        UTF-8 encoding, is written as its `\\udcff` escape rather than raising halfway through
        and leaving the file empty (bf9bbd8)."""
        with _contained(self.path):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.make_way()
        with _contained(self.path):
            if self._on_link is _OnLink.FOLLOW:
                self.path.write_text(text, encoding="utf-8", errors="backslashreplace")
                return
            # A reader sees either the prior document or a complete new one. Replacing
            # the directory entry also avoids truncating another name for the same file.
            handle = tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False)
            temporary = Path(handle.name)
            try:
                with handle:
                    handle.write(text.encode("utf-8", errors="backslashreplace"))
                temporary.replace(self.path)
            except OSError:
                temporary.unlink(missing_ok=True)
                raise

    def remove(self) -> None:
        """Delete the name if it is there. A symlink is unlinked, never followed."""
        with _contained(self.path):
            self.path.unlink(missing_ok=True)


def owned_file(path: Path) -> WritableFile:
    """A scanner report or aggregate Warden owns. Replace the directory entry atomically."""
    return WritableFile(path, _OnLink.REPLACE)


def as_given(path: Path) -> WritableFile:
    """An explicit output path that follows links, such as the destination of `warden-aggregate`."""
    return WritableFile(path, _OnLink.FOLLOW)
