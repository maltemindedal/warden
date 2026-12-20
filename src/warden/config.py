from __future__ import annotations

import os
import textwrap
from pathlib import Path
from typing import LiteralString, assert_never, cast

from . import _fs as fs
from . import _out as out
from ._models import CliOptions, ResolvedConfig
from ._scanners import SCANNERS, url_problem

ScalarValue = str | int | bool
RawConfigValue = ScalarValue | list[str] | dict[str, ScalarValue]
RawConfig = dict[str, RawConfigValue]


CONFIG_FILENAME = ".warden.yaml"
KNOWN_KEYS = frozenset({"target_url", "url", "exclude_dirs", "tools"})
_TOOL_WORDS = frozenset({"1", "true", "yes", "on", "0", "false", "no", "off"})
_MAX_WARNINGS = 10
_MAX_CONFIG_BYTES = 64 * 1024
"""A config of a few keys is under a kilobyte. An 18 MB one took ten seconds to parse and yielded
three million `exclude_dirs`, each of which becomes an argument on a scanner's command line."""


def _closing_quote(line: str, start: int) -> int | None:
    """Where the quote opened at `start` closes, or `None`.

    A backslash escapes the next character only inside double quotes, and a doubled `'` is one
    quote only inside single quotes: YAML single quotes have no other escape.
    """
    quote = line[start]
    index = start + 1
    while index < len(line):
        character = line[index]
        if character == "\\" and quote == '"':
            index += 2
            continue
        if character == quote:
            if quote == "'" and line[index + 1 : index + 2] == "'":
                index += 2
                continue
            return index
        index += 1
    return None


def _strip_comment(line: str) -> str:
    """Cut the line at the first `#` that is not escaped and not inside a quoted value.

    A quote only opens a value where a value can start (after `:` or a list `-`), and only when
    it is closed on the same line; anywhere else it is an ordinary character. One pass, so a long
    line costs no more than its length, and a project controls the file.
    """
    pieces: list[str] = []
    first = last = ""  # the first and the last character of what is kept, ignoring spaces
    kept = 0  # how many characters that is

    def keep(text: str) -> None:
        nonlocal first, last, kept
        pieces.append(text)
        for character in text:
            if not character.isspace():
                first = character if kept == 0 else first
                last = character
                kept += 1

    index = 0
    while index < len(line):
        character = line[index]
        if character == "\\":
            keep(line[index : index + 2])
            index += 2
            continue
        if character in "\"'" and (last == ":" or (kept == 1 and first == "-")):
            closing = _closing_quote(line, index)
            if closing is not None:
                keep(line[index : closing + 1])
                index = closing + 1
                continue
        if character == "#":
            break
        keep(character)
        index += 1
    return "".join(pieces).rstrip("\r\n")


def _parse_scalar(raw: str) -> ScalarValue:
    value = raw.strip()
    if not value:
        return ""

    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]

    lowered = value.lower()
    if lowered in {"true", "yes", "on"}:
        return True
    if lowered in {"false", "no", "off"}:
        return False
    # `isdecimal`, not `isdigit`: `isdigit` is also true for characters such as "\u00b2" that
    # `int` rejects, and the ValueError would discard the whole config file.
    if lowered.isdecimal() or (lowered.startswith("-") and lowered[1:].isdecimal()):
        try:
            return int(lowered)
        except ValueError:  # more digits than int() will convert
            return value
    return value


def _split_key_value(text: str) -> tuple[str, str] | None:
    if ":" not in text:
        return None
    key, value = text.split(":", 1)
    return key.strip(), value.strip()


def _start_context(config: RawConfig, key: str) -> str:
    config[key] = [] if key == "exclude_dirs" else {}
    return key


class _Notes:
    """What Warden did not understand in a config file: the first notes, and a count of the rest.

    A hostile file can be all mistakes, so once enough notes are kept the others are only
    counted: the text of a note past the limit is never built, let alone kept. Text taken from
    the file goes in as an argument, and is quoted and cut only for a note that is kept. The
    message is a `LiteralString`, so ty rejects one built from file text with an f-string.
    """

    def __init__(self, prefix: str = "") -> None:
        self._prefix = prefix
        self._kept: list[str] = []
        self._omitted = 0

    def add(self, message: LiteralString, *args: str | int) -> None:
        """Note `message`: a `str` fills its `%s` quoted by `out.shown`, an `int` fills its `%d`."""
        if len(self._kept) < _MAX_WARNINGS:
            filled = tuple(out.shown(arg, 60) if isinstance(arg, str) else arg for arg in args)
            self._kept.append(self._prefix + message % filled)
        else:
            self._omitted += 1

    def lines(self) -> list[str]:
        return [*self._kept, f"... and {self._omitted} more."] if self._omitted else self._kept


def _check_scalar(value: str, number: int, notes: _Notes) -> None:
    if value.startswith(("'", '"')) and _closing_quote(value, 0) != len(value) - 1:
        notes.add("line %d has an unmatched quote or trailing text", number)


def _append_exclude_dir(
    config: RawConfig, stripped: str, number: int, notes: _Notes, *, strict_config: bool
) -> None:
    if not stripped.startswith("-"):
        notes.add("line %d (%s) is not a `- entry`: ignored", number, stripped)
        return
    entry = stripped[1:].strip()
    if strict_config:
        if not stripped.startswith("- "):
            notes.add("line %d needs a space after the list entry marker", number)
        _check_scalar(entry, number, notes)
    item = _parse_scalar(entry)
    if isinstance(item, str) and item:
        cast(list[str], config["exclude_dirs"]).append(item)
    if strict_config and (not isinstance(item, str) or not item.strip()):
        notes.add("line %d expects a nonempty string", number)


def _assign_tool_override(
    config: RawConfig, stripped: str, number: int, notes: _Notes, *, strict_config: bool
) -> None:
    parsed = _split_key_value(stripped)
    if parsed is None:
        notes.add("line %d (%s) is not `tool: value`: ignored", number, stripped)
        return
    key, value = parsed
    tools = cast(dict[str, ScalarValue], config["tools"])
    if strict_config:
        if key in tools:
            notes.add("line %d has duplicate tool %s", number, key)
        if value.lstrip("-").isdecimal() and value not in _TOOL_WORDS:
            notes.add("line %d expects a boolean for tool %s", number, key)
    tools[key] = _parse_scalar(value)


def _parse_with_notes(text: str, notes: _Notes, *, strict_config: bool = False) -> RawConfig:
    """Check policy entries before a duplicate can overwrite a previous value."""
    config: RawConfig = {}
    context: str | None = None
    child_indent: int | None = None

    for number, raw_line in enumerate(textwrap.dedent(text).splitlines(), start=1):
        line = _strip_comment(raw_line)
        if not line.strip():
            continue

        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if strict_config and line[indent].isspace():
            notes.add("line %d uses non-space indentation", number)

        if indent == 0:
            context = None
            child_indent = None
            parsed = _split_key_value(stripped)
            if parsed is None:
                notes.add("line %d (%s) is not `key: value`: ignored", number, stripped)
                continue
            key, value = parsed
            if strict_config:
                if key in config:
                    notes.add("line %d has duplicate key %s", number, key)
                _check_scalar(value, number, notes)
            if value:
                config[key] = _parse_scalar(value)
            else:
                context = _start_context(config, key)
            continue

        if child_indent is None:
            child_indent = indent
        elif strict_config and indent != child_indent:
            notes.add("line %d has inconsistent indentation", number)
        if context == "exclude_dirs":
            _append_exclude_dir(config, stripped, number, notes, strict_config=strict_config)
        elif context == "tools":
            _assign_tool_override(config, stripped, number, notes, strict_config=strict_config)
        else:
            notes.add(
                "line %d (%s) is indented but not under `exclude_dirs:` or `tools:`: ignored",
                number,
                stripped,
            )

    if strict_config and "url" in config:
        if "target_url" in config:
            notes.add("both url and target_url are present")
        if not isinstance(config["url"], str):
            notes.add("url is not a string: ignored")
    for key in config:
        if key not in KNOWN_KEYS:
            notes.add("unknown key %s is ignored", key)
    return config


def parse_minimal_yaml(text: str) -> RawConfig:
    return _parse_with_notes(text, _Notes())


def _coerce_string(value: RawConfigValue | None) -> str:
    return value if isinstance(value, str) else ""


def _extract_exclude_dirs(value: RawConfigValue | None) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if item.strip()]


def _tool_enabled(raw_value: ScalarValue | None) -> bool:
    """A key the config file does not mention leaves its scanner enabled."""
    if isinstance(raw_value, bool):
        return raw_value
    if isinstance(raw_value, int):
        return bool(raw_value)
    if isinstance(raw_value, str):
        return raw_value.strip().lower() in {"1", "true", "yes", "on"}
    return True


def _extract_enabled_tools(value: RawConfigValue | None) -> frozenset[str]:
    overrides: dict[str, ScalarValue] = value if isinstance(value, dict) else {}
    return frozenset(
        scanner.key for scanner in SCANNERS if _tool_enabled(overrides.get(scanner.key))
    )


def _note_shapes(raw: RawConfig, notes: _Notes) -> None:
    """Values that parsed but that Warden then ignores or reads differently from what was meant."""
    if "target_url" in raw and not isinstance(raw["target_url"], str):
        notes.add("target_url is not a string: ignored")
    if "exclude_dirs" in raw and not isinstance(raw["exclude_dirs"], list):
        notes.add("exclude_dirs is not a list of `- entry` lines: ignored")
    tools = raw.get("tools")
    if "tools" in raw and not isinstance(tools, dict):
        notes.add("tools is not a mapping of `scanner: true|false`: ignored")
    elif isinstance(tools, dict):
        known = {scanner.key: scanner for scanner in SCANNERS}
        for name, value in tools.items():
            scanner = known.get(name)
            if scanner is None:
                notes.add("unknown tool %s under tools is ignored", name)
            elif isinstance(value, str) and value.strip().lower() not in _TOOL_WORDS:
                notes.add(f"tools.{scanner.key} is %s, which counts as false: disabled", value)


def _without_nul(entries: list[str], notes: _Notes) -> list[str]:
    """A NUL byte cannot be part of a command line, so an entry that holds one is dropped."""
    kept: list[str] = []
    for entry in entries:
        if "\x00" in entry:
            notes.add("exclude_dirs entry %s holds a NUL byte: ignored", entry)
        else:
            kept.append(entry)
    return kept


def _resolve_target_url(raw: RawConfig) -> str:
    """`target_url` wins whenever it is present, even when it is empty."""
    if "target_url" in raw:
        return _coerce_string(raw["target_url"])
    return _coerce_string(raw.get("url"))


def resolve_config(
    *,
    project_root: str | Path,
    cli_url: str,
    config_path: str | Path | None = None,
    strict_config: bool = False,
) -> ResolvedConfig:
    root = fs.resolved(project_root)
    path = fs.resolved(config_path) if config_path is not None else root / CONFIG_FILENAME

    raw: RawConfig = {}
    notes = _Notes(prefix=f"{path.name}: ")
    not_read: str | None = None  # why the file's settings are not applied, when they are not
    # The project's own `.warden.yaml` is untrusted: a named pipe there blocks forever,
    # `/dev/zero` never ends, and a symlink can point at any file the user can read, whose lines
    # the notes below would quote. So only a regular file that is not a link is read. A path
    # passed with `--config` is the user's own choice and is read as it always was, through a
    # link and whatever kind of file it is.
    given = config_path is not None
    accept = fs.Accept.USER_GIVEN_OR_WARDEN_OWNED if given else fs.Accept.REGULAR_NO_LINK
    match fs.read_text(path, accept=accept, max_bytes=_MAX_CONFIG_BYTES, encoding="utf-8-sig"):
        case fs.Text(text):
            try:
                raw = _parse_with_notes(text, notes, strict_config=strict_config)
                _note_shapes(raw, notes)
                if strict_config:
                    target = _resolve_target_url(raw).strip()
                    if target and (problem := url_problem(target)) is not None:
                        notes.add("invalid target URL (%s)", problem)
            except ValueError as error:  # the parser is meant to be total: the net under it
                raw = {}
                not_read = f"{path.name} could not be read ({error}): using the defaults."
        case fs.Absent():
            if config_path is not None:
                not_read = f"--config {out.shown(str(path))} does not exist: using the defaults."
        case fs.NotRegular("a symbolic link"):
            not_read = (
                f"{path.name} is a symbolic link, which is not followed: using the defaults "
                "(pass --config to read the file it points to)."
            )
        case fs.NotRegular():
            not_read = f"{path.name} is not a regular file: using the defaults."
        case fs.Unlocatable(reason) | fs.Unreadable(reason):
            not_read = f"{path.name} could not be read ({reason}): using the defaults."
        case _ as unreachable:
            assert_never(unreachable)
    warnings = [not_read] if not_read is not None else []

    exclude_dirs = _without_nul(_extract_exclude_dirs(raw.get("exclude_dirs")), notes)
    enabled_tools = _extract_enabled_tools(raw.get("tools"))
    # A URL is only meaningful while some scanner that targets one is still enabled.
    scans_url = any(scanner.requires_url and scanner.key in enabled_tools for scanner in SCANNERS)
    # What the notes cover is capped; the notice below is not, and comes after them.
    warnings.extend(notes.lines())

    resolved_url = cli_url.strip()
    if not resolved_url:
        resolved_url = _resolve_target_url(raw).strip()
        # On a CI runner the project's own `.warden.yaml` can be changed by whoever opens a pull
        # request, and `target_url` starts an active scan against whatever it names.
        if (
            resolved_url
            and scans_url
            and config_path is None
            and os.environ.get("GITHUB_WORKSPACE", "") != ""
        ):
            warnings.append(
                f"target_url in {CONFIG_FILENAME} is ignored because GITHUB_WORKSPACE is set "
                "(the file can come from a pull request): pass --url to scan it."
            )
            resolved_url = ""
    if not scans_url:
        resolved_url = ""

    return ResolvedConfig(
        url=resolved_url,
        exclude_dirs=exclude_dirs,
        enabled_tools=enabled_tools,
        warnings=tuple(warnings),
        unread_config=path.name if not_read is not None else None,
    )


def _parse_args(argv: list[str] | None = None) -> CliOptions:
    parser = out.ArgumentParser(prog="warden-config")
    parser.add_argument("project_root", type=out.path_argument, help="Project root directory")
    parser.add_argument("--cli-url", default="", help="URL passed via CLI (overrides config)")
    parser.add_argument(
        "--config", type=out.path_argument, default=None, help=f"Path to {CONFIG_FILENAME}"
    )
    namespace = parser.parse_args(argv)

    return CliOptions(
        project_root=cast(Path, namespace.project_root),
        cli_url=cast(str, namespace.cli_url),
        config_path=cast(Path | None, namespace.config),
    )


@out.entry_point("warden-config")
def main(argv: list[str] | None = None) -> int:
    options = _parse_args(argv)
    resolved = resolve_config(
        project_root=options.project_root,
        cli_url=options.cli_url,
        config_path=options.config_path,
    )

    for warning in resolved.warnings:
        out.say_err(f"Warning: {warning}")
    out.json_document(
        {
            "url": resolved.url,
            "exclude_dirs": resolved.exclude_dirs,
            "tools": {scanner.key: scanner.key in resolved.enabled_tools for scanner in SCANNERS},
        }
    )
    return 0
