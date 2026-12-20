from __future__ import annotations

import io
import json
import math
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import assert_never, cast

from . import _fs as fs
from ._models import DEFAULT_REPORT_BYTES


@dataclass(slots=True, frozen=True)
class LoadedJson:
    """What reading a JSON file produced: its data, or why it could not be read."""

    data: object | None = None
    error: str | None = None
    found: bool = False
    """Whether the file was there: an absent file and one holding `null` both have no data."""


class ReportInputError(Exception):
    """Report input that must stop aggregation. Name the report without its parent path."""


class JsonLimitError(ReportInputError):
    """A report over the byte limit or beyond the Python JSON parser limits.

    `json.loads` gives up on nesting past the interpreter's recursion limit (around 1,000 levels on
    Python 3.11, around 10,000 from 3.12) and on an integer of more than 4,300 digits. A report it
    gives up on may hold findings, so this is raised rather than returned: a caller that does not
    expect it stops the audit, which fails closed, instead of passing without those findings.
    """


class _AmbiguousJson(ValueError):
    """The default decoder would drop a field or produce a non-finite float."""


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise _AmbiguousJson("a duplicate JSON key")
    return fields


def _finite_number(token: str) -> float:
    number = float(token)
    if not math.isfinite(number):
        raise _AmbiguousJson("a non-finite JSON number")
    return number


def decode_json(text: str) -> object:
    """Check both reports and rule bundles before any fields can be silently replaced."""
    return cast(
        object,
        json.loads(
            text,
            object_pairs_hook=_unique_fields,
            parse_constant=_finite_number,
            parse_float=_finite_number,
        ),
    )


def as_mapping(value: object) -> Mapping[str, object] | None:
    if isinstance(value, Mapping):
        return cast(Mapping[str, object], value)
    return None


def iter_list_items(value: object) -> Iterator[object]:
    if isinstance(value, list):
        yield from cast(list[object], value)


def iter_mappings(value: object) -> Iterator[Mapping[str, object]]:
    for item in iter_list_items(value):
        narrowed = as_mapping(item)
        if narrowed is not None:
            yield narrowed


def get_string(mapping: Mapping[str, object], key: str) -> str | None:
    value = mapping.get(key)
    return value if isinstance(value, str) and value.strip() else None


def get_int(mapping: Mapping[str, object], key: str) -> int | None:
    value = mapping.get(key)
    # A bool is an int, but JSON `true` is not a number worth reporting.
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().isdecimal():
        try:
            return int(value.strip())
        except ValueError:  # more digits than int() will convert
            return None
    return None


def write_json(target: fs.WritableFile, data: object) -> None:
    """Write `data` as indented JSON, with non-ASCII text left readable rather than escaped.

    A lone surrogate, which a report can hold as a `\\udcff` escape, has no UTF-8 encoding.
    `WritableFile.write` writes it back as the same escape, which reads back as the same string:
    `json.dumps` only puts one inside a string, where that escape is valid JSON.
    """
    target.write(json.dumps(data, indent=2, ensure_ascii=False))


def rewrite_report(path: Path, data: object, *, max_bytes: int) -> bool:
    """Only replace the original if the complete indented JSON will fit on the next read."""
    encoder = json.JSONEncoder(indent=2, ensure_ascii=False)
    buffer = io.StringIO()
    remaining = max_bytes
    for part in encoder.iterencode(data):
        remaining -= len(part.encode("utf-8", errors="backslashreplace"))
        if remaining < 0:
            return False
        buffer.write(part)
    fs.owned_file(path).write(buffer.getvalue())
    return True


def load_json(path: str | Path, *, max_bytes: int = DEFAULT_REPORT_BYTES) -> LoadedJson:
    """A file that is absent is not an error; one that is present but unreadable is.

    Reports over the byte or parser limits raise `JsonLimitError`. Ambiguous JSON and nonregular
    inputs raise `ReportInputError` and failed lookups raise `fs.ProjectIOError`.
    """
    file_path = Path(path)
    match fs.read_text(
        file_path, accept=fs.Accept.REGULAR_NO_LINK, max_bytes=max_bytes, encoding="utf-8"
    ):
        case fs.Absent():
            return LoadedJson()
        case fs.Unlocatable(reason):
            raise fs.ProjectIOError(file_path, reason)
        case fs.NotRegular(kind):
            raise ReportInputError(f"{file_path.name} must be a regular report, found {kind}")
        case fs.Unreadable(reason, over_limit=True):
            raise JsonLimitError(f"{file_path.name} is {reason}")
        case fs.Unreadable(reason):
            # The caller names the report file, and `reason` never repeats its path, which the
            # project controls.
            return LoadedJson(error=reason, found=True)
        case fs.Text(text):
            try:
                return LoadedJson(data=decode_json(text), found=True)
            except _AmbiguousJson as error:
                raise ReportInputError(f"{file_path.name} contains {error}") from None
            except json.JSONDecodeError as error:
                return LoadedJson(error=str(error), found=True)
            except (RecursionError, ValueError) as error:
                # A decode error is a `ValueError` too, so what is left is the integer limit.
                raise JsonLimitError(
                    f"{file_path.name} is more JSON than Python can parse ({error})"
                ) from None
        case _ as unreachable:
            assert_never(unreachable)
