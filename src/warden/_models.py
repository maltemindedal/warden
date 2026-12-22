from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, NotRequired, TypedDict, cast, get_args

DEFAULT_REPORT_BYTES: Final = 64 * 1024 * 1024

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]

# Derived from the Literal rather than repeated, so the two cannot drift apart.
SEVERITIES: Final[tuple[Severity, ...]] = cast("tuple[Severity, ...]", get_args(Severity))
DEFAULT_FAIL_ON_SEVERITIES: Final[tuple[Severity, ...]] = ("CRITICAL", "HIGH")


class BaseFindingDict(TypedDict):
    tool: str
    severity: Severity
    file: str
    description: str


class FindingDict(BaseFindingDict, total=False):
    line: int
    fix: str
    rule_id: str
    snippet: str
    solution: str


class ReportSummaryDict(TypedDict):
    total_issues: int
    tools_run: list[str]


class ScanCounts(TypedDict):
    """What a scanner's own report says about how much it checked."""

    files_scanned: int | None
    """`None` when the report does not say, which is not the same as zero."""
    files_not_fully_parsed: int
    unfinished_rules: int
    """How many times the report says a rule stopped early. It can be fewer than the rules that
    did: Semgrep skips a file's remaining rules after three timeouts and names none of them."""
    data_flow_timeouts: int | None
    """How many times Semgrep gave up following data through a function, or `None` when the report
    does not say. Ordinary code has these, so they are counted and do not fail a scan."""


class ScannerOutcome(TypedDict):
    returncode: int | None
    accepted: bool
    valid_report: bool
    timed_out: NotRequired[Literal[True]]
    counts: NotRequired[ScanCounts]


class Coverage(TypedDict):
    complete: bool
    strict: bool
    exit_code: int
    unread_config: bool
    refused_targets: list[str]
    disabled: list[str]
    outcomes: dict[str, ScannerOutcome]


class AggregateReportDict(TypedDict):
    schema_version: NotRequired[Literal[2]]
    coverage: NotRequired[Coverage]
    summary: ReportSummaryDict
    findings: list[FindingDict]


SummaryCounts = dict[Severity, int]
SummaryBreakdown = dict[Severity, dict[str, int]]


@dataclass(slots=True, frozen=True)
class Finding:
    tool: str
    severity: Severity
    file: str
    description: str
    line: int | None = None
    fix: str | None = None
    rule_id: str | None = None
    snippet: str | None = None
    solution: str | None = None


@dataclass(slots=True, frozen=True)
class ResolvedConfig:
    url: str
    exclude_dirs: list[str]
    enabled_tools: frozenset[str]
    """The scanner keys left enabled after `.warden.yaml` has been applied."""
    warnings: tuple[str, ...] = ()
    """Things worth telling the user about how the configuration was resolved."""
    unread_config: str | None = None
    """The config file's name when it is there, or was named with `--config`, and was not read:
    whatever it sets, a `target_url` among it, is not in this value. `None` when the file was
    read, or when the project has none."""


@dataclass(slots=True, frozen=True)
class CliOptions:
    project_root: Path
    cli_url: str
    config_path: Path | None = None
    timeout: float | None = None
    strict: bool = True
    strict_config: bool = False
    report_version: int = 1
    output_dir: Path | None = None
    dast: Literal["auto", "disabled", "required"] = "auto"
    semgrep_rules: Path | None = None
    max_report_bytes: int = DEFAULT_REPORT_BYTES


@dataclass(slots=True, frozen=True)
class AggregateCliOptions:
    report_dir: Path
    output_file: Path
    max_report_bytes: int = DEFAULT_REPORT_BYTES


@dataclass(slots=True, frozen=True)
class CommandResult:
    returncode: int | None
    warning: str | None = None
    timed_out: bool = False
