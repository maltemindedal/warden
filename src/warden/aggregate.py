from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import cast

from . import _fs as fs
from . import _out as out
from ._json import ReportInputError, load_json, write_json
from ._models import (
    DEFAULT_REPORT_BYTES,
    AggregateCliOptions,
    AggregateReportDict,
    Finding,
    FindingDict,
    ScanCounts,
)
from ._parsers import severity_rank
from ._scanners import SCANNERS
from ._summary import judge, print_summary


def finding_to_dict(finding: Finding) -> FindingDict:
    entry: FindingDict = {
        "tool": finding.tool,
        "severity": finding.severity,
        "file": finding.file,
        "description": finding.description,
    }
    if finding.line is not None:
        entry["line"] = finding.line
    if finding.fix is not None:
        entry["fix"] = finding.fix
    if finding.rule_id is not None:
        entry["rule_id"] = finding.rule_id
    if finding.snippet is not None:
        entry["snippet"] = finding.snippet
    if finding.solution is not None:
        entry["solution"] = finding.solution
    return entry


FAILS_CLOSED = "so the audit fails rather than pass without the findings it may hold."


@dataclass(frozen=True, slots=True)
class Collection:
    findings: list[Finding]
    report: AggregateReportDict
    valid_reports: frozenset[str]
    counts: dict[str, ScanCounts]
    unfinished_statuses: dict[str, frozenset[int]]


def collect(
    report_dir: Path,
    *,
    max_report_bytes: int = DEFAULT_REPORT_BYTES,
    timed_out: frozenset[str] = frozenset(),
) -> Collection:
    """Parse and validate one report at a time, retaining findings even on incomplete scans."""
    tools_run: list[str] = []
    valid: set[str] = set()
    counts: dict[str, ScanCounts] = {}
    unfinished_statuses: dict[str, frozenset[int]] = {}
    findings: list[Finding] = []
    for scanner in SCANNERS:
        # A worker may write again after cleanup. A timed-out attempt has no finished report.
        if scanner.label in timed_out:
            continue
        loaded = load_json(report_dir / scanner.report_file, max_bytes=max_report_bytes)
        if loaded.error is not None:
            out.say(f"Warning: Could not parse {scanner.report_file}: {loaded.error}")
        elif scanner.reads_report(loaded.data):
            tools_run.append(scanner.label)
        elif loaded.found:
            shape = "array" if scanner.report_is_array else "object"
            out.say(
                f"Warning: {scanner.report_file} is not the JSON {shape} {scanner.label} writes, "
                f"so {scanner.label} is left out of tools_run."
            )
        if scanner.valid_report(loaded.data):
            valid.add(scanner.label)
        if (counted := scanner.counts(loaded.data)) is not None:
            counts[scanner.label] = counted
        unfinished_statuses[scanner.label] = scanner.unfinished_statuses(loaded.data)
        findings.extend(scanner.parse(loaded.data))
        del loaded  # release the raw document before decoding the next one
    findings.sort(key=lambda finding: severity_rank(finding.severity))
    report: AggregateReportDict = {
        "summary": {
            "total_issues": len(findings),
            "tools_run": tools_run,
        },
        "findings": [finding_to_dict(finding) for finding in findings],
    }
    return Collection(findings, report, frozenset(valid), counts, unfinished_statuses)


def build_report(
    report_dir: str | Path, *, max_report_bytes: int = DEFAULT_REPORT_BYTES
) -> tuple[list[Finding], AggregateReportDict]:
    result = collect(Path(report_dir), max_report_bytes=max_report_bytes)
    return result.findings, result.report


def write_report(output_file: fs.WritableFile, report: AggregateReportDict) -> None:
    write_json(output_file, report)
    out.say(f"Generated {output_file.path} with {len(report['findings'])} issues.")


def _parse_args(argv: list[str] | None = None) -> AggregateCliOptions:
    parser = out.ArgumentParser(
        prog="warden-aggregate",
        description=(
            "Aggregate security scanner reports (Trivy, Semgrep, Gitleaks, ZAP) "
            "into a single JSON file."
        ),
    )
    parser.add_argument(
        "report_dir",
        type=out.path_argument,
        help="Directory containing tool JSON outputs (for example: trivy.json, semgrep.json)",
    )
    parser.add_argument(
        "output_file", type=out.path_argument, help="Path to write the aggregated JSON report"
    )
    parser.add_report_limit(DEFAULT_REPORT_BYTES)
    namespace = parser.parse_args(argv)
    report_dir = cast(Path, namespace.report_dir)
    try:
        if not fs.is_dir(report_dir):
            # A missing directory is not "no reports": a typo would otherwise print PASS.
            parser.error(f"report_dir {report_dir} is not an existing directory")
    except fs.ProjectIOError as error:
        parser.error(f"report_dir {report_dir} cannot be looked up: {error.reason}")
    return AggregateCliOptions(
        report_dir=report_dir,
        output_file=cast(Path, namespace.output_file),
        max_report_bytes=cast(int, namespace.max_report_bytes),
    )


@out.entry_point("warden-aggregate")
def main(argv: list[str] | None = None) -> int:
    options = _parse_args(argv)
    out.say(f"--- Aggregating Reports from {options.report_dir} ---")
    try:
        findings, report = build_report(
            options.report_dir, max_report_bytes=options.max_report_bytes
        )
        verdict = judge(findings)
        write_report(fs.as_given(options.output_file), report)
    except ReportInputError as error:
        return out.error("warden-aggregate", f"{error}, {FAILS_CLOSED}")
    print_summary(verdict=verdict, output_file=options.output_file)
    return 1 if verdict.failed else 0
