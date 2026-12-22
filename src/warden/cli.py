from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Literal, cast

from . import _fs as fs
from . import _out as out
from . import aggregate, config, tooling
from ._json import ReportInputError
from ._models import DEFAULT_REPORT_BYTES, CliOptions, ResolvedConfig, ScanCounts, ScannerOutcome
from ._scanners import (
    SCANNERS,
    SEMGREP,
    Scanner,
    rewrite_zap_target,
    semgrep_rules_problem,
    url_problem,
)
from ._summary import judge, print_summary

_MAX_TIMEOUT_SECONDS = 4_294_967
"""Windows takes a timeout in milliseconds as an unsigned 32-bit number, so nothing larger works."""

EXIT_INCOMPLETE = 3
"""Strict, the default: no finding failed the build, but a scanner that ran left no usable
report."""

_OPT_OUT = "to accept an incomplete scan, pass --no-strict."


def _parse_args(argv: list[str] | None = None) -> CliOptions:
    parser = out.ArgumentParser(prog="warden", description="Run the Warden security audit.")
    parser.add_argument(
        "-u",
        "--url",
        "-Url",
        "--Url",
        dest="url",
        default="",
        help="Optional DAST target URL",
    )
    parser.add_argument(
        "--project-root",
        type=out.path_argument,
        default=".",
        help="Project root to scan (defaults to the current working directory)",
    )
    parser.add_argument(
        "--config",
        type=out.path_argument,
        default=None,
        help=f"Optional path to {config.CONFIG_FILENAME}",
    )
    parser.add_argument(
        "--strict-config",
        action="store_true",
        help="Reject errors and ambiguity in an explicit --config before scanning",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=True,
        help="Accepted for older pipelines; strict is the default",
    )
    parser.add_argument(
        "--no-strict",
        dest="strict",
        action="store_false",
        help=(
            "Turn strict off: a run in which a scanner left no usable report, or no scanner "
            "ran, can pass instead of exiting 3"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Stop any single scanner that runs longer than this (default: no limit)",
    )
    parser.add_argument(
        "--report-version",
        type=int,
        choices=(1, 2),
        default=1,
        help="Include execution and coverage evidence in version 2",
    )
    parser.add_argument(
        "--output-dir",
        type=out.path_argument,
        help="Create a new private report directory outside the project",
    )
    parser.add_argument(
        "--dast",
        choices=("auto", "disabled", "required"),
        default="auto",
        help="Allow a configured target, forbid active scans, or require one",
    )
    parser.add_argument(
        "--semgrep-rules",
        type=out.path_argument,
        metavar="PATH",
        help="Use a trusted local JSON rule bundle outside the project with Semgrep metrics off",
    )
    parser.add_report_limit(DEFAULT_REPORT_BYTES)
    namespace = parser.parse_args(argv)
    if namespace.strict_config and namespace.config is None:
        parser.error("--strict-config requires --config")
    timeout = cast(float | None, namespace.timeout)
    if timeout is not None and not 0 < timeout <= _MAX_TIMEOUT_SECONDS:  # also rejects nan, inf
        parser.error(f"--timeout must be a number of seconds from 0 up to {_MAX_TIMEOUT_SECONDS}")
    project_root = cast(Path, namespace.project_root)
    try:
        if not fs.is_dir(project_root):
            parser.error(f"--project-root {project_root} is not an existing directory")
    except fs.ProjectIOError as error:
        parser.error(f"--project-root {project_root} cannot be looked up: {error.reason}")
    output_dir = cast(Path | None, namespace.output_dir)
    if output_dir is not None and output_dir.is_relative_to(project_root):
        parser.error("--output-dir must be outside the project")
    return CliOptions(
        project_root=project_root,
        cli_url=cast(str, namespace.url),
        config_path=cast(Path | None, namespace.config),
        timeout=timeout,
        strict=cast(bool, namespace.strict),
        strict_config=cast(bool, namespace.strict_config),
        max_report_bytes=cast(int, namespace.max_report_bytes),
        report_version=cast(int, namespace.report_version),
        output_dir=output_dir,
        semgrep_rules=cast(Path | None, namespace.semgrep_rules),
        dast=cast(Literal["auto", "disabled", "required"], namespace.dast),
    )


def _number(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _unfinished(label: str, counts: Mapping[str, ScanCounts]) -> str | None:
    """How to say that this scanner's rules did not all finish, or `None` if nothing says so."""
    count = counts[label]["unfinished_rules"] if label in counts else 0
    return f"{label} left at least {_number(count, 'rule')} unfinished" if count else None


def _print_unchecked(label: str, counts: ScanCounts, *, usable: bool) -> None:
    """Gaps that do not make the run incomplete: a project may hold no code, or a broken file.

    A scan that failed may have read no file for that reason, so then none is given."""
    if usable and counts["files_scanned"] == 0:
        out.say(
            f"{label} scanned 0 files: it found none that its rules cover "
            "and that are not excluded, ignored or too large."
        )
    if unparsed := counts["files_not_fully_parsed"]:
        out.say(
            f"{label} could not fully parse {_number(unparsed, 'file')}, "
            f"so code in {'it' if unparsed == 1 else 'them'} went unchecked."
        )
    if (given_up := counts["data_flow_timeouts"] or 0) > 0:
        out.say(
            f"{label} gave up on the data flow of a function {_number(given_up, 'time')}, "
            "so rules that follow data may have missed findings there."
        )


def _incomplete(
    outcomes: dict[str, ScannerOutcome],
    collected: aggregate.Collection,
    skipped_for_url: tuple[str, ...],
    unread_config: str | None,
) -> str | None:
    """Report a coverage gap independently of findings and the strict opt-out."""
    if unread_config is not None:
        return (
            f"{unread_config} was not read, so what it asks for (a DAST target_url, say) "
            f"was not scanned and the scan is incomplete; {_OPT_OUT}"
        )
    missing: list[str] = []
    gaps: list[str] = []
    for label, item in outcomes.items():
        unfinished = _unfinished(label, collected.counts)
        if unfinished is not None:
            gaps.append(unfinished)
            usable = item["returncode"] in collected.unfinished_statuses[label]
        else:
            usable = item["accepted"] and item["valid_report"]
        if not usable:
            missing.append(label)
    missing.extend(skipped_for_url)
    if missing:
        gaps.insert(0, f"{', '.join(missing)} did not produce a usable report")
    if gaps:
        return f"{' and '.join(gaps)}, so the scan is incomplete; {_OPT_OUT}"
    if not outcomes:
        return f"no scanner ran, so the scan is incomplete; {_OPT_OUT}"
    return None


def _print_result(result: tooling.ToolRunResult) -> None:
    _print_status(result)
    if result.report_warning is not None:
        out.say(f"   -> Warning: {result.report_warning}")


def _print_status(result: tooling.ToolRunResult) -> None:
    if result.returncode is None and result.warning is not None:
        out.say(f"   -> Warning: {result.warning}")
        return
    if result.succeeded:
        out.say("   -> Done.")
        return
    if result.warning is not None:
        out.say(f"   -> Warning: {result.warning}")
        return
    out.say(f"   -> Warning: {result.scanner.label} exited with status {result.returncode}.")


def _announce_loopback_rewrite(url: str) -> None:
    """A URL-targeting scanner runs in a container, where localhost is not the host."""
    if rewrite_zap_target(url) != url:
        out.say(
            "      (Detected localhost: switching to "
            "'host.docker.internal' for Docker compatibility)"
        )


def _url_scanners(resolved: ResolvedConfig) -> tuple[str, ...]:
    """The enabled scanners that target the DAST URL rather than the project's files."""
    return tuple(
        scanner.label
        for scanner in SCANNERS
        if scanner.requires_url and scanner.key in resolved.enabled_tools
    )


def _skip_reason(scanner: Scanner, *, enabled: bool, url: str) -> str | None:
    """Why this scanner will not run, or `None` if it will."""
    if scanner.requires_url and not (enabled and url):
        return "no URL provided or disabled"
    if not scanner.requires_url and not enabled:
        return f"disabled in {config.CONFIG_FILENAME}"
    return None


def _run_enabled_tools(
    options: CliOptions,
    report_dir: Path,
    resolved: ResolvedConfig,
    runner: tooling.CommandRunner,
) -> list[tooling.ToolRunResult]:
    """Keep process outcomes until the corresponding reports have been parsed."""
    total = len(SCANNERS)
    attempted: list[tooling.ToolRunResult] = []

    out.say()
    for step, scanner in enumerate(SCANNERS, start=1):
        stage = f"[{step}/{total}]"
        enabled = scanner.key in resolved.enabled_tools
        reason = _skip_reason(scanner, enabled=enabled, url=resolved.url)
        if reason is not None:
            out.say(f"{stage} Skipping {scanner.label} ({reason}).")
            continue

        out.say(f"{stage} Running {scanner.label}...")
        if scanner.requires_url:
            _announce_loopback_rewrite(resolved.url)
        request = tooling.scan_request(
            scanner,
            project_root=options.project_root,
            report_dir=report_dir,
            exclude_dirs=resolved.exclude_dirs,
            url=resolved.url,
            semgrep_rules=options.semgrep_rules,
        )
        result = tooling.run_scanner(
            scanner,
            request,
            runner,
            timeout=options.timeout,
            max_report_bytes=options.max_report_bytes,
        )
        _print_result(result)
        attempted.append(result)
    return attempted


def run_audit(options: CliOptions, *, runner: tooling.CommandRunner) -> int:
    resolved = config.resolve_config(
        project_root=options.project_root,
        cli_url=options.cli_url,
        config_path=options.config_path,
        strict_config=options.strict_config,
    )
    if options.strict_config and resolved.warnings:
        for warning in resolved.warnings:
            out.say_err(f"Warning: {warning}")
        return out.error("warden", "--strict-config rejected the policy before scanning")
    if options.semgrep_rules is not None:
        if SEMGREP.key not in resolved.enabled_tools:
            return out.error("warden", "--semgrep-rules requires Semgrep to be enabled")
        problem = semgrep_rules_problem(options.semgrep_rules, options.project_root)
        if problem is not None:
            return out.error("warden", f"--semgrep-rules: {problem}")
    destination = options.output_dir if options.output_dir is not None else options.project_root
    output = fs.owned_file(destination / "security_audit.json")
    output_file = output.path
    try:
        if options.output_dir is None:
            report_dir = tooling.prepare_report_dir(destination)
        else:
            fs.fresh_dir(destination)
            report_dir = fs.owned_dir(destination / ".security_reports")
        # A symlink or named pipe the project put at the name goes now, before any scanner runs.
        output.make_way()
    except fs.ProjectIOError as error:
        return out.error("warden", f"cannot prepare the report paths: {error}")

    out.say("STARTING SECURITY AUDIT")
    out.say(f"   Target: {options.project_root}")
    for warning in resolved.warnings:
        out.say(f"Warning: {warning}")
    skipped_for_url: tuple[str, ...] = ()
    if options.dast == "required" and not resolved.url:
        skipped_for_url = tuple(scanner.label for scanner in SCANNERS if scanner.requires_url)
        out.say("Warning: DAST is required but no target is enabled.")
    elif options.dast == "disabled" and resolved.url:
        skipped_for_url = _url_scanners(resolved)
        out.say("Warning: a target was requested but DAST is disabled.")
        resolved = replace(resolved, url="")
    elif resolved.url and (problem := url_problem(resolved.url)) is not None:
        skipped_for_url = _url_scanners(resolved)
        out.say(
            f"Warning: the DAST URL is not usable ({problem}): "
            f"skipping {', '.join(skipped_for_url)}."
        )
        resolved = replace(resolved, url="")

    attempted = _run_enabled_tools(options, report_dir, resolved, runner)

    out.say()
    out.say("[*] Generating Final Report...")
    try:
        timed_out = frozenset(run.scanner.label for run in attempted if run.timed_out)
        collected = aggregate.collect(
            report_dir, max_report_bytes=options.max_report_bytes, timed_out=timed_out
        )
        verdict = judge(collected.findings)
        outcomes: dict[str, ScannerOutcome] = {
            run.scanner.label: {
                "returncode": run.returncode,
                "accepted": run.succeeded,
                "valid_report": run.scanner.label in collected.valid_reports,
            }
            for run in attempted
        }
        for label in timed_out:
            outcomes[label]["timed_out"] = True
        for label, counts in collected.counts.items():
            if (outcome := outcomes.get(label)) is not None:
                usable = outcome["accepted"] and outcome["valid_report"]
                _print_unchecked(label, counts, usable=usable)
                outcome["counts"] = counts
        for scanner in SCANNERS:
            if (unfinished := _unfinished(scanner.label, collected.counts)) is not None:
                out.say(
                    f"Warning: {unfinished}, so it may have missed findings. "
                    f"Split or exclude the files that {scanner.report_file} lists under `errors`."
                )
            if (
                scanner.label in collected.report["summary"]["tools_run"]
                and scanner.label not in collected.valid_reports
                and not collected.unfinished_statuses[scanner.label]
            ):
                out.say(f"Warning: {scanner.label} reported errors or malformed records.")
        gap = _incomplete(outcomes, collected, skipped_for_url, resolved.unread_config)
        incomplete = gap if options.strict else None
        status = 1 if verdict.failed else EXIT_INCOMPLETE if incomplete is not None else 0
        if options.report_version == 2:
            collected.report["schema_version"] = 2
            collected.report["coverage"] = {
                "complete": gap is None,
                "strict": options.strict,
                "exit_code": status,
                "unread_config": resolved.unread_config is not None,
                "refused_targets": list(skipped_for_url),
                "disabled": [
                    scanner.label
                    for scanner in SCANNERS
                    if scanner.key not in resolved.enabled_tools
                ],
                "outcomes": outcomes,
            }
        aggregate.write_report(output, collected.report)
    except fs.ProjectIOError as error:
        return out.error("warden", f"cannot read the reports or write {output_file.name}: {error}")
    except ReportInputError as error:
        return out.error("warden", f"{error}, {aggregate.FAILS_CLOSED}")
    print_summary(verdict=verdict, output_file=output_file, incomplete=incomplete is not None)
    if incomplete is not None:
        out.say()
        out.say(f"STRICT: {incomplete}")
    out.say()
    if verdict.failed:
        out.say("AUDIT FAILED!")
    elif incomplete is not None:
        out.say("AUDIT INCOMPLETE!")
    else:
        out.say("AUDIT COMPLETE!")
    out.say(f"Report saved to: {output_file}")
    return status


@out.entry_point("warden")
def main(
    argv: list[str] | None = None,
    *,
    runner: tooling.CommandRunner = tooling.run_subprocess,
) -> int:
    return run_audit(_parse_args(argv), runner=runner)
