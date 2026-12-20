from __future__ import annotations

import errno
import json
import os
import shutil
from pathlib import Path

import pytest
from pytest import CaptureFixture

from warden._fs import ProjectIOError
from warden._json import JsonLimitError, get_int, load_json
from warden._models import Finding, Severity
from warden._parsers import normalize_severity, parse_zap
from warden._scanners import SCANNERS
from warden._summary import judge, print_summary
from warden.aggregate import build_report, main

FIXTURE_DIR = Path(__file__).parent / "fixtures"
TOO_DEEP = "[" * 100_000 + "]" * 100_000
"""Nested past the recursion limit of every Python Warden supports (about 10,000 from 3.12)."""
TOO_LONG = "9" * 5_000
"""An integer past the 4,300 digits `json.loads` will convert."""


def _copy_fixture(name: str, destination: Path) -> None:
    shutil.copyfile(FIXTURE_DIR / name, destination / name)


def _findings(*severities: Severity) -> list[Finding]:
    return [
        Finding(tool="Trivy", severity=severity, file="app.py", description="issue")
        for severity in severities
    ]


def test_normalize_severity_maps_tool_specific_values() -> None:
    assert normalize_severity("crit") == "CRITICAL"
    assert normalize_severity("warning") == "MEDIUM"
    assert normalize_severity(None) == "UNKNOWN"


def test_get_int_accepts_a_numeric_string_and_rejects_anything_else() -> None:
    assert get_int({"riskcode": "3"}, "riskcode") == 3
    assert get_int({"riskcode": "high"}, "riskcode") is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (5, 5),
        ("  42 ", 42),
        ("\u0663", 3),  # Arabic-Indic digit three: int() has always accepted it
        ("\u00b2", None),  # superscript two: isdigit() is true but int() raises
        ("\u2460", None),  # circled one, likewise
        pytest.param("9" * 5000, None, id="over-4300-digits"),  # int() refuses that many
        (True, None),  # JSON `true` is not a line number
        (False, None),
        (None, None),
        ("-3", None),
    ],
)
def test_get_int_takes_only_what_int_can_read_and_never_raises(
    value: object, expected: int | None
) -> None:
    assert get_int({"line": value}, "line") == expected


def test_load_json_returns_the_parsed_document_when_the_file_is_valid(tmp_path: Path) -> None:
    report = tmp_path / "trivy.json"
    report.write_text('{"Results": []}', encoding="utf-8")

    loaded = load_json(report)

    assert loaded.data == {"Results": []}
    assert loaded.error is None
    assert loaded.found


def test_load_json_reports_a_parse_failure_as_a_value(tmp_path: Path) -> None:
    report = tmp_path / "trivy.json"
    report.write_text('{"Results": [', encoding="utf-8")

    loaded = load_json(report)

    assert loaded.data is None
    assert loaded.error is not None
    assert loaded.error != ""
    assert loaded.found


def test_load_json_treats_a_missing_file_as_neither_data_nor_error(tmp_path: Path) -> None:
    loaded = load_json(tmp_path / "trivy.json")

    assert loaded.data is None
    assert loaded.error is None
    assert not loaded.found


def test_load_json_tells_a_report_holding_null_from_an_absent_one(tmp_path: Path) -> None:
    """Both have no data, and only the absent one is a scanner that wrote nothing."""
    report = tmp_path / "zap.json"
    report.write_text("null", encoding="utf-8")

    loaded = load_json(report)

    assert (loaded.data, loaded.error, loaded.found) == (None, None, True)


@pytest.mark.parametrize(
    "text", [TOO_DEEP, '{"line": ' + TOO_LONG + "}"], ids=["too-deep", "too-long"]
)
def test_load_json_raises_on_json_more_than_python_can_parse(tmp_path: Path, text: str) -> None:
    """Such a report may hold findings, so it cannot be returned as a warning to read past."""
    report = tmp_path / "semgrep.json"
    report.write_text(text, encoding="utf-8")

    with pytest.raises(JsonLimitError, match="semgrep.json is more JSON than Python can parse"):
        load_json(report)


def test_load_json_raises_on_a_report_it_cannot_look_up(tmp_path: Path) -> None:
    """A lookup that fails says nothing about whether the report is there, and it may hold
    findings: reading it as absent would let the audit pass without them (2825ae7 kept the
    crash for that reason). It raises the one error the entry points turn into exit 1."""
    with pytest.raises(ProjectIOError) as raised:
        load_json(tmp_path / ("a" * 300))

    assert raised.value.reason != ""


def test_build_report_reads_all_supported_tools(tmp_path: Path) -> None:
    for scanner in SCANNERS:
        _copy_fixture(scanner.report_file, tmp_path)

    findings, report = build_report(tmp_path)

    assert len(findings) == 4
    assert report["summary"]["tools_run"] == [scanner.label for scanner in SCANNERS]
    assert findings[0].severity == "CRITICAL"
    assert report["findings"][0]["tool"] == "Gitleaks"


def test_build_report_keeps_going_when_one_report_cannot_be_parsed(tmp_path: Path) -> None:
    _copy_fixture("gitleaks.json", tmp_path)
    (tmp_path / "trivy.json").write_text('{"Results": [', encoding="utf-8")

    findings, report = build_report(tmp_path)

    assert report["summary"]["tools_run"] == ["Gitleaks"]
    assert [finding.tool for finding in findings] == ["Gitleaks"]


def test_build_report_warns_about_a_report_it_could_not_parse(
    tmp_path: Path,
    capsys: CaptureFixture[str],
) -> None:
    (tmp_path / "trivy.json").write_text('{"Results": [', encoding="utf-8")

    build_report(tmp_path)

    assert "Warning: Could not parse trivy.json:" in capsys.readouterr().out


def test_a_report_that_cannot_be_read_is_named_by_its_file_name_and_not_its_path(
    tmp_path: Path,
    capsys: CaptureFixture[str],
) -> None:
    """The warning used to end in `str(OSError)`, which repeats the whole report path: text the
    project controls, after a file name that already says which report it is."""
    (tmp_path / "trivy.json").write_bytes(b"\xff")

    build_report(tmp_path)

    output = capsys.readouterr().out
    assert output.startswith("Warning: Could not parse trivy.json: ")
    assert str(tmp_path) not in output
    assert "Errno" not in output


@pytest.mark.parametrize(
    ("report_file", "text", "shape", "label"),
    [
        ("trivy.json", "[]", "object", "Trivy"),
        ("semgrep.json", '"results"', "object", "Semgrep"),
        ("gitleaks.json", "{}", "array", "Gitleaks"),
        ("zap.json", "null", "object", "ZAP"),
    ],
)
def test_a_report_that_is_not_the_shape_its_scanner_writes_is_left_out_of_tools_run(
    tmp_path: Path,
    capsys: CaptureFixture[str],
    report_file: str,
    text: str,
    shape: str,
    label: str,
) -> None:
    """`tools_run` once listed any report that parsed as JSON, so a Trivy `[]` read as Trivy
    having run while `--strict` held it against the run and no finding could come from it."""
    (tmp_path / report_file).write_text(text, encoding="utf-8")

    findings, report = build_report(tmp_path)

    assert report["summary"]["tools_run"] == []
    assert findings == []
    assert (
        f"Warning: {report_file} is not the JSON {shape} {label} writes, "
        f"so {label} is left out of tools_run."
    ) in capsys.readouterr().out


@pytest.mark.parametrize("value", [TOO_DEEP, TOO_LONG], ids=["too-deep", "too-long"])
def test_a_report_more_than_python_can_parse_fails_the_audit_without_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str], value: str
) -> None:
    """`json.loads` raised out of `warden-aggregate`, which fails closed but is a traceback. Read
    as a warning instead, the report's findings were dropped and the audit passed: a secret beside
    a field nested too deep went unreported. It is neither now: the audit fails, saying why."""
    leak = '[{"RuleID": "aws-key", "File": "src/key.py", "StartLine": 1, "Extra": ' + value + "}]"
    (tmp_path / "gitleaks.json").write_text(leak, encoding="utf-8")
    output = tmp_path / "out" / "security_audit.json"

    exit_code = main([str(tmp_path), str(output)])

    assert exit_code == 1
    assert not output.exists()
    assert "warden-aggregate: error: gitleaks.json is more JSON than Python can parse" in (
        capsys.readouterr().err
    )


def test_a_report_that_is_absent_is_not_warned_about(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A disabled scanner writes no report, and that is not worth a warning."""
    _, report = build_report(tmp_path)

    assert report["summary"]["tools_run"] == []
    assert "Warning" not in capsys.readouterr().out


def test_a_finding_whose_file_holds_a_lone_surrogate_is_written_to_the_report(
    tmp_path: Path,
) -> None:
    """`warden-aggregate` raised writing such a finding and left `security_audit.json` empty."""
    (tmp_path / "semgrep.json").write_text(
        r'{"results": [{"check_id": "r", "path": "bad\udcff.py", "start": {"line": 1}, '
        r'"extra": {"severity": "ERROR", "message": "m"}}]}',
        encoding="utf-8",
    )
    output = tmp_path / "security_audit.json"

    exit_code = main([str(tmp_path), str(output)])

    report = json.loads(output.read_text(encoding="utf-8"))
    assert exit_code == 1
    assert [finding["file"] for finding in report["findings"]] == ["bad\udcff.py"]


def test_parse_zap_reports_unknown_file_without_an_instance_uri() -> None:
    findings = parse_zap(
        {"site": [{"alerts": [{"riskcode": "3", "alert": "No instances"}]}]}, "ZAP"
    )

    assert len(findings) == 1
    assert findings[0].file == "Unknown"


def test_judge_groups_breakdown_by_category(tmp_path: Path) -> None:
    _copy_fixture("trivy.json", tmp_path)
    _copy_fixture("gitleaks.json", tmp_path)

    findings, _ = build_report(tmp_path)
    verdict = judge(findings)

    assert verdict.counts["CRITICAL"] == 1
    assert verdict.counts["HIGH"] == 1
    assert verdict.breakdown["CRITICAL"] == {"Secrets": 1}
    assert verdict.breakdown["HIGH"] == {"Deps": 1}


def test_judge_fails_on_a_critical_finding() -> None:
    verdict = judge(_findings("CRITICAL"))

    assert verdict.failed
    assert verdict.triggered_by == ("CRITICAL",)


def test_judge_fails_on_a_high_finding() -> None:
    verdict = judge(_findings("HIGH"))

    assert verdict.failed
    assert verdict.triggered_by == ("HIGH",)


def test_judge_passes_when_nothing_reaches_the_threshold() -> None:
    verdict = judge(_findings("MEDIUM", "LOW", "INFO", "UNKNOWN"))

    assert not verdict.failed
    assert verdict.triggered_by == ()
    assert verdict.counts["MEDIUM"] == 1


def test_judge_passes_when_there_are_no_findings() -> None:
    verdict = judge([])

    assert not verdict.failed
    assert verdict.triggered_by == ()
    assert verdict.counts["CRITICAL"] == 0


def test_judge_reports_every_severity_that_triggered_the_failure() -> None:
    verdict = judge(_findings("CRITICAL", "HIGH", "MEDIUM"))

    assert verdict.triggered_by == ("CRITICAL", "HIGH")


def test_print_summary_renders_a_table_for_a_failing_verdict(
    capsys: CaptureFixture[str],
) -> None:
    print_summary(verdict=judge(_findings("CRITICAL")), output_file="security_audit.json")

    output = capsys.readouterr().out
    assert "SCAN COMPLETE" in output
    assert "Critical" in output
    assert "FAIL: High/Critical issues found. See security_audit.json" in output


@pytest.mark.parametrize(
    "output_file",
    [
        "proj[/red]x/a.json",
        "proj[bold]x/a.json",
        "x:warning:y/a.json",
        "C:\\Users\\me\\[2024] Proj\\a.json",
        "C:\\proj\\",
    ],
)
def test_print_summary_shows_a_path_literally_even_if_it_looks_like_rich_markup(
    capsys: CaptureFixture[str], output_file: str
) -> None:
    """A project directory name must not be able to crash or rewrite the status line."""
    print_summary(verdict=judge(_findings("CRITICAL")), output_file=output_file)

    assert capsys.readouterr().out.splitlines()[-1].endswith(f"See {output_file}")


def test_print_summary_says_incomplete_instead_of_pass_but_never_instead_of_fail(
    capsys: CaptureFixture[str],
) -> None:
    """Findings win: an incomplete run with a Critical finding is still `FAIL`."""
    print_summary(verdict=judge([]), output_file="a.json", incomplete=True)
    clean = capsys.readouterr().out.splitlines()[-1]
    print_summary(verdict=judge(_findings("CRITICAL")), output_file="a.json", incomplete=True)
    failing = capsys.readouterr().out.splitlines()[-1]

    assert clean == (
        "INCOMPLETE: No High/Critical issues found in the reports that were read. See a.json"
    )
    assert failing == "FAIL: High/Critical issues found. See a.json"


def test_aggregate_main_exits_non_zero_when_a_critical_finding_is_present(tmp_path: Path) -> None:
    _copy_fixture("gitleaks.json", tmp_path)
    output_file = tmp_path / "security_audit.json"

    exit_code = main([str(tmp_path), str(output_file)])

    assert exit_code == 1
    report = json.loads(output_file.read_text(encoding="utf-8"))
    assert report["summary"]["total_issues"] == 1


def test_aggregate_main_exits_zero_when_no_reports_are_present(tmp_path: Path) -> None:
    exit_code = main([str(tmp_path), str(tmp_path / "security_audit.json")])

    assert exit_code == 0


def test_an_output_path_that_cannot_be_written_is_an_error_line_not_a_traceback(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """`warden-aggregate <dir> <a directory>` ended in an IsADirectoryError traceback: `warden`
    caught the same failure and this entry point did not."""
    _copy_fixture("gitleaks.json", tmp_path)
    output = tmp_path / "out"
    output.mkdir()

    exit_code = main([str(tmp_path), str(output)])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err.startswith(f"warden-aggregate: error: {output}: ")
    assert "Traceback" not in captured.err
    assert "SCAN COMPLETE" not in captured.out
    assert list(output.iterdir()) == []


def test_a_report_dir_that_does_not_exist_is_a_usage_error_not_a_pass(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """A mistyped path used to print `PASS`, exit 0, and write an empty report."""
    output_file = tmp_path / "security_audit.json"

    with pytest.raises(SystemExit) as exit_info:
        main([str(tmp_path / "typo"), str(output_file)])

    assert exit_info.value.code == 2
    assert not output_file.exists()
    assert "is not an existing directory" in capsys.readouterr().err


def test_a_report_dir_that_cannot_be_looked_up_is_not_called_missing(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """The same answer `warden --project-root` gives: a failed lookup is not "no directory"."""
    output_file = tmp_path / "security_audit.json"

    with pytest.raises(SystemExit) as exit_info:
        main([str(tmp_path / ("a" * 300)), str(output_file)])

    error = capsys.readouterr().err
    assert exit_info.value.code == 2
    assert not output_file.exists()
    assert f"cannot be looked up: {os.strerror(errno.ENAMETOOLONG)}" in error


def test_a_directory_at_a_report_name_fails_without_exposing_the_parent_path(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """Refusing nonregular files must preserve the filename-only diagnostic."""
    (tmp_path / "trivy.json").mkdir()
    target = tmp_path / "out.json"

    assert main([str(tmp_path), str(target)]) == 1
    captured = capsys.readouterr()
    assert "trivy.json" in captured.err and "a directory" in captured.err
    assert str(tmp_path) not in captured.err
    assert "PASS" not in captured.out
    assert not target.exists()


def test_the_report_budget_counts_bytes_and_accepts_the_exact_limit(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    """An extra byte must stop aggregation before replacing the previous output."""
    report = tmp_path / "trivy.json"
    text = '{"Name":"é"}'.encode()
    report.write_bytes(text)
    target = tmp_path / "out.json"
    args = [str(tmp_path), str(target), "--max-report-bytes", str(len(text))]

    assert main(args) == 0
    target.write_text("previous")
    report.write_bytes(text + b" ")
    assert main(args) == 1
    assert "larger than" in capsys.readouterr().err
    assert target.read_text() == "previous"


def test_the_default_report_budget_rejects_a_large_sparse_file(tmp_path: Path) -> None:
    """Enforce the production default before attempting to decode the input."""
    with (tmp_path / "trivy.json").open("wb") as handle:
        handle.truncate(64 * 1024 * 1024 + 1)
    with pytest.raises(JsonLimitError, match="larger than 67108864 bytes"):
        load_json(tmp_path / "trivy.json")


@pytest.mark.parametrize(
    ("metadata", "problem"),
    [
        (r'{"private":1,"pr\u0069vate":2}', "a duplicate JSON key"),
        ("NaN", "a non-finite JSON number"),
        ("Infinity", "a non-finite JSON number"),
        ("-Infinity", "a non-finite JSON number"),
        ("1e999", "a non-finite JSON number"),
        ("-1e999", "a non-finite JSON number"),
    ],
)
def test_aggregation_rejects_ambiguous_json_at_any_depth(
    tmp_path: Path, capsys: CaptureFixture[str], metadata: str, problem: str
) -> None:
    """Reject lossy input before parsing findings, without repeating scanner data."""
    report = tmp_path / "semgrep.json"
    raw = '{"results":[],"metadata":' + metadata + "}"
    report.write_text(raw)
    output = tmp_path / "audit.json"

    assert main([str(tmp_path), str(output)]) == 1

    captured = capsys.readouterr()
    assert f"semgrep.json contains {problem}" in captured.err
    assert "private" not in captured.err
    assert "PASS" not in captured.out
    assert report.read_text() == raw
    assert not output.exists()


def test_json_keys_may_recur_in_separate_objects(tmp_path: Path) -> None:
    """Finite exponents and quoted text resembling special numbers are ordinary JSON."""
    report = tmp_path / "semgrep.json"
    report.write_text('{"results":[],"metadata":[{"value":1e30},{"value":"NaN"}]}')
    assert load_json(report).data == {
        "results": [],
        "metadata": [{"value": 1e30}, {"value": "NaN"}],
    }
