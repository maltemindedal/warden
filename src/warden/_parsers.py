from __future__ import annotations

from collections.abc import Container, Mapping
from typing import Final, Literal, cast

from ._json import as_mapping, get_int, get_string, iter_mappings
from ._models import Finding, ScanCounts, Severity

SEVERITY_ALIASES: Final[dict[str, Severity]] = {
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "INFORMATIONAL": "INFO",
    "UNKNOWN": "UNKNOWN",
}
SEVERITY_RANK: Final[dict[Severity, int]] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}
ZAP_RISK_MAP: Final[dict[str, Severity]] = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
}

SemgrepErrorEffect = Literal["unfinished", "unparsed", "notice", "failed"]
SEMGREP_ERROR_EFFECTS: Final[dict[str, SemgrepErrorEffect]] = {
    # A rule stopped early or its findings in a file were dropped. Semgrep calls most of these
    # warnings and exits 0.
    "Timeout": "unfinished",
    "Out of memory": "unfinished",
    "Stack overflow": "unfinished",
    "Too many matches": "unfinished",
    "Internal matching error": "unfinished",
    "Fixpoint timeout": "unfinished",
    "Timeout during interfile analysis": "unfinished",
    "OOM during interfile analysis": "unfinished",
    # A file, or part of one, that Semgrep could not parse: one broken YAML file is enough.
    "Lexical error": "unparsed",
    "Syntax error": "unparsed",
    "Other syntax error": "unparsed",
    "PartialParsing": "unparsed",
    # A rule meant for another edition or version of Semgrep, or no lost result at all.
    "Missing plugin": "notice",
    "Incompatible rule": "notice",
    "IncompatibleRule": "notice",
    "DependencyResolutionError": "notice",
    "SemgrepWarning": "notice",
    # The rules or the run itself are broken.
    "Invalid YAML": "failed",
    "Rule parse error": "failed",
    "Pattern parse error": "failed",
    "PatternParseError": "failed",
    "InvalidRuleSchemaError": "failed",
    "UnknownLanguageError": "failed",
    "AST builder error": "failed",
    "SemgrepError": "failed",
    "Fatal error": "failed",
    "Semgrep match found": "failed",
}
"""What each `type` in Semgrep's `errors` says about coverage. A type that is not here may be a
new way to lose findings, so it counts against the report like `failed`."""


def normalize_severity(value: object) -> Severity:
    if not isinstance(value, str):
        return "UNKNOWN"
    normalized = value.strip().upper()
    if not normalized:
        return "UNKNOWN"
    return SEVERITY_ALIASES.get(normalized, "UNKNOWN")


def severity_rank(severity: Severity) -> int:
    return SEVERITY_RANK[normalize_severity(severity)]


def _trivy_title(vulnerability: Mapping[str, object]) -> str:
    return (
        get_string(vulnerability, "Title")
        or get_string(vulnerability, "VulnerabilityID")
        or "Vulnerability"
    )


def _build_trivy_finding(vulnerability: Mapping[str, object], target: str, tool: str) -> Finding:
    package_name = get_string(vulnerability, "PkgName") or "Unknown package"
    installed_version = get_string(vulnerability, "InstalledVersion") or "Unknown version"
    return Finding(
        tool=tool,
        severity=normalize_severity(vulnerability.get("Severity")),
        file=target,
        description=f"{package_name} {installed_version}: {_trivy_title(vulnerability)}",
        fix=get_string(vulnerability, "FixedVersion") or "No fix available",
    )


def _records(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict) for item in cast(list[object], value)
    )


def _known_severity(value: object) -> bool:
    # Explicit UNKNOWN is meaningful. A missing field or new vocabulary may hide a blocker.
    return isinstance(value, str) and value.strip().upper() in SEVERITY_ALIASES


def valid_trivy(report: object) -> bool:
    """Trivy omits empty lists, but even an empty filesystem scan identifies its schema."""
    root = as_mapping(report)
    if root is None:
        return False
    version = root.get("SchemaVersion")
    return (
        isinstance(version, int)
        and version == 2
        and root.get("ArtifactType") in ("filesystem", "repository")
        and _records(root.get("Results", []))
        and all(
            _records(result.get("Vulnerabilities", []))
            and all(
                _known_severity(item.get("Severity"))
                for item in iter_mappings(result.get("Vulnerabilities"))
            )
            for result in iter_mappings(root.get("Results"))
        )
    )


def _embedded_code_unparsed(error: Mapping[str, object]) -> bool:
    """Whether an `Internal matching error` only says that a rule could not parse code inside a
    file, such as a PowerShell step of a workflow that it reads as Bash. The rule goes on with the
    rest of the file. The message quotes the project's file name and code, so the reason is read
    only at the place where Semgrep writes it."""
    rule, path = get_string(error, "rule_id"), get_string(error, "path")
    lead = f"Internal matching error when running {rule} on {path}:\n"
    message = get_string(error, "message") or ""
    if not message.startswith(lead):
        return False
    reason = message.removeprefix(lead).partition("\n\n")[2]
    return reason.startswith(f"rule {rule}: metavariable-pattern failed when parsing ")


def _semgrep_error_effect(error: Mapping[str, object]) -> SemgrepErrorEffect | None:
    """`type` is a name, or a pair of a name and its details. `None` is a type nobody classified."""
    kind = error.get("type")
    if isinstance(kind, list):
        pair = cast(list[object], kind)
        kind = pair[0] if len(pair) == 2 else None
    if kind == "Internal matching error" and _embedded_code_unparsed(error):
        return "unparsed"
    return SEMGREP_ERROR_EFFECTS.get(kind) if isinstance(kind, str) else None


def _distinct_paths(paths: list[object]) -> int:
    """How many files these are. One that is not a path cannot be matched to another."""
    return len({path if isinstance(path, str) else at for at, path in enumerate(paths)})


def count_semgrep(report: object, wardens_own: Container[object]) -> ScanCounts:
    """What Semgrep wrote down. With `--quiet` it does not list the files it skipped. Those in
    `wardens_own` are Warden's reports, which say nothing about the project."""
    root = as_mapping(report) or {}
    errors = [(_semgrep_error_effect(error), error) for error in iter_mappings(root.get("errors"))]
    listed = (as_mapping(root.get("paths")) or {}).get("scanned")
    scanned = cast(list[object], listed) if isinstance(listed, list) else None
    if scanned is not None and not all(isinstance(path, str) for path in scanned):
        scanned = None
    if scanned is not None:
        scanned = [path for path in scanned if path not in wardens_own]
    given_up = (as_mapping(root.get("time")) or {}).get("fixpoint_timeouts")
    return ScanCounts(
        files_scanned=None if scanned is None else _distinct_paths(scanned),
        files_not_fully_parsed=_distinct_paths(
            [error.get("path") for effect, error in errors if effect == "unparsed"]
        ),
        unfinished_rules=sum(effect == "unfinished" for effect, _ in errors),
        data_flow_timeouts=len(list(iter_mappings(given_up))) if _records(given_up) else None,
    )


def valid_semgrep(report: object, *, accepted: Container[object] = ("unparsed", "notice")) -> bool:
    """A failed rule configuration or an unfinished rule can leave empty results behind.

    Semgrep's `level` cannot tell: a rule that timed out is a warning, like a file it could not
    fully parse. The type decides, and the level can only make it worse."""
    root = as_mapping(report)
    if root is None or not _records(root.get("results")):
        return False
    for item in iter_mappings(root.get("results")):
        extra = as_mapping(item.get("extra"))
        if extra is None or not _known_severity(extra.get("severity")):
            return False
    errors = root.get("errors", [])
    return _records(errors) and all(
        (get_string(error, "level") or "").lower() in {"warning", "warn", "info"}
        and _semgrep_error_effect(error) in accepted
        for error in iter_mappings(errors)
    )


def semgrep_unfinished_statuses(report: object) -> frozenset[int]:
    """The exit statuses that need no explanation beyond the unfinished rules in `report`. None do
    when it holds anything worse. Semgrep's `--strict` fails on any entry, with status 2 for an
    unfinished rule, so there a file that it could not parse is a reason of its own."""
    if valid_semgrep(report, accepted=("unfinished",)):
        return frozenset({0, 1, 2})
    if valid_semgrep(report, accepted=("unfinished", "unparsed", "notice")):
        return frozenset({0, 1})
    return frozenset()


def valid_gitleaks(report: object) -> bool:
    return _records(report)


def valid_zap(report: object) -> bool:
    root = as_mapping(report)
    return (
        root is not None
        and _records(root.get("site"))
        and all(
            _records(site.get("alerts"))
            and all(_riskcode(alert) in ZAP_RISK_MAP for alert in iter_mappings(site.get("alerts")))
            for site in iter_mappings(root.get("site"))
        )
    )


def parse_trivy(raw_data: object | None, tool: str) -> list[Finding]:
    root = as_mapping(raw_data)
    if root is None:
        return []

    findings: list[Finding] = []
    for result in iter_mappings(root.get("Results")):
        target = get_string(result, "Target") or "Unknown"
        for vulnerability in iter_mappings(result.get("Vulnerabilities")):
            findings.append(_build_trivy_finding(vulnerability, target, tool))
    return findings


def parse_semgrep(raw_data: object | None, tool: str) -> list[Finding]:
    root = as_mapping(raw_data)
    if root is None:
        return []

    findings: list[Finding] = []
    for result in iter_mappings(root.get("results")):
        extra = as_mapping(result.get("extra")) or {}
        start = as_mapping(result.get("start")) or {}
        findings.append(
            Finding(
                tool=tool,
                severity=normalize_severity(extra.get("severity")),
                file=get_string(result, "path") or "Unknown",
                line=get_int(start, "line"),
                description=get_string(extra, "message") or "Semgrep finding",
                rule_id=get_string(result, "check_id") or "Unknown",
            )
        )
    return findings


def parse_gitleaks(raw_data: object | None, tool: str) -> list[Finding]:
    findings: list[Finding] = []
    for leak in iter_mappings(raw_data):
        rule_id = get_string(leak, "RuleID") or "Unknown"
        findings.append(
            Finding(
                tool=tool,
                severity="CRITICAL",
                file=get_string(leak, "File") or "Unknown",
                line=get_int(leak, "StartLine"),
                description=f"Secret detected: {rule_id}",
                snippet="REDACTED",
            )
        )
    return findings


def _zap_target_url(alert: Mapping[str, object]) -> str:
    for instance in iter_mappings(alert.get("instances")):
        uri = get_string(instance, "uri")
        if uri is not None:
            return uri
    return "Unknown"


def _riskcode(alert: Mapping[str, object]) -> str:
    value = alert.get("riskcode")
    return str(value) if isinstance(value, (int, str)) else ""


def _build_zap_finding(alert: Mapping[str, object], tool: str) -> Finding:
    return Finding(
        tool=tool,
        severity=ZAP_RISK_MAP.get(_riskcode(alert), "UNKNOWN"),
        file=_zap_target_url(alert),
        description=get_string(alert, "alert") or "ZAP alert",
        solution=get_string(alert, "solution"),
    )


def parse_zap(raw_data: object | None, tool: str) -> list[Finding]:
    root = as_mapping(raw_data)
    if root is None:
        return []

    findings: list[Finding] = []
    for site in iter_mappings(root.get("site")):
        for alert in iter_mappings(site.get("alerts")):
            findings.append(_build_zap_finding(alert, tool))
    return findings
