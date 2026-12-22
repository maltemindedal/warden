from __future__ import annotations

import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, LiteralString, assert_never

from . import _fs as fs
from ._json import as_mapping, decode_json, get_string, iter_list_items
from ._models import Finding, ScanCounts
from ._parsers import (
    count_semgrep,
    parse_gitleaks,
    parse_semgrep,
    parse_trivy,
    parse_zap,
    semgrep_unfinished_statuses,
    valid_gitleaks,
    valid_semgrep,
    valid_trivy,
    valid_zap,
)

ZAP_IMAGE: Final[str] = "ghcr.io/zaproxy/zaproxy:stable"
ZAP_HTML_REPORT: Final[str] = "zap.html"

ReportParser = Callable[[object | None, str], list[Finding]]
"""Reads a report into findings, each tagged with the label it is given: see `Scanner.parse`."""


@dataclass(slots=True, frozen=True)
class ScanRequest:
    """Everything any scanner's command line can be built from."""

    project_root: Path
    report_dir: Path
    report_path: Path
    exclude_dirs: tuple[str, ...] = ()
    url: str = ""
    semgrep_rules: Path | None = None


@dataclass(slots=True, frozen=True)
class Command:
    """A built command line, and how the operating system should be asked to run it."""

    args: list[str]
    cwd: Path
    env_overrides: dict[str, str] | None = None
    on_timeout: list[str] | None = None
    """A command to run, best effort, after this one was stopped for running too long."""


CommandBuilder = Callable[[ScanRequest], Command]


# The pieces of a URL, found without backtracking: an optional scheme and `//`, then the
# authority up to the first `/`, `?` or `#`, whose host follows its last `@`.
_URL_LEAD: Final = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//")
_AUTHORITY_END: Final = re.compile(r"[/?#]")
_HTTP_LEAD: Final = re.compile(r"https?://")
_LOOPBACK_HOST: Final = re.compile(r"(?:localhost|127\.0\.0\.1)(?P<dot>\.?)(?=:|\Z)")


def rewrite_zap_target(url: str) -> str:
    """ZAP runs in its own container, where the host's loopback is not the host.

    Only the URL's host is rewritten, and only when it is exactly `localhost` or `127.0.0.1`: the
    same text in the user name, path, query or fragment is left alone, and so is everything
    else in the URL. It is linear in the length of the URL, because a project controls it.
    """
    lead = _URL_LEAD.match(url)
    start = lead.end() if lead else 0
    boundary = _AUTHORITY_END.search(url, start)
    end = boundary.start() if boundary else len(url)
    last_at = url.rfind("@", start, end)
    host_start = last_at + 1 if last_at != -1 else start
    host = _LOOPBACK_HOST.match(url, host_start, end)
    if host is None:
        return url
    return f"{url[:host_start]}host.docker.internal{host['dot']}{url[host.end() :]}"


MAX_URL_LENGTH: Final[int] = 2048
"""A scan target is a base URL passed to ZAP on its command line."""


def url_problem(url: str) -> str | None:
    """Why `url` cannot be a DAST target, or `None` if it looks like one.

    ZAP only takes an `http://` or `https://` target with a host, and its check is a literal
    lowercase prefix test. A project supplies the URL, so an escape sequence, a bidirectional
    override or any other character that is not plainly printable must never reach the terminal.
    """
    if len(url) > MAX_URL_LENGTH:
        return f"it is longer than {MAX_URL_LENGTH} characters"
    if not url.isprintable():
        return "it contains control or non-printable characters"
    lead = _HTTP_LEAD.match(url)
    if lead is None:
        return "it does not start with http:// or https:// (lowercase, as ZAP requires)"
    boundary = _AUTHORITY_END.search(url, lead.end())
    authority = url[lead.end() : boundary.start() if boundary else len(url)]
    host_and_port = authority.rpartition("@")[2]
    host = (
        host_and_port[: host_and_port.find("]") + 1]
        if host_and_port.startswith("[")
        else (host_and_port.partition(":")[0])
    )
    if not host:
        return "it has no host"
    return None


def resolve_host_report_dir(report_dir: str | Path) -> Path:
    """The bind-mount source ZAP needs, which is a host path even when Warden is containerised."""
    report_path = fs.resolved(report_dir)
    if (host_report_dir := os.environ.get("WARDEN_HOST_REPORT_DIR", "")) != "":
        return Path(host_report_dir)
    if (host_workspace := os.environ.get("WARDEN_HOST_WORKSPACE", "")) != "":
        return Path(host_workspace) / ".security_reports"
    if (github_workspace := os.environ.get("GITHUB_WORKSPACE", "")) != "":
        return Path(github_workspace) / ".security_reports"
    return report_path


def _build_trivy_command(request: ScanRequest) -> Command:
    # Only vulnerabilities are read (`parse_trivy`). Trivy's default also runs its secret scanner
    # over the whole tree, whose result is discarded and which Gitleaks already covers.
    args = [
        "trivy",
        "fs",
        ".",
        "--format",
        "json",
        "--output",
        str(request.report_path),
        "--quiet",
        "--scanners",
        "vuln",
    ]
    if request.exclude_dirs:
        args.extend(["--skip-dirs", ",".join(request.exclude_dirs)])
    return Command(args=args, cwd=request.project_root)


def semgrep_rules_problem(path: Path, project_root: Path) -> str | None:
    """Check the caller's resolved bundle before any scan. Semgrep checks rule syntax."""
    if path.is_relative_to(project_root) or path.suffix != ".json":
        return "expected a .json file outside the project"
    match fs.read_text(
        path, accept=fs.Accept.REGULAR_NO_LINK, max_bytes=4 * 1024 * 1024, encoding="utf-8"
    ):
        case fs.Text(text):
            try:
                root = as_mapping(decode_json(text))
            except (ValueError, RecursionError):
                return "expected JSON with unique keys and finite numbers within parser limits"
        case fs.Absent():
            return "file does not exist"
        case fs.NotRegular():
            return "expected a regular file"
        case fs.Unreadable(reason) | fs.Unlocatable(reason):
            return f"cannot read rules ({reason})"
        case _ as unreachable:
            assert_never(unreachable)

    # Even --strict accepts {"rules": []} and reports a clean scan.
    rules = root.get("rules") if root is not None else None
    if not isinstance(rules, list) or not rules:
        return "expected a nonempty rules array"
    ids: set[str] = set()
    for item in iter_list_items(rules):
        rule = as_mapping(item)
        if rule is None or (rule_id := get_string(rule, "id")) is None:
            return "each rule needs a nonempty string id"
        if rule_id in ids:
            return "rule ids must be unique"
        ids.add(rule_id)
    return None


def _build_semgrep_command(request: ScanRequest) -> Command:
    config = ["--config=auto"]
    if request.semgrep_rules is not None:
        config = [
            f"--config={request.semgrep_rules}",
            "--metrics=off",
            "--disable-version-check",
            "--no-rewrite-rule-ids",
            "--strict",
        ]
    args = [
        fs.dependency_command("semgrep", project_root=request.project_root),
        "scan",
        *config,
        "--json",
        "--output",
        str(request.report_path),
        "--quiet",
        ".",
    ]
    for exclude_dir in request.exclude_dirs:
        if exclude_dir:
            args.extend(["--exclude", exclude_dir])
    return Command(
        args=args,
        cwd=request.project_root,
        env_overrides={"PYTHONUTF8": "1"},
    )


def _build_gitleaks_command(request: ScanRequest) -> Command:
    # Scan the working tree, including untracked files. Apply exclusions to the relative
    # paths in the report because `gitleaks dir` has no path exclusion flag.
    args = [
        "gitleaks",
        "dir",
        ".",
        "--report-path",
        str(request.report_path),
        "--exit-code",
        "0",
        # The raw report otherwise holds every matched secret in clear text. Only the rule, the
        # file and the line are read from it.
        "--redact",
    ]
    return Command(args=args, cwd=request.project_root)


def _build_zap_command(request: ScanRequest) -> Command:
    # Stopping the `docker run` client does not stop the container: the ZAP script is the
    # container's PID 1 and handles no signal. A name lets a timeout `docker kill` it.
    container = f"warden-zap-{uuid.uuid4().hex}"
    args = [
        "docker",
        "run",
        "--rm",
        "--name",
        container,
        "-v",
        f"{resolve_host_report_dir(request.report_dir)}:/zap/wrk/:rw",
        "-t",
        ZAP_IMAGE,
        "zap-full-scan.py",
        "-t",
        rewrite_zap_target(request.url),
        "-J",
        request.report_path.name,
        "-r",
        ZAP_HTML_REPORT,
        "-I",
    ]
    return Command(args=args, cwd=request.report_dir, on_timeout=["docker", "kill", container])


@dataclass(slots=True, frozen=True)
class Scanner:
    """One scanner Warden knows about: what it is called, how to run it, how to read it."""

    label: LiteralString
    report_file: str
    category: str
    summary_order: int
    parser: ReportParser
    valid_report: Callable[[object], bool]
    build_command: CommandBuilder
    accepted_returncodes: frozenset[int]
    requires_url: bool = False
    extra_artifacts: tuple[str, ...] = ()
    """Anything else this scanner drops in the report directory, cleared between runs."""
    path_key: str | None = None
    """For a scanner with no flag to skip paths: the key holding each finding's file path.

    Its report is filtered against `exclude_dirs` after the scan."""
    report_is_array: bool = False
    """Whether the report is a JSON array (Gitleaks) rather than a JSON object."""
    counter: Callable[[object, frozenset[str]], ScanCounts] | None = None
    """For a scanner whose report says how much it checked: how to read that, given the files that
    are Warden's own. See `counts`."""
    unfinished_statuses: Callable[[object], frozenset[int]] = lambda _: frozenset()
    """For a scanner whose report names rules that did not finish: which exit statuses those alone
    account for. With any other status, something else went wrong as well."""

    def __post_init__(self) -> None:
        # `key` is derived rather than stored so the two cannot drift apart, which only
        # holds while the label is a single word that survives lowercasing.
        if not self.label.isalnum():
            raise ValueError(f"Scanner label must be a single alphanumeric word: {self.label!r}")

    @property
    def key(self) -> LiteralString:
        """The `.warden.yaml` key, derived from the label so the two cannot drift apart."""
        return self.label.lower()

    def parse(self, report: object | None) -> list[Finding]:
        """The findings in `report`, each tagged with this scanner's label.

        The parser is handed the label rather than naming its own tool, so the label a finding
        carries and the one the summary looks its category up by cannot drift apart.
        """
        return self.parser(report, self.label)

    def reads_report(self, report: object | None) -> bool:
        """Whether `report` has the shape this scanner's parser reads, so its run counts."""
        return isinstance(report, list if self.report_is_array else dict)

    def counts(self, report: object | None) -> ScanCounts | None:
        """What `report` says about how much was checked, or `None` if it cannot say."""
        if self.counter is None or not self.reads_report(report):
            return None
        return self.counter(report, _wardens_own_files())


TRIVY: Final[Scanner] = Scanner(
    label="Trivy",
    report_file="trivy.json",
    category="Deps",
    summary_order=2,
    parser=parse_trivy,
    valid_report=valid_trivy,
    build_command=_build_trivy_command,
    accepted_returncodes=frozenset({0}),
)
SEMGREP: Final[Scanner] = Scanner(
    label="Semgrep",
    report_file="semgrep.json",
    category="Code",
    summary_order=1,
    parser=parse_semgrep,
    valid_report=valid_semgrep,
    build_command=_build_semgrep_command,
    accepted_returncodes=frozenset({0, 1}),
    counter=count_semgrep,
    unfinished_statuses=semgrep_unfinished_statuses,
)
GITLEAKS: Final[Scanner] = Scanner(
    label="Gitleaks",
    report_file="gitleaks.json",
    category="Secrets",
    summary_order=0,
    parser=parse_gitleaks,
    valid_report=valid_gitleaks,
    build_command=_build_gitleaks_command,
    accepted_returncodes=frozenset({0}),
    path_key="File",
    report_is_array=True,
)
ZAP: Final[Scanner] = Scanner(
    label="ZAP",
    report_file="zap.json",
    category="ZAP",
    summary_order=3,
    parser=parse_zap,
    valid_report=valid_zap,
    build_command=_build_zap_command,
    accepted_returncodes=frozenset({0, 1, 2}),  # alerts and warnings, unlike operational exit 3
    requires_url=True,
    extra_artifacts=(ZAP_HTML_REPORT,),
)

# Order matters: it is the stage order, the order findings are collected in, and the
# order `tools_run` is reported in.
SCANNERS: Final[tuple[Scanner, ...]] = (TRIVY, SEMGREP, GITLEAKS, ZAP)


def _wardens_own_files() -> frozenset[str]:
    """What Warden writes into the project, as a scanner that runs there names it. An earlier
    scanner's report is in place when a later one looks for files, and so is the last run's."""
    names = [
        name for scanner in SCANNERS for name in (scanner.report_file, *scanner.extra_artifacts)
    ]
    folders = {f".security_reports{separator}" for separator in ("/", os.sep)}
    return frozenset({"security_audit.json", *(top + name for top in folders for name in names)})


# The summary breakdown reads categories in their own order, which is deliberately not
# the stage order. Each record therefore has `summary_order` instead of relying on a
# second hand-written list.
CATEGORY_ORDER: Final[tuple[str, ...]] = tuple(
    dict.fromkeys(scanner.category for scanner in sorted(SCANNERS, key=lambda s: s.summary_order))
)
