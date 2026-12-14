"""Check JSON from the installed commands independently of Warden's own parsers."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def check(actual: object, expected: object) -> None:
    if actual != expected:
        raise SystemExit(f"expected {expected!r}, got {actual!r}")


def main() -> None:
    case, path, *args = sys.argv[1:]
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if case == "config":
        check(
            data,
            {
                "url": "",
                "exclude_dirs": ["vendor/"],
                "tools": {"trivy": True, "semgrep": True, "gitleaks": True, "zap": False},
            },
        )
        return

    tools = data["summary"]["tools_run"]
    findings = data["findings"]
    if not isinstance(findings, list):
        raise SystemExit("expected a list of findings")
    check(data["summary"]["total_issues"], len(findings))
    high = [f for f in findings if f["severity"].upper() in ("HIGH", "CRITICAL")]
    print(f"{tools}: {len(findings)} findings, {len(high)} high/critical")
    static = ["Trivy", "Semgrep", "Gitleaks"]
    if case == "aggregate":
        check(tools, [*static, "ZAP"])
        check(len(findings), 4)
        check((findings[0]["tool"], findings[0]["severity"]), ("Gitleaks", "CRITICAL"))
    elif case == "empty":
        check(tools, [])
        check(findings, [])
    elif case in ("clean", "vulnerable"):
        missing = args[0].split()
        check(tools, [tool for tool in static if tool.lower() not in missing])
        check(bool(high), case == "vulnerable")
    else:
        raise SystemExit(f"unknown fixture: {case}")


if __name__ == "__main__":
    main()
