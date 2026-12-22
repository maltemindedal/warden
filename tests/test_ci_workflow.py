"""ci.yml's triggers and job conditions, read as text: Warden depends on no YAML library."""

from __future__ import annotations

import re
from pathlib import Path

CI_YML = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"


def _sections(text: str) -> dict[str, str]:
    """Each key indented by two spaces, with the lines below it."""
    parts = re.split(r"^  ([\w-]+):.*\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_the_weekly_run_is_the_self_scan_and_other_runs_still_wait_for_quality() -> None:
    """A job is skipped along with the one it needs, so the weekly run, which leaves `quality`
    out, would scan nothing without a condition on `scan`. One that is too loose would scan
    after a failed `quality`."""
    triggers, jobs = CI_YML.read_text(encoding="utf-8").split("\njobs:\n")
    assert re.search(r'^    - cron: "\d+ \d+ \* \* \d"$', _sections(triggers)["schedule"], re.M)

    conditions = {
        name: re.findall(r"^    if: (.+)$", body, re.M) for name, body in _sections(jobs).items()
    }
    scan = conditions.pop("scan")
    assert conditions and all(
        condition == ["github.event_name != 'schedule'"] for condition in conditions.values()
    ), conditions
    assert "    needs: quality\n" in _sections(jobs)["scan"]
    assert scan == [
        "${{ !cancelled() && "
        "(github.event_name == 'schedule' || needs.quality.result == 'success') }}"
    ]


def test_only_a_manual_run_can_give_the_self_scan_a_dast_target() -> None:
    """`inputs` is empty for every event but `workflow_dispatch`. A fallback here would start an
    active attack scan on each push and each week."""
    triggers, jobs = CI_YML.read_text(encoding="utf-8").split("\njobs:\n")

    assert re.findall(r"^\s+url: (.*)$", jobs, re.M) == ["${{ inputs.url }}"]
    assert re.findall(r"^\s+default: (.*)$", triggers, re.M) == ['""']
