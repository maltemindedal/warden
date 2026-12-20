# ADR-001 · Scan integrity

Accepted for the CLI and composite Action.

## Decision

A scanner can emit a parsable document after a fatal error. Conversely,
ZAP can return a nonzero status with a valid alert report. A caller needs
both the process outcome and the records that produced the findings.

Keep the registry responsible for both checks. Preserve findings even
when a sibling record is malformed or the process failed. The threshold
remains Critical or High. For a completed audit the following table is
the reference behavior.

| Blocking finding | Coverage | Strict | Exit |
| --- | --- | --- | --- |
| Yes | Either | Either | 1 |
| No | Complete | Either | 0 |
| No | Incomplete | Yes | 3 |
| No | Incomplete | No | 0 |

An operational error can also return 1 without a report. A caller must
never substitute a previous report for one that failed to publish.

## Compatibility

Preserve the original JSON by default. Existing readers may reject new
fields. [Version 2](../reference/report-format.md#coverage) exposes the
outcomes and actual coverage independently of strict mode. The Action
selects version 2. Aggregating saved reports cannot reconstruct process
outcomes, and an empty aggregate is no evidence that a scanner ran.

The legacy local output location supports one writer. Atomic publication
keeps readers from seeing a half-written aggregate. It cannot stop two
scans sharing the same raw names from mixing findings. Use a fresh private
output directory per attempt and a trusted parent controlled by the caller.

## Regression contract

| ID | Invariant | Reference test |
| --- | --- | --- |
| COV-001 | An unexpected status with readable JSON cannot pass strict mode | `tests/test_verify.py::test_installed_warden_rejects_an_error_report_from_a_failed_process` |
| COV-002 | Only a supported Trivy filesystem or repository report can establish coverage | `tests/test_cli.py::test_trivy_coverage_requires_a_supported_scan_report` |
| GATE-001 | Findings win while missing coverage remains visible | `tests/test_cli.py::test_a_failed_scanner_keeps_blocking_findings_and_incomplete_coverage` |
| DATA-002 | Duplicate JSON keys cannot silently replace findings before aggregation | `tests/test_cli.py::test_duplicate_report_keys_cannot_erase_findings_during_tidying` |
| IO-001 | Concurrent callers cannot reserve the same isolated destination | `tests/test_cli.py::test_private_output_is_exclusive_and_never_touches_the_source` |
| IO-002 | Oversized reports fail the audit even in advisory mode | `tests/test_cli.py::test_an_oversized_report_fails_after_the_remaining_scanners_run` |
| SCAN-001 | Gitleaks redacts working-file matches and preserves the gate after exclusions | `tests/test_scanner_flags.py::test_gitleaks_scans_working_files_and_redacts_matches_before_aggregation` |
| LIVE-001 | Strict and advisory coverage distinguish timeouts from missing executables | `tests/test_cli.py::test_a_timeout_is_identifiable_in_coverage_even_in_advisory_mode` |
| POLICY-001 | Invalid explicit policy under `--strict-config` blocks scanning and publication | `tests/test_cli.py::test_strict_config_stops_before_writing_or_launching_scanners` |
| AUTH-001 | The caller controls whether DAST can run | `tests/test_cli.py::test_a_dast_policy_conflict_is_incomplete_without_starting_zap` |

## Deployment boundary

The self-scan exercises candidate code. For a mandatory gate use an
independently protected workflow, a reviewed action SHA and external
policy. Review native ignore files, rule changes and inline suppressions.
A complete run can still exclude files. Limit runner credentials and
egress, approve registry traffic and rule licenses, and restrict access
to logs and artifacts. Set a job deadline and use disposable runners.

Keep active scans on trusted, authorized jobs. If splitting a required
scan across jobs, the caller must bind the results to the same revision,
policy and attempt. Reject denied, skipped, canceled, missing or stale
required stages. Warden does not implement a cross-job coordinator.

Before treating a platform as supported, verify installation on a clean
PATH, clean and blocking fixtures, failure recovery and artifact handling
on that platform. Hosted uploads and repository rules require independent
checks in the deployment environment.
