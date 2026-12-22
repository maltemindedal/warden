# Report format

A scan produces two kinds of output:

- `.security_reports/` contains each scanner's raw JSON, unmodified except for
  pretty-printing and, for `gitleaks.json`, the removal of findings under
  `exclude_dirs`. Gitleaks runs with `--redact`, so `gitleaks.json` holds
  `REDACTED` in place of each matched secret. Trivy runs with `--scanners vuln`, so `trivy.json` holds
  vulnerabilities only. A report nested more than 100 levels deep is left exactly
  as the scanner wrote it, with a warning, and no findings are removed from it:
  the reports these scanners write nest far less deeply. One that is more JSON
  than Python can parse (nested past about 1,000 levels on Python 3.11 or 10,000
  from 3.12, or holding an integer of more than 4,300 digits) is left as written
  too, and the audit then fails with exit `1` rather than pass without the
  findings it may hold.
- `security_audit.json` contains the merged report described here.

Warden writes both as UTF-8 with non-ASCII text left as it is. The one exception
is a lone surrogate, such as the `\udcff` escape a Python tool writes for a file
name that is not UTF-8. UTF-8 cannot encode it, so Warden writes it back as the
same `\uXXXX` escape it was read from.

## Input files

The aggregator looks for these exact filenames in the report directory. Missing
files are skipped without error, which is how disabled tools are handled.

| Tool | Filename |
| --- | --- |
| Trivy | `trivy.json` |
| Semgrep | `semgrep.json` |
| Gitleaks | `gitleaks.json` |
| ZAP | `zap.json` |

ZAP also writes `zap.html`, which is not read by the aggregator.

**Input limits.** Supply regular files at these names. Both commands
reject symlinks, pipes, devices, directories and files larger than
64 MiB (67,108,864 bytes) each by default. A file exactly at the limit is
accepted. The CLI flag `--max-report-bytes` sets the limit in bytes from
1 through 1,073,741,824. The Action uses the default unless its
`max-report-bytes` input is set. Measure available
memory before raising it. Decoded values, findings, the final aggregate
and the scanner processes themselves can all consume additional memory.

**JSON checks.** Both commands reject duplicate keys within a single
object at any depth, including names that match after decoding escapes.
Otherwise a later key could replace an earlier finding. Both also reject
`NaN`, `Infinity`, `-Infinity` and numbers such as `1e999` that overflow
to infinity during decoding. Quoted strings are unaffected.

On refusal the command exits `1` without publishing a new aggregate,
even with `--no-strict`. Never reuse a previous aggregate after an error.
Warden leaves the raw input intact and allows remaining scanners to run.
If only the indented rewrite would exceed the limit, Warden warns and
keeps the original JSON, including any Gitleaks findings that would
otherwise be removed by exclusions.

## Schema

```json
{
  "summary": {
    "total_issues": 4,
    "tools_run": ["Trivy", "Semgrep", "Gitleaks", "ZAP"]
  },
  "findings": [
    {
      "tool": "Gitleaks",
      "severity": "CRITICAL",
      "file": ".env",
      "description": "Secret detected: generic-api-key",
      "line": 3,
      "snippet": "REDACTED"
    }
  ]
}
```

### `summary`

| Field | Type | Meaning |
| --- | --- | --- |
| `total_issues` | integer | Number of entries in `findings`. |
| `tools_run` | array of strings | Tools whose report file was present, parsable, and of the shape the tool writes: a JSON object for Trivy, Semgrep and ZAP, an array for Gitleaks. |

`tools_run` describes top-level JSON shape only. A failed scanner can leave a
readable report and appear here. Use the process exit for gating.

### Coverage

The default report and `warden-aggregate` keep the original format. With
`--report-version 2`, `warden` adds `schema_version: 2` and a `coverage` object.
The Action selects version 2. Aggregating saved reports cannot establish execution.

| Field | Meaning |
| --- | --- |
| `complete` | Boolean. At least one scanner ran, all attempts had accepted exits and valid reports, no config went unread and no target was refused or required and missing. |
| `strict` | Boolean. Whether incomplete coverage can block this run. |
| `exit_code` | Numeric gate result for the written report. A blocking finding wins even when coverage is incomplete. |
| `unread_config` | Boolean. A requested or present config could not be read. |
| `refused_targets` | Scanner labels for rejected or missing required targets. |
| `disabled` | Labels of the scanners that the config turned off, ZAP included. They do not make coverage incomplete. A ZAP that is enabled but has no target is in neither `disabled` nor `outcomes`. |
| `outcomes` | Object keyed by attempted scanner label. Each entry has `returncode` (integer or null for a missing status), `accepted` and `valid_report` (booleans). Timed-out attempts also carry `timed_out: true`. A readable Semgrep report adds [`counts`](#semgrep-counts). |

On timeout, `returncode` is null, `accepted` and `valid_report` are false
and the scanner is absent from `tools_run`. The live audit ignores late
writes from that attempt. Older version 2 reports omit `timed_out` even
for timeouts, so a missing field alone cannot determine the reason for
a null status. They also omit `disabled` and `counts`. The standalone aggregator has no process history.

Trivy coverage requires the integer `SchemaVersion` equal to `2` and
`ArtifactType` equal to `"filesystem"` or `"repository"`. Trivy can label
full Git checkouts as repositories. It can omit `Results` and
`Vulnerabilities` when empty. An empty object or an unsupported schema
makes coverage incomplete. Warden still counts readable findings.

All report lists described here must contain objects. Semgrep must have
`results`. If present, `errors` must contain only warning or informational
diagnostics (`warning`, `warn` or `info`, case insensitive) of a type listed
as accepted [below](#semgrep-diagnostics). Gitleaks writes
an array. ZAP needs `site` and an `alerts` list for each site. A missing or unrecognized Trivy or Semgrep
severity or ZAP risk code makes coverage incomplete. An explicit `UNKNOWN`
severity remains valid. Findings from readable records still count even
when a sibling fails validation. These checks do not certify every field,
the number of files analyzed or the adequacy of the selected rules.

#### Semgrep diagnostics

Semgrep calls a rule that timed out a warning and still exits `0`, so Warden
reads the `type` of each entry in `errors` as well as its `level`. This holds
with the default rules and with `--semgrep-rules`.

| Semgrep `type` | Meaning | Coverage |
| --- | --- | --- |
| `Timeout`, `Out of memory`, `Stack overflow`, `Too many matches`, `Internal matching error`, `Fixpoint timeout`, `Timeout during interfile analysis`, `OOM during interfile analysis` | A rule stopped early on a file, or Semgrep dropped findings it had made. | Incomplete |
| `Lexical error`, `Syntax error`, `Other syntax error`, `PartialParsing` | Semgrep could not parse a file, or part of one. | Accepted |
| `Missing plugin`, `Incompatible rule`, `IncompatibleRule`, `DependencyResolutionError`, `SemgrepWarning` | A rule needs another edition or version of Semgrep, or the entry is a notice. | Accepted |
| Any other type, or none | The rules or the run failed, or the type is new to Warden. | Incomplete |

One kind of `Internal matching error` is accepted as a parse failure: a rule
that reads code inside a file, such as the `run:` steps of a workflow as Bash,
met a step in another language. It skips that step and checks the others.

Semgrep stops a rule on a file after 5 seconds and skips the remaining rules
on that file after three timeouts, without naming them. It drops every finding
in a file that has more than 10,000 matches of the loaded rules. An accepted
entry can still hide a finding: nothing was checked in the code Semgrep
could not parse. With `--semgrep-rules`, Semgrep itself runs with `--strict`
and exits with an unaccepted status for a file it could not fully parse, so
that run is incomplete.

#### Semgrep counts

`coverage.outcomes.Semgrep.counts` holds what `semgrep.json` says about how
much was checked. Only `unfinished_rules` affects `complete`.

| Field | Meaning |
| --- | --- |
| `files_scanned` | Files under `paths.scanned`: those that at least one loaded rule applies to, even if a rule then failed on them. Warden's own reports in the project are left out. `null` when the report does not list them. |
| `files_not_fully_parsed` | Files with an accepted parse diagnostic, whether part of the file or all of it was unreadable. |
| `unfinished_rules` | Entries of an unfinished type. The real number can be higher, because Semgrep does not name every rule it skipped. |
| `data_flow_timeouts` | Entries under `time.fixpoint_timeouts`, described below. `null` when the report has no such list. |

Zero files is not a failure: an empty project gives the same count as a
`.semgrepignore` that hides everything. A count above zero does not show that
code was scanned. The default rules include some for every kind of file, so a
`.gitignore` or a `.warden.yaml` counts. Warden prints a line when the count is
zero in a scan that did not fail, when a file was not fully parsed and when a
data-flow analysis was given up. Files Semgrep skipped are in no count, because it lists them
and the reason only in a verbose run, and Warden runs it with `--quiet`. By default it
skips files over 1 MB and those its ignore files or built-in patterns match,
such as `tests/`. Rules skipped for another edition or version are not counted either.

Semgrep also limits its data-flow analysis of each function. It lists the
functions it gave up on under `time.fixpoint_timeouts` in `semgrep.json`, not
in `errors`, so the `Fixpoint timeout` row above does not cover them. A rule that
follows data can miss a finding there, a Critical or High one included. They
occur in ordinary code, depend on the speed of the machine and do not make
coverage incomplete.

### `findings`

Sorted by severity, most severe first. Within a severity, order follows the
tool order above.

Always present:

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | `Trivy`, `Semgrep`, `Gitleaks`, or `ZAP`. |
| `severity` | string | Normalised severity. See below. |
| `file` | string | File path, or for ZAP the affected URL. `Unknown` when the source report omits it. |
| `description` | string | Human-readable summary. |

Present only when the source tool provides them:

| Field | Type | Set by | Meaning |
| --- | --- | --- | --- |
| `line` | integer | Semgrep, Gitleaks | Line number of the finding. |
| `fix` | string | Trivy | Fixed package version, or `No fix available`. |
| `rule_id` | string | Semgrep | The rule that matched. |
| `snippet` | string | Gitleaks | Always the literal `REDACTED`. |
| `solution` | string | ZAP | Remediation advice from the alert. |

Gitleaks findings never include the matched secret. The `snippet` field is
hardcoded to `REDACTED`. Keep the report private. Paths, scanner messages and ZAP URLs can
still carry sensitive information. The raw
`gitleaks.json` is redacted by Gitleaks itself, but it still lists where each
secret is, so keep it out of version control all the same.

## Severity normalisation

Each scanner uses its own severity vocabulary. The aggregator maps them onto one
scale: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`.

Values are upper-cased before lookup. Anything unrecognised, empty, or missing
becomes `UNKNOWN`.

| Source value | Becomes |
| --- | --- |
| `CRIT`, `CRITICAL` | `CRITICAL` |
| `ERROR`, `HIGH` | `HIGH` |
| `WARN`, `WARNING`, `MEDIUM` | `MEDIUM` |
| `LOW` | `LOW` |
| `INFO`, `INFORMATION`, `INFORMATIONAL` | `INFO` |

Two per-tool rules are worth knowing:

- **Semgrep**'s severity names include `CRITICAL`, `ERROR`, `WARNING`,
  `HIGH`, and `MEDIUM`. `CRITICAL` stays `CRITICAL`. `ERROR` and `HIGH` become
  `HIGH`. `WARNING` and `MEDIUM` become `MEDIUM`. A `CRITICAL`, `ERROR`, or `HIGH`
  finding fails the build.
- **Gitleaks** findings are always assigned `CRITICAL`, regardless of what the
  rule was. Any detected secret fails the build.

**ZAP** does not use severity names. It reports a numeric `riskcode`:

| `riskcode` | Becomes |
| --- | --- |
| `3` | `HIGH` |
| `2` | `MEDIUM` |
| `1` | `LOW` |
| `0` | `INFO` |

Any other value becomes `UNKNOWN`. Because ZAP tops out at `HIGH`, a DAST
finding can fail a build but will never appear as `CRITICAL`.

## Terminal summary

The table printed at the end of a run groups findings by tool category rather
than by tool name:

| Category | Tool |
| --- | --- |
| `Secrets` | Gitleaks |
| `Code` | Semgrep |
| `Deps` | Trivy |
| `ZAP` | ZAP |

The breakdown column is populated for Critical and High only. Medium shows a
count with no breakdown. Low, Info, and Unknown appear in
`security_audit.json`, but not in the table.
