from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from fakes import skip_unless_executable, symlink_or_skip

ACTION_YML = Path(__file__).resolve().parents[1] / "action.yml"

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="the action runs its shell step on a Linux runner"
)


def _run_step_script() -> str:
    """The `Run Warden` step's shell script, exactly as action.yml has it."""
    text = ACTION_YML.read_text(encoding="utf-8")
    start = text.index("- name: Run Warden")
    script_at = text.index("run: |\n", start) + len("run: |\n")
    return textwrap.dedent(text[script_at : text.index("\n    - name:", script_at)])


class Step:
    """`action.yml`'s script run against a `docker` that only writes down what it was given."""

    def __init__(self, tmp_path: Path) -> None:
        self.workspace = tmp_path / "workspace"
        self.workspace.mkdir()
        self.github_workspace = self.workspace  # what the runner calls the workspace
        self.outside = tmp_path / "runner-temp"
        self.outside.mkdir()
        self._stubs = tmp_path / "stubs"
        self._stubs.mkdir()
        self.output = tmp_path / "outputs"
        stat = self._stubs / "stat"
        stat.write_text("#!/bin/sh\necho 789\n")
        stat.chmod(0o755)
        self.docker_log = tmp_path / "docker-args.txt"
        docker = self._stubs / "docker"
        docker.write_text(
            f'#!/bin/sh\nprintf "%s\\n" "$@" > "{self.docker_log}"\n'
            "for arg do\n"
            '  case "$arg" in *:/output) dir="${arg%:/output}/audit" ;; esac\n'
            "done\n"
            'if [ -n "$dir" ] && [ "$WRITE_REPORT" = yes ]; then\n'
            '  mkdir "$dir" && echo "{}" > "$dir/security_audit.json"\n'
            "fi\n"
            'exit "${EXIT_STATUS:-0}"\n',
            encoding="utf-8",
        )
        docker.chmod(0o755)
        skip_unless_executable(docker)
        self.docker_log.unlink()  # the probe ran it once
        self._script = tmp_path / "step.sh"
        self._script.write_text(_run_step_script(), encoding="utf-8")

    def run(
        self,
        *,
        url: str = "",
        strict: str = "true",
        config: str = "",
        config_dast: str = "false",
        semgrep_rules: str = "auto",
        scanner_timeout: str = "600",
        max_report_bytes: str = "",
        status: int = 0,
        write_report: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(self._script)],
            capture_output=True,
            check=False,
            env={
                "PATH": f"{self._stubs}:/usr/bin:/bin",
                "GITHUB_WORKSPACE": str(self.github_workspace),
                "INPUT_URL": url,
                "IMAGE": "sha256:example",
                "CONFIG_DAST": config_dast,
                "RUNNER_TEMP": str(self.outside),
                "GITHUB_OUTPUT": str(self.output),
                "EXIT_STATUS": str(status),
                "WRITE_REPORT": "yes" if write_report else "no",
                "INPUT_STRICT": strict,
                "SCANNER_TIMEOUT": scanner_timeout,
                "MAX_REPORT_BYTES": max_report_bytes,
                "INPUT_CONFIG": config,
                "INPUT_SEMGREP_RULES": semgrep_rules,
            },
            text=True,
            timeout=60,
        )

    def docker_args(self) -> list[str]:
        return self.docker_log.read_text(encoding="utf-8").splitlines()

    def warden_args(self) -> list[str]:
        """What follows the image name: the arguments Warden itself gets."""
        args = self.docker_args()
        flags = args[args.index("sha256:example") + 1 :]
        assert flags[:4] == ["--output-dir", "/output/audit", "--report-version", "2"]
        assert flags[4] == "--timeout=600"
        return flags[5:]


@pytest.fixture
def step(tmp_path: Path) -> Step:
    return Step(tmp_path)


def test_static_scans_get_read_only_source_without_docker_access(step: Step) -> None:
    """Static scans have no reason to control the runner's daemon."""
    completed = step.run()

    assert completed.returncode == 0, completed.stderr
    assert step.warden_args() == ["--dast", "disabled"]
    assert f"{step.workspace}:/src:ro" in step.docker_args()
    assert "--group-add" not in step.docker_args()
    assert "docker.sock" not in " ".join(step.docker_args())


def test_the_url_and_strict_inputs_become_flags(step: Step) -> None:
    step.run(url="https://example.com", strict="false")

    assert step.warden_args() == [
        "--url",
        "https://example.com",
        "--no-strict",
        "--dast",
        "required",
    ]
    assert "--group-add" in step.docker_args()


def test_the_strict_input_defaults_to_true() -> None:
    """The input's default is what a workflow that never names `strict` gets; with `"false"`
    there, a scanner that left no usable report passed the gate."""
    text = ACTION_YML.read_text(encoding="utf-8")
    strict_input = text[text.index("  strict:\n") : text.index("  upload-artifact:")]

    assert '    default: "true"\n' in strict_input


@pytest.mark.parametrize("value", ["true", "True", "TRUE", ""])
def test_strict_is_on_for_the_spellings_of_true_and_for_an_empty_value(
    step: Step, value: str
) -> None:
    """Strict is Warden's default, so the step passes no flag; an empty value, such as an unset
    repository variable, keeps the gate closed rather than opening it."""
    step.run(strict=value)

    assert step.warden_args() == ["--dast", "disabled"]


@pytest.mark.parametrize("value", ["false", "False", "FALSE"])
def test_strict_is_off_for_the_spellings_of_false(step: Step, value: str) -> None:
    step.run(strict=value)

    assert step.warden_args() == ["--no-strict", "--dast", "disabled"]


@pytest.mark.parametrize("value", ["yes", "1", "on", " true", "truee"])
def test_a_strict_value_that_is_neither_true_nor_false_is_an_error_not_a_silent_off(
    step: Step, value: str
) -> None:
    """A gate that quietly runs with `--no-strict` because of a spelling would fail open."""
    completed = step.run(strict=value)

    assert completed.returncode == 1
    assert "The strict input must be true or false" in completed.stdout
    assert not step.docker_log.exists()


def test_a_config_from_outside_the_checkout_is_mounted_read_only_and_used(step: Step) -> None:
    config = step.outside / "warden.yaml"
    config.write_text("tools:\n  zap: false\n", encoding="utf-8")

    completed = step.run(config=str(config))

    assert completed.returncode == 0, completed.stderr
    assert f"{config.resolve()}:/warden-config.yaml:ro" in step.docker_args()
    assert step.warden_args() == [
        "--config",
        "/warden-config.yaml",
        "--strict-config",
        "--dast",
        "disabled",
    ]


def test_a_config_inside_the_checkout_is_refused_before_anything_runs(step: Step) -> None:
    config = step.workspace / ".warden.yaml"
    config.write_text("tools:\n  trivy: false\n", encoding="utf-8")

    completed = step.run(config=str(config))

    assert completed.returncode == 1
    assert "must point outside the checked-out workspace" in completed.stdout
    assert not step.docker_log.exists()


def test_a_symlink_that_leads_into_the_checkout_is_refused_too(step: Step) -> None:
    real = step.workspace / "policy.yaml"
    real.write_text("tools:\n  trivy: false\n", encoding="utf-8")
    link = step.outside / "looks-outside.yaml"
    symlink_or_skip(link, real)

    completed = step.run(config=str(link))

    assert completed.returncode == 1
    assert not step.docker_log.exists()


def test_a_config_that_is_not_a_file_is_refused(step: Step) -> None:
    completed = step.run(config=str(step.outside / "missing.yaml"))

    assert completed.returncode == 1
    assert "does not name a file" in completed.stdout
    assert not step.docker_log.exists()


def test_a_config_in_a_directory_that_does_not_exist_gets_the_annotation_too(step: Step) -> None:
    completed = step.run(config=str(step.outside / "no" / "such" / "warden.yaml"))

    assert completed.returncode == 1
    assert "does not name a file" in completed.stdout
    assert not step.docker_log.exists()


def test_a_workspace_that_is_itself_a_symlink_does_not_hide_a_config_inside_it(
    step: Step, tmp_path: Path
) -> None:
    config = step.workspace / "policy.yaml"
    config.write_text("tools:\n  trivy: false\n", encoding="utf-8")
    link = tmp_path / "workspace-link"
    symlink_or_skip(link, step.workspace)
    step.github_workspace = link

    completed = step.run(config=str(config))

    assert completed.returncode == 1
    assert "must point outside the checked-out workspace" in completed.stdout
    assert not step.docker_log.exists()


def test_a_directory_whose_name_only_starts_like_the_workspace_is_outside_it(
    step: Step, tmp_path: Path
) -> None:
    """`/work` is not `/workspace`: the prefix test must stop at a path separator."""
    short = tmp_path / "work"
    short.mkdir()
    step.github_workspace = short  # `workspace` (the fixture's directory) starts with `work`
    config = step.workspace / "warden.yaml"
    config.write_text("tools:\n  zap: false\n", encoding="utf-8")

    completed = step.run(config=str(config))

    assert completed.returncode == 0, completed.stdout
    assert step.warden_args() == [
        "--config",
        "/warden-config.yaml",
        "--strict-config",
        "--dast",
        "disabled",
    ]


def test_the_upload_step_does_not_publish_hidden_files() -> None:
    """Use a single explicit output path so hidden-file defaults cannot expose raw reports."""
    text = ACTION_YML.read_text(encoding="utf-8")
    upload = text[text.index("- name: Upload reports") :]
    assert "github.workspace" not in upload and ".security_reports" not in upload
    assert "path: ${{ steps.audit.outputs.report }}" in upload
    assert (
        'default: "false"'
        in text[text.index("  upload-artifact:") : text.index("  artifact-name:")]
    )


@pytest.mark.parametrize("status", [0, 1, 3])
def test_only_a_fresh_report_is_offered_for_upload(step: Step, status: int) -> None:
    """An operational failure and a blocking finding can both exit 1."""
    (step.workspace / "security_audit.json").write_text("stale")
    failed = step.run(status=status, write_report=False)
    assert failed.returncode == (status or 1)
    assert not step.output.exists()
    assert step.run(status=status).returncode == status
    report = Path(step.output.read_text().strip().removeprefix("report="))
    assert report.is_relative_to(step.outside)
    assert report.read_text().strip() == "{}"


def test_config_dast_requires_caller_authorization_and_an_external_file(step: Step) -> None:
    """A trusted policy file alone no longer grants socket access."""
    cfg = step.outside / "policy.yaml"
    cfg.write_text("target_url: https://example.test\n")
    assert step.run(config_dast="true").returncode == 1
    assert step.run(config=str(cfg)).returncode == 0
    assert "--group-add" not in step.docker_args()
    assert step.run(config=str(cfg), config_dast="true").returncode == 0
    assert "--strict-config" in step.warden_args()
    assert step.warden_args()[-2:] == ["--dast", "required"]
    assert "--group-add" in step.docker_args()
    assert any(arg.startswith("WARDEN_HOST_REPORT_DIR=") for arg in step.docker_args())


def test_action_has_a_finite_default_scanner_timeout(step: Step) -> None:
    """The default must reach the scanner even when the caller provides no inputs."""
    text = ACTION_YML.read_text(encoding="utf-8")
    timeout = text[text.index("  scanner-timeout:\n") : text.index("  max-report-bytes:\n")]
    assert '    default: "600"\n' in timeout
    assert "SCANNER_TIMEOUT: ${{ inputs.scanner-timeout }}" in text
    assert "MAX_REPORT_BYTES: ${{ inputs.max-report-bytes }}" in text
    assert step.run().returncode == 0
    assert step.warden_args() == ["--dast", "disabled"]


@pytest.mark.parametrize("timeout", ["45.5", "0", "", "1 --no-strict"])
def test_action_passes_limits_as_single_values_for_cli_validation(step: Step, timeout: str) -> None:
    """A malformed override must never add a second option or omit the timeout."""
    assert step.run(scanner_timeout=timeout, max_report_bytes="1024").returncode == 0
    args = step.docker_args()
    assert args[args.index("sha256:example") + 5 :] == [
        f"--timeout={timeout}",
        "--max-report-bytes=1024",
        "--dast",
        "disabled",
    ]


def test_the_action_selects_registry_rules_by_default(step: Step) -> None:
    """Existing workflows must retain auto selection and local bundles must be opt-in."""
    text = ACTION_YML.read_text(encoding="utf-8")
    start = text.index("  semgrep-rules:\n")
    assert '    default: "auto"' in text[start : text.index("\n  scanner-timeout:", start)]
    assert "INPUT_SEMGREP_RULES: ${{ inputs.semgrep-rules }}" in text
    assert step.run().returncode == 0
    assert "--semgrep-rules" not in step.warden_args()


@pytest.mark.parametrize("with_config", [False, True])
def test_the_action_mounts_reviewed_semgrep_rules_read_only(step: Step, with_config: bool) -> None:
    """A trusted bundle can accompany the external policy without granting Docker access."""
    rules = step.outside / "reviewed rules.json"
    rules.write_text('{"rules":[{"id":"local"}]}')
    policy = step.outside / "policy.yaml"
    policy.write_text("")

    completed = step.run(semgrep_rules=str(rules), config=str(policy) if with_config else "")

    assert completed.returncode == 0, completed.stdout + completed.stderr
    args = step.docker_args()
    assert f"{rules}:/warden-semgrep.json:ro" in args
    assert "docker.sock" not in " ".join(args)
    expected = ["--config", "/warden-config.yaml", "--strict-config"] if with_config else []
    assert step.warden_args() == [
        *expected,
        "--semgrep-rules",
        "/warden-semgrep.json",
        "--dast",
        "disabled",
    ]
    assert (f"{policy}:/warden-config.yaml:ro" in args) == with_config


@pytest.mark.parametrize(
    "kind",
    [
        "empty",
        "missing",
        "directory",
        "checkout",
        "link-in",
        "link-out",
        "suffix",
        "colon",
        "newline",
    ],
)
def test_a_bad_semgrep_rules_input_never_falls_back_to_auto(step: Step, kind: str) -> None:
    """Fail before Docker even in advisory mode, without echoing workflow input."""
    rules = step.outside / "private.json"
    if kind == "directory":
        rules.mkdir()
    elif kind in {"checkout", "link-in", "link-out"}:
        inside = step.workspace / "private.json"
        if kind == "link-in":
            inside.write_text("{}")
            symlink_or_skip(rules, inside)
        elif kind == "link-out":
            rules.write_text("{}")
            symlink_or_skip(inside, rules)
            rules = inside
        else:
            rules = inside
            rules.write_text("{}")
    elif kind in {"suffix", "colon", "newline"}:
        name = {"suffix": "private.yaml", "colon": "private:x.json", "newline": "private\nx.json"}
        rules = step.outside / name[kind]
        rules.write_text("{}")

    completed = step.run(semgrep_rules="" if kind == "empty" else str(rules), strict="false")

    assert completed.returncode == 1
    assert "semgrep-rules" in completed.stdout
    assert "private" not in completed.stdout + completed.stderr
    assert not step.docker_log.exists()
    assert not step.output.exists()


@pytest.mark.parametrize("field", ["config", "semgrep_rules"])
def test_policy_mounts_require_a_resolvable_workspace(step: Step, field: str) -> None:
    """An unresolved workspace cannot establish whether a policy comes from the checkout."""
    step.github_workspace = step.workspace / "missing"
    policy = step.outside / "policy.json"
    policy.write_text("{}")
    completed = (
        step.run(config=str(policy)) if field == "config" else step.run(semgrep_rules=str(policy))
    )

    assert completed.returncode == 1
    assert "workspace" in completed.stdout
    assert not step.docker_log.exists()


def test_a_trailing_newline_cannot_change_which_config_gets_mounted(step: Step) -> None:
    """Shell command substitution used to strip the newline and select the other policy."""
    (step.outside / "policy.yaml").write_text("")
    config = step.outside / "policy.yaml\n"
    config.write_text("tools:\n  zap: false\n")

    completed = step.run(config=str(config))

    assert completed.returncode == 1
    assert "unsupported mount path" in completed.stdout
    assert not step.docker_log.exists()
