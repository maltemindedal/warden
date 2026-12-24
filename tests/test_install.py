from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path
from urllib.request import BaseHandler, Request

import pytest

import sync_pins
from fakes import skip_unless_executable, symlink_or_skip

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO_ROOT / "install.sh"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="runs the bash installer")


@pytest.fixture
def stubs(tmp_path: Path) -> Path:
    """Stand-ins for every tool install.sh looks for, so it installs and downloads nothing."""
    stub_dir = tmp_path / "stubs"
    stub_dir.mkdir()
    for name in ("uv", "trivy", "gitleaks"):
        stub = stub_dir / name
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
    skip_unless_executable(stub_dir / "uv")
    return stub_dir


def _run_install(
    home: Path,
    stubs: Path,
    *,
    login_shell: str = "/bin/bash",
    path_prefix: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(INSTALL_SH)],
        capture_output=True,
        check=False,
        cwd=home,
        env={
            "HOME": str(home),
            "SHELL": login_shell,
            "PATH": f"{path_prefix}{stubs}:/usr/bin:/bin",
        },
        text=True,
        timeout=60,
    )


def _install(
    home: Path, stubs: Path, *, login_shell: str = "/bin/bash", path_prefix: str = ""
) -> str:
    completed = _run_install(home, stubs, login_shell=login_shell, path_prefix=path_prefix)
    completed.check_returncode()
    return completed.stdout


_INTEL_MAC = "Intel Macs are not supported. Apple Silicon (arm64) is supported."
_NATIVE_ARM = "Rerun this command from a native arm64 terminal."


def _write_executable(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _stub_host(stubs: Path, *, kernel: str, machine: str, translated: str | None) -> None:
    _write_executable(
        stubs,
        "uname",
        "#!/bin/sh\n"
        'case "$1" in\n'
        f'\t-s) echo "{kernel}" ;;\n'
        f'\t-m) echo "{machine}" ;;\n'
        "\t*) exit 1 ;;\n"
        "esac\n",
    )
    if translated is None:
        body = "#!/bin/sh\nexit 1\n"
    else:
        body = (
            "#!/bin/sh\n"
            '[ "$1" = "-n" ] && [ "$2" = "sysctl.proc_translated" ] || exit 1\n'
            f'echo "{translated}"\n'
        )
    _write_executable(stubs, "sysctl", body)


def _log_stub(stubs: Path, name: str, log: Path) -> None:
    _write_executable(
        stubs,
        name,
        f'#!/bin/sh\nprintf "%s\\n" "{name}" "$@" >> "{log}"\n',
    )


def _run_warden(stubs: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "warden.sh"), *args],
        capture_output=True,
        check=False,
        cwd=stubs.parent,
        env={"PATH": f"{stubs}:/usr/bin:/bin"},
        text=True,
        timeout=30,
    )


def test_the_uv_bin_dir_is_added_to_the_profile_once_when_it_is_not_on_path(
    tmp_path: Path, stubs: Path
) -> None:
    """The check used to look at a PATH the script had already extended, so it never wrote."""
    home = tmp_path / "home"
    home.mkdir()

    first = _install(home, stubs)
    second = _install(home, stubs)

    profile = (home / ".bashrc").read_text(encoding="utf-8")
    assert "Adding" in first
    assert profile.count("export PATH=") == 1
    assert f'export PATH="{home}/.local/bin:$PATH"' in profile
    assert "Adding" not in second
    assert "Restart your terminal" in second


def test_nothing_is_written_when_the_uv_bin_dir_is_already_on_the_callers_path(
    tmp_path: Path, stubs: Path
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    output = _install(home, stubs, path_prefix=f"{home}/.local/bin:")

    profiles = (".bashrc", ".zshrc", ".profile")
    assert not any((home / name).exists() for name in profiles)
    assert "already on PATH" in output


def test_the_line_uvs_own_installer_writes_is_not_duplicated(tmp_path: Path, stubs: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    uv_line = '. "$HOME/.local/bin/env"\n'
    (home / ".bashrc").write_text(uv_line, encoding="utf-8")

    output = _install(home, stubs)

    assert (home / ".bashrc").read_text(encoding="utf-8") == uv_line
    assert "already on PATH" not in output
    assert "Restart your terminal" in output


@pytest.mark.parametrize(
    "unrelated",
    [
        '# export PATH="$HOME/.local/bin:$PATH"  (removed)\n',
        'eval "$(~/.local/bin/mise activate bash)"\n',
        "alias u=~/.local/bin/uv\n",
    ],
)
def test_a_profile_line_that_only_mentions_the_directory_does_not_stop_it_being_added(
    tmp_path: Path, stubs: Path, unrelated: str
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bashrc").write_text(unrelated, encoding="utf-8")

    _install(home, stubs)

    profile = (home / ".bashrc").read_text(encoding="utf-8")
    assert profile.startswith(unrelated)
    assert f'\nexport PATH="{home}/.local/bin:$PATH"\n' in profile


def test_a_profile_that_cannot_be_written_does_not_fail_the_install(
    tmp_path: Path, stubs: Path
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bashrc").mkdir()

    output = _install(home, stubs)

    assert "Could not write to" in output
    assert "Installation complete!" in output


def test_a_zsh_login_shell_gets_zshrc_wherever_zsh_is_installed(
    tmp_path: Path, stubs: Path
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    _install(home, stubs, login_shell="/usr/bin/zsh")

    assert (home / ".zshrc").is_file()
    assert not (home / ".bashrc").exists()


@pytest.mark.parametrize("installer", ["install.sh", "install.ps1"])
def test_the_native_installer_reaches_uv_without_docker(
    tmp_path: Path, stubs: Path, installer: str
) -> None:
    """Keep the host's Docker CLI off PATH even on CI runners that ship it in /usr/bin."""
    log = tmp_path / "calls.log"
    _log_stub(stubs, "uv", log)
    if installer == "install.ps1":
        pwsh = shutil.which("pwsh")
        if pwsh is None:
            pytest.skip("the PowerShell installer needs pwsh")
        command = [pwsh, "-NoProfile", "-NonInteractive", "-File"]
    else:
        command = ["/bin/bash"]
        _stub_host(stubs, kernel="Linux", machine="x86_64", translated=None)
        for name in ("dirname", "grep", "mkdir"):
            executable = shutil.which(name)
            assert executable is not None
            symlink_or_skip(stubs / name, Path(executable))

    completed = subprocess.run(
        [*command, str(REPO_ROOT / installer)],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "PATH": str(stubs)},
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    calls = log.read_text(encoding="utf-8")
    assert "uv\ntool\ninstall\n" in calls
    assert f"\n--overrides\n{REPO_ROOT / 'uv-tool-overrides.txt'}\n" in calls


def test_native_and_locked_installs_require_the_patched_matcher() -> None:
    """uv tool install ignores project overrides, so both resolvers need the security floor."""
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    native = (REPO_ROOT / "uv-tool-overrides.txt").read_text(encoding="utf-8")
    requirement = "wcmatch>=13.0.0,<14"
    assert requirement in project["tool"]["uv"]["override-dependencies"]
    assert requirement in native.splitlines()


def test_install_sh_on_darwin_x86_64_exits_before_any_check_download_or_install(
    tmp_path: Path, stubs: Path
) -> None:
    """An Intel Mac used to reach uv and could then print PASS with a broken Semgrep."""
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "calls.log"
    _stub_host(stubs, kernel="Darwin", machine="x86_64", translated=None)
    _log_stub(stubs, "uv", log)

    refused = _run_install(home, stubs)

    assert refused.returncode == 1
    assert _INTEL_MAC in refused.stdout
    assert _NATIVE_ARM not in refused.stdout
    assert "Detected:" not in refused.stdout
    assert "Installation complete!" not in refused.stdout
    assert not log.exists()


def test_install_sh_on_darwin_x86_64_under_rosetta_names_a_native_terminal(
    tmp_path: Path, stubs: Path
) -> None:
    """A Rosetta shell reports x86_64 and would install the same broken Semgrep sdist."""
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "calls.log"
    _stub_host(stubs, kernel="Darwin", machine="x86_64", translated="1")
    _log_stub(stubs, "uv", log)

    refused = _run_install(home, stubs)

    assert refused.returncode == 1
    assert refused.stdout.index(_INTEL_MAC) < refused.stdout.index(_NATIVE_ARM)
    assert "Detected:" not in refused.stdout
    assert not log.exists()


def test_install_sh_on_darwin_arm64_gets_past_the_os_check(tmp_path: Path, stubs: Path) -> None:
    """Apple Silicon still installs. A failing sysctl on PATH must not abort that path."""
    home = tmp_path / "home"
    home.mkdir()
    _stub_host(stubs, kernel="Darwin", machine="arm64", translated=None)

    output = _install(home, stubs)

    assert "Detected: Mac" in output
    assert _INTEL_MAC not in output
    assert "Installation complete!" in output


def test_install_sh_on_linux_x86_64_still_installs(tmp_path: Path, stubs: Path) -> None:
    """The Linux x86_64 archive map is a tarball name, not a support refusal."""
    home = tmp_path / "home"
    home.mkdir()
    _stub_host(stubs, kernel="Linux", machine="x86_64", translated=None)

    output = _install(home, stubs)

    assert "Detected: Linux" in output
    assert _INTEL_MAC not in output
    assert "Installation complete!" in output


def test_warden_sh_on_darwin_x86_64_exits_without_calling_uv(tmp_path: Path, stubs: Path) -> None:
    """The launcher installs Semgrep through `uv run`, so it stops on the same hosts."""
    log = tmp_path / "calls.log"
    _stub_host(stubs, kernel="Darwin", machine="x86_64", translated=None)
    for name in ("uv", "python3", "python"):
        _log_stub(stubs, name, log)

    refused = _run_warden(stubs, "--url", "http://x")

    assert refused.returncode == 1
    assert _INTEL_MAC in refused.stdout
    assert _NATIVE_ARM not in refused.stdout
    assert not log.exists()


def test_warden_sh_on_darwin_x86_64_under_rosetta_uses_the_same_message(
    tmp_path: Path, stubs: Path
) -> None:
    """The launcher tells a translated shell to rerun from a native arm64 terminal."""
    log = tmp_path / "calls.log"
    _stub_host(stubs, kernel="Darwin", machine="x86_64", translated="1")
    for name in ("uv", "python3", "python"):
        _log_stub(stubs, name, log)

    refused = _run_warden(stubs, "--url", "http://x")

    assert refused.returncode == 1
    assert refused.stdout.index(_INTEL_MAC) < refused.stdout.index(_NATIVE_ARM)
    assert not log.exists()


def _fetch_verified(
    tmp_path: Path, *, served: bytes | None, expected: str
) -> tuple[int, str, Path]:
    """Run install.sh's own `fetch_verified` with a `curl` that serves `served` (or fails)."""
    text = INSTALL_SH.read_text(encoding="utf-8")
    start = text.index("fetch_verified() {")
    function = text[start : text.index("\n}\n", start) + 3]
    stub_dir = tmp_path / "curl-stub"
    stub_dir.mkdir()
    source = tmp_path / "served.bin"
    if served is not None:
        source.write_bytes(served)
    curl = stub_dir / "curl"
    curl.write_text(
        f'#!/bin/sh\n[ -f "{source}" ] || exit 22\ncp "{source}" "$4"\n', encoding="utf-8"
    )
    curl.chmod(0o755)
    dest = tmp_path / "downloaded.tgz"
    completed = subprocess.run(
        [
            "bash",
            "-c",
            f'RED=""; NC=""; {function}\nfetch_verified https://example.invalid/x "$1" "$2"',
            "bash",
            expected,
            str(dest),
        ],
        capture_output=True,
        check=False,
        env={"PATH": f"{stub_dir}:/usr/bin:/bin"},
        text=True,
        timeout=60,
    )
    return completed.returncode, completed.stdout, dest


needs_sha256sum = pytest.mark.skipif(
    shutil.which("sha256sum", path="/usr/bin:/bin") is None,
    reason="the Linux download path uses sha256sum, and the script under test gets /usr/bin:/bin",
)


@needs_sha256sum
def test_a_download_whose_checksum_matches_is_kept(tmp_path: Path) -> None:
    payload = b"a release archive"
    digest = (
        subprocess.run(["sha256sum"], input=payload, capture_output=True, check=True)
        .stdout.split()[0]
        .decode()
    )

    returncode, _, dest = _fetch_verified(tmp_path, served=payload, expected=digest)

    assert returncode == 0
    assert dest.read_bytes() == payload


@needs_sha256sum
def test_a_download_whose_checksum_does_not_match_is_removed_and_refused(tmp_path: Path) -> None:
    returncode, output, dest = _fetch_verified(tmp_path, served=b"tampered", expected="0" * 64)

    assert returncode == 1
    assert "does not match its expected checksum" in output
    assert not dest.exists()


@needs_sha256sum
def test_a_download_that_fails_is_refused(tmp_path: Path) -> None:
    returncode, _, dest = _fetch_verified(tmp_path, served=None, expected="0" * 64)

    assert returncode != 0
    assert not dest.exists()


def _pins(text: str, pattern: str) -> list[str]:
    return [str(pin) for pin in re.findall(pattern, text)]


def test_the_installer_and_the_dockerfile_pin_the_same_versions_and_digests() -> None:
    """They are edited by hand, so nothing else keeps two copies of a digest in step."""
    docker = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    install = INSTALL_SH.read_text(encoding="utf-8")

    for name in ("TRIVY", "GITLEAKS"):
        assert _pins(docker, rf"ARG {name}_VERSION=(\S+)") == _pins(
            install, rf'^{name}_VERSION="(\S+)"'.replace("^", "(?m)^")
        )
        assert _pins(docker, rf"ARG {name}_SHA256_(?:AMD64|ARM64)=([0-9a-f]{{64}})") == _pins(
            install, rf'{name}_SHA256="([0-9a-f]{{64}})"'
        )
    assert len(_pins(install, r'TRIVY_SHA256="([0-9a-f]{64})"')) == 2


def test_the_runtime_image_tracks_python_311_slim_trixie() -> None:
    """Follow base updates without changing the Python minor or Debian release."""
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    stages = re.findall(r"(?im)^FROM[ \t]+(.+)$", dockerfile)
    assert stages[-1] == "python:3.11-slim-trixie"


def test_the_uv_pins_in_the_dockerfile_and_both_installers_agree() -> None:
    """Dependabot bumps the Dockerfile alone; the failure names the command that fixes it."""
    problems = sync_pins.sync(REPO_ROOT, write=False)

    assert not problems, "\n".join([*problems, f"Fix: run `{sync_pins.COMMAND}` and commit."])


def test_the_release_lookup_verifies_github_and_rejects_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the real TLS settings and request construction while serving an offline redirect."""

    class Redirect(io.BytesIO):
        status = 302

    class OfflineHTTPS(BaseHandler):
        def __init__(self, *, context: ssl.SSLContext) -> None:
            self.context = context

        def https_open(self, request: Request) -> Redirect:
            assert self.context.verify_mode == ssl.CERT_REQUIRED
            assert self.context.check_hostname
            assert (
                request.full_url == "https://api.github.com/repos/astral-sh/uv/releases/tags/1.2.3"
            )
            assert request.timeout == 30
            return Redirect()

    monkeypatch.setattr(sync_pins, "HTTPSHandler", OfflineHTTPS)
    with pytest.raises(SystemExit, match="HTTP 302"):
        sync_pins.release_digests("1.2.3")


def _uv_tree(root: Path, *, docker: str, sh: str, powershell: str) -> None:
    digest = "a" * 64
    (root / "Dockerfile").write_text(
        f"FROM ghcr.io/astral-sh/uv:{docker}@sha256:{digest} AS uv\n", encoding="utf-8"
    )
    for name, version in (("install.sh", sh), ("install.ps1", powershell)):
        original = (REPO_ROOT / name).read_text(encoding="utf-8")
        pin = sync_pins.INSTALLER_PINS[name]
        text = pin.sub(rf"\g<1>{version}\g<3>", original)
        (root / name).write_text(text, encoding="utf-8")


def test_sync_pins_copies_the_dockerfile_uv_version_into_both_installers_and_is_idempotent(
    tmp_path: Path,
) -> None:
    """A Dependabot-only Dockerfile bump used to need a hand edit of both installers."""
    _uv_tree(tmp_path, docker="0.13.7", sh="0.13.6", powershell="0.13.6")

    def fetch(version: str) -> dict[str, str]:
        assert version == "0.13.7"
        return {
            archive: "b" * 64
            for name in sync_pins.INSTALLER_PINS
            for archive, _ in sync_pins.ARCHIVE.findall((tmp_path / name).read_text())
        }

    first = sync_pins.sync(tmp_path, write=True, fetch=fetch)
    second = sync_pins.sync(tmp_path, write=True, fetch=lambda _: pytest.fail("unexpected fetch"))

    assert len(first) == 2
    assert second == []
    for name in sync_pins.INSTALLER_PINS:
        assert (tmp_path / name).read_text().count("b" * 64) == 3


def test_sync_pins_check_reports_drift_without_changing_a_file(tmp_path: Path) -> None:
    """The check mode backs the parity test, so it must never write."""
    _uv_tree(tmp_path, docker="0.13.7", sh="0.13.7", powershell="0.13.6")

    before = (tmp_path / "install.ps1").read_bytes()
    problems = sync_pins.sync(tmp_path, write=False)

    assert problems == ["install.ps1 pins uv 0.13.6, the Dockerfile pins 0.13.7"]
    assert (tmp_path / "install.ps1").read_bytes() == before


def _function_text(name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    start = text.index(f"{name}() {{")
    return text[start : text.index("\n}\n", start) + 3]


def _run_installer_function(
    tmp_path: Path, tool: str, *, archive: bytes, tar_fails: bool = False
) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    """Run install.sh's own `install_<tool>` with a `curl` that serves `archive`, and a `tar`
    that writes down its arguments and then runs the real one (or fails)."""
    stub_dir = tmp_path / "function-stubs"
    stub_dir.mkdir()
    served = tmp_path / "served.tgz"
    served.write_bytes(archive)
    curl = stub_dir / "curl"
    curl.write_text(f'#!/bin/sh\ncp "{served}" "$4"\n', encoding="utf-8")
    curl.chmod(0o755)
    tar_log = tmp_path / "tar-args.txt"
    tar = stub_dir / "tar"
    body = "exit 2" if tar_fails else 'exec "$REAL_TAR" "$@"'
    tar.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tar_log}"\n{body}\n', encoding="utf-8")
    tar.chmod(0o755)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    digest = (
        subprocess.run(["sha256sum"], input=archive, capture_output=True, check=True)
        .stdout.split()[0]
        .decode()
    )
    upper = tool.upper()
    script = (
        f'RED=""; YELLOW=""; NC=""; OS_TYPE=Linux; SUDO=""; BIN_DIR="{bin_dir}"\n'
        f'{upper}_ARCH=x; {upper}_VERSION=1.2.3; {upper}_SHA256="{digest}"\n'
        f"{_function_text('fetch_verified')}\n{_function_text(f'install_{tool}')}\n"
        f"install_{tool}"
    )
    completed = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        check=False,
        env={
            "PATH": f"{stub_dir}:/usr/bin:/bin",
            "REAL_TAR": shutil.which("tar", path="/usr/bin:/bin") or "tar",
        },
        text=True,
        timeout=60,
    )
    args = tar_log.read_text(encoding="utf-8").splitlines() if tar_log.exists() else []
    return completed, bin_dir, args


def _tool_archive(tool: str) -> bytes:
    """A gzip tarball holding `tool`, recorded as owned by an unrelated user id."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        payload = b"#!/bin/sh\nexit 0\n"
        member = tarfile.TarInfo(name=tool)
        member.size = len(payload)
        member.mode = 0o755
        member.uid = member.gid = 1001
        archive.addfile(member, io.BytesIO(payload))
    return buffer.getvalue()


@needs_sha256sum
@pytest.mark.parametrize("tool", ["trivy", "gitleaks"])
def test_a_scanner_is_extracted_without_the_owner_recorded_in_the_archive(
    tmp_path: Path, tool: str
) -> None:
    """As root, tar keeps the archive's uid: a system binary owned by user id 1001 or 501."""
    completed, bin_dir, tar_args = _run_installer_function(
        tmp_path, tool, archive=_tool_archive(tool)
    )

    assert completed.returncode == 0, completed.stdout
    assert "--no-same-owner" in tar_args
    installed = bin_dir / tool
    assert installed.is_file()
    if os.geteuid() == 0:
        assert installed.stat().st_uid == 0


@needs_sha256sum
@pytest.mark.parametrize("tool", ["trivy", "gitleaks"])
def test_a_failed_extraction_is_a_failed_install_so_the_warning_is_printed(
    tmp_path: Path, tool: str
) -> None:
    completed, bin_dir, tar_args = _run_installer_function(
        tmp_path, tool, archive=_tool_archive(tool), tar_fails=True
    )

    assert completed.returncode != 0
    assert not (bin_dir / tool).exists()
    assert not Path(tar_args[tar_args.index("-f") + 1]).exists()


@pytest.mark.parametrize("script", ["install.sh", "bin/warden", "bin/warden.sh"])
def test_the_installer_and_shell_launchers_keep_the_executable_bit(script: str) -> None:
    """Invoking a script through bash can hide a lost executable bit in the checkout."""
    assert (REPO_ROOT / script).stat().st_mode & stat.S_IXUSR


def test_a_missing_uv_archive_digest_blocks_both_installer_updates(tmp_path: Path) -> None:
    """A missing Windows asset must not leave the shell installer half upgraded."""
    _uv_tree(tmp_path, docker="0.13.7", sh="0.13.6", powershell="0.13.6")
    before = {name: (tmp_path / name).read_bytes() for name in sync_pins.INSTALLER_PINS}
    assets = sync_pins.ARCHIVE.findall(before["install.sh"].decode())
    with pytest.raises(SystemExit, match="Missing SHA-256"):
        sync_pins.sync(tmp_path, write=True, fetch=lambda _: dict(assets))
    for name, content in before.items():
        assert (tmp_path / name).read_bytes() == content


@pytest.mark.parametrize(
    ("kernel", "machine", "target"),
    [
        ("Linux", "x86_64", "x86_64-unknown-linux-musl"),
        ("Linux", "aarch64", "aarch64-unknown-linux-musl"),
        ("Darwin", "arm64", "aarch64-apple-darwin"),
    ],
)
@pytest.mark.parametrize("valid", [True, False])
def test_uv_is_verified_before_extraction_and_use(
    tmp_path: Path, stubs: Path, kernel: str, machine: str, target: str, valid: bool
) -> None:
    """Exercise the real bootstrap with a synthetic archive and no network or installed uv."""
    _stub_host(stubs, kernel=kernel, machine=machine, translated=None)
    (stubs / "uv").unlink()
    archive = tmp_path / f"uv-{target}.tar.gz"
    marker = tmp_path / "ran"
    payload = f'#!/bin/sh\necho "$1" >> "{marker}"\n'.encode()
    with tarfile.open(archive, "w:gz") as bundle:
        entry = tarfile.TarInfo(f"uv-{target}/uv")
        entry.mode = 0o755
        entry.size = len(payload)
        bundle.addfile(entry, io.BytesIO(payload))
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest() if valid else "0" * 64
    script = tmp_path / "install.sh"
    text = INSTALL_SH.read_text()
    old = dict(sync_pins.ARCHIVE.findall(text))[archive.name]
    script.write_text(text.replace(old, checksum))
    _write_executable(
        stubs,
        "curl",
        f'#!/bin/sh\ncase "$2" in */{archive.name}) cp "{archive}" "$4";; *) exit 22;; esac\n',
    )
    for tool in ("dirname", "mkdir", "mktemp", "cp", "rm", "ln", "grep", "tar", "gzip"):
        executable = shutil.which(tool)
        assert executable is not None
        symlink_or_skip(stubs / tool, Path(executable))
    hasher = "shasum" if kernel == "Darwin" else "sha256sum"
    binary = shutil.which(hasher)
    if binary is not None:
        symlink_or_skip(stubs / hasher, Path(binary))
    else:
        _write_executable(
            stubs,
            hasher,
            f"#!{sys.executable}\nimport hashlib,sys\n"
            "print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())\n",
        )
    result = subprocess.run(
        ["/bin/bash", str(script)],
        env={"HOME": str(tmp_path), "PATH": str(stubs)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    dest = tmp_path / ".local/bin"
    assert not list(dest.glob(".warden-uv.*"))
    if valid:
        assert result.returncode == 0, result.stderr
        assert marker.read_text().splitlines() == ["python", "tool"]
    else:
        assert result.returncode != 0 and "checksum mismatch" in result.stderr
        assert not marker.exists() and not (dest / "uv").exists()
