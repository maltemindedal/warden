#!/usr/bin/env python3
"""Sync uv versions and GitHub release archive digests in both installers.

Dependabot bumps the `FROM ghcr.io/astral-sh/uv:<version>@sha256:...` line
and cannot edit the installers. Run this after such a bump:

    python3 tools/sync_pins.py          rewrite the installers (idempotent)
    python3 tools/sync_pins.py --check  report drift, exit 1, change nothing

Only a uv version change downloads release metadata. Review the resulting
digests. Trivy and Gitleaks pins still need separate manual updates.
"""

from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
from collections.abc import Callable
from pathlib import Path
from urllib.request import HTTPSHandler, OpenerDirector, Request

ROOT = Path(__file__).resolve().parents[1]
COMMAND = "python3 tools/sync_pins.py"

DOCKERFILE_UV = re.compile(
    r"^FROM ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}\b", re.MULTILINE
)
INSTALLER_PINS = {
    "install.sh": re.compile(r'^(UV_VERSION=")([^"\s]+)(")', re.MULTILINE),
    "install.ps1": re.compile(r'^(\$UvVersion = ")([^"\s]+)(")', re.MULTILINE),
}


def dockerfile_uv_version(root: Path) -> str:
    matches = DOCKERFILE_UV.findall((root / "Dockerfile").read_text(encoding="utf-8"))
    if len(matches) != 1:
        raise SystemExit(f"Dockerfile has {len(matches)} pinned uv FROM lines, expected 1")
    return str(matches[0])


ARCHIVE = re.compile(r"(uv-[a-z0-9_-]+\.(?:tar\.gz|zip)):([0-9a-f]{64})")


def release_digests(version: str) -> dict[str, str]:
    """Only a version change needs the upstream release. Tests and --check stay offline."""
    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    # Only HTTPS to the release endpoint. Do not follow redirects or use proxy settings.
    opener = OpenerDirector()
    opener.add_handler(HTTPSHandler(context=context))
    request = Request(
        f"https://api.github.com/repos/astral-sh/uv/releases/tags/{version}",
        headers={"User-Agent": "warden-sync-pins"},
    )
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise SystemExit(f"Could not read uv {version} release (HTTP {response.status})")
        release = json.load(response)
    if release["tag_name"] != version or release["draft"] or release["prerelease"]:
        raise SystemExit(f"Expected a published uv {version} release")
    return {
        asset["name"]: asset["digest"].removeprefix("sha256:")
        for asset in release["assets"]
        if re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or "")
    }


def sync(
    root: Path,
    *,
    write: bool,
    fetch: Callable[[str], dict[str, str]] = release_digests,
) -> list[str]:
    """Validate all updates before rewriting either installer."""
    version = dockerfile_uv_version(root)
    problems: list[str] = []
    changes: dict[Path, str] = {}
    digests: dict[str, str] | None = None
    for name, pattern in INSTALLER_PINS.items():
        path = root / name
        with path.open(encoding="utf-8", newline="") as handle:
            text = handle.read()
        found = pattern.findall(text)
        if len(found) != 1:
            raise SystemExit(f"{name} has {len(found)} uv pin lines, expected 1")
        archives = ARCHIVE.findall(text)
        if len(archives) != 3 or len({asset for asset, _ in archives}) != 3:
            raise SystemExit(f"{name} must pin three distinct uv archives")
        if found[0][1] == version:
            continue
        problems.append(f"{name} pins uv {found[0][1]}, the Dockerfile pins {version}")
        if write:
            if digests is None:
                digests = fetch(version)
            for archive, old in archives:
                digest = digests.get(archive)
                if digest is None or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise SystemExit(f"Missing SHA-256 for {archive} in uv {version}")
                text = text.replace(f"{archive}:{old}", f"{archive}:{digest}")
            changes[path] = pattern.sub(rf"\g<1>{version}\g<3>", text)
    for path, fixed in changes.items():
        path.write_text(fixed, encoding="utf-8", newline="")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--check", action="store_true", help="report drift and exit 1")
    args = parser.parse_args(argv)
    try:
        problems = sync(ROOT, write=not args.check)
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"Could not sync uv pins: {error}") from None
    for line in problems:
        print(line)
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
