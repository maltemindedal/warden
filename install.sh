#!/usr/bin/env bash
set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UV_BIN_DIR="$HOME/.local/bin"

# What gets downloaded is pinned, and the scanner archives are checked against the SHA-256 of the
# release. Keep these in step with the Dockerfile, which pins the same versions.
UV_VERSION="0.13.15"
TRIVY_VERSION="0.74.0"
GITLEAKS_VERSION="8.30.1"

echo -e "${CYAN}Installing Warden...${NC}"

OS="$(uname -s)"
case "$OS" in
	Linux*)  OS_TYPE="Linux" ;;
	Darwin*)
		if [ "$(uname -m)" = "x86_64" ]; then
			translated=""
			if probe="$(sysctl -n sysctl.proc_translated 2>/dev/null)"; then
				translated="$probe"
			fi
			echo "Intel Macs are not supported. Apple Silicon (arm64) is supported."
			if [ "$translated" = "1" ]; then
				echo "Rerun this command from a native arm64 terminal."
			fi
			exit 1
		fi
		OS_TYPE="Mac"
		;;
	*)       echo -e "${RED}Unsupported OS: $OS${NC}"; exit 1 ;;
esac
echo "   Detected: $OS_TYPE"

# Verify uv itself before extracting it. Static Linux builds work without a libc probe.
install_uv() (
	local asset archive expected digest dir
	case "$OS_TYPE/$(uname -m)" in
		Mac/arm64|Mac/aarch64) asset="uv-aarch64-apple-darwin.tar.gz:fd5de59c5e2bb987ee79ecfc4176973a0ad0befa8a8833e2dbf09a17678a6c21" ;;
		Linux/x86_64|Linux/amd64) asset="uv-x86_64-unknown-linux-musl.tar.gz:9312d81a64fc84137f4dadcd7159dbe5d646abb5d1d409a7f3c5a3ba2f6eed3b" ;;
		Linux/aarch64|Linux/arm64) asset="uv-aarch64-unknown-linux-musl.tar.gz:eab6756903bfbaf27015064efa62cf673666824af90cae099f5ba309005fd133" ;;
		*) echo "No pinned uv archive for this platform. Install uv first." >&2; exit 1 ;;
	esac
	archive="${asset%:*}"
	expected="${asset##*:}"
	mkdir -p "$UV_BIN_DIR"
	dir="$(mktemp -d "$UV_BIN_DIR/.warden-uv.XXXXXXXX")"
	trap 'rm -rf "$dir"' EXIT
	curl -fsSL "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/$archive" -o "$dir/uv.tar.gz"
	if command -v sha256sum >/dev/null 2>&1; then
		digest="$(sha256sum < "$dir/uv.tar.gz")"
	else
		digest="$(shasum -a 256 < "$dir/uv.tar.gz")"
	fi
	if [ "${digest%% *}" != "$expected" ]; then
		echo "uv archive checksum mismatch. Stopping installation." >&2
		exit 1
	fi
	tar -xzf "$dir/uv.tar.gz" -C "$dir" "${archive%.tar.gz}/uv"
	ln "$dir/${archive%.tar.gz}/uv" "$UV_BIN_DIR/uv"
)

CALLER_PATH="$PATH"
export PATH="$UV_BIN_DIR:$PATH"
if ! command -v uv >/dev/null 2>&1; then
	echo -e "${YELLOW}   -> Installing uv...${NC}"
	install_uv
fi

# Where the Linux scanner binaries go. Prefer the system directory, escalate if
# we cannot write it, and fall back to the user's own bin directory when there
# is no sudo either. This keeps an unprivileged install working.
BIN_DIR="/usr/local/bin"
SUDO=""
if [ "$OS_TYPE" = "Linux" ] && [ ! -w "$BIN_DIR" ]; then
	if command -v sudo >/dev/null 2>&1; then
		SUDO="sudo"
	else
		BIN_DIR="$UV_BIN_DIR"
		mkdir -p "$BIN_DIR"
		echo -e "${YELLOW}   -> No write access to /usr/local/bin and no sudo; using $BIN_DIR.${NC}"
	fi
fi

# Trivy and Gitleaks publish per-architecture archives; match the Dockerfile's mapping.
case "$(uname -m)" in
	x86_64|amd64)
		TRIVY_ARCH="Linux-64bit"
		TRIVY_SHA256="2ae6fe3ee734b7fdf11335663e18c75ea12dccc76062f09f164a3b0f8be4371a"
		GITLEAKS_ARCH="linux_x64"
		GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
		;;
	aarch64|arm64)
		TRIVY_ARCH="Linux-ARM64"
		TRIVY_SHA256="b94ce1976bbf3c15b514b605ee88be7c6d94a29be2302847ff01cb794d47aad5"
		GITLEAKS_ARCH="linux_arm64"
		GITLEAKS_SHA256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
		;;
	*)
		TRIVY_ARCH=""
		GITLEAKS_ARCH=""
		;;
esac

# Download to a file, and keep it only if its SHA-256 is the expected one.
fetch_verified() {
	local url="$1" expected="$2" dest="$3"
	curl -fsSL "$url" -o "$dest" || return 1
	if ! echo "$expected  $dest" | sha256sum -c - >/dev/null 2>&1; then
		echo -e "${RED}   $url does not match its expected checksum; not installing it.${NC}"
		rm -f "$dest"
		return 1
	fi
}

install_trivy() {
	if [ "$OS_TYPE" = "Mac" ]; then
		if ! command -v brew >/dev/null 2>&1; then
			echo -e "${RED}   Homebrew not found. Please install Trivy manually: https://trivy.dev${NC}"
			return 0
		fi
		brew install trivy
		return 0
	fi

	if [ -z "$TRIVY_ARCH" ]; then
		echo -e "${RED}   No Trivy build for $(uname -m). Install it manually: https://trivy.dev${NC}"
		return 0
	fi

	local archive
	archive="$(mktemp)"
	fetch_verified \
		"https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz" \
		"$TRIVY_SHA256" "$archive" || {
		rm -f "$archive"
		return 1
	}
	# --no-same-owner: as root, tar would otherwise keep the owner recorded in the archive, and a
	# scanner binary in a system directory would belong to an unrelated user id.
	$SUDO tar -xz --no-same-owner -C "$BIN_DIR" -f "$archive" trivy || {
		rm -f "$archive"
		return 1
	}
	rm -f "$archive"
}

install_gitleaks() {
	if [ "$OS_TYPE" = "Mac" ]; then
		if ! command -v brew >/dev/null 2>&1; then
			echo -e "${RED}   Homebrew not found. Please install Gitleaks manually: https://github.com/gitleaks/gitleaks${NC}"
			return 0
		fi
		brew install gitleaks
		return 0
	fi

	if [ -z "$GITLEAKS_ARCH" ]; then
		echo -e "${RED}   No Gitleaks build for $(uname -m). Install it manually: https://github.com/gitleaks/gitleaks${NC}"
		return 0
	fi

	local archive
	archive="$(mktemp)"
	fetch_verified \
		"https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${GITLEAKS_ARCH}.tar.gz" \
		"$GITLEAKS_SHA256" "$archive" || {
		rm -f "$archive"
		return 1
	}
	# --no-same-owner: as root, tar would otherwise keep the owner recorded in the archive, and a
	# scanner binary in a system directory would belong to an unrelated user id.
	$SUDO tar -xz --no-same-owner -C "$BIN_DIR" -f "$archive" gitleaks || {
		rm -f "$archive"
		return 1
	}
	rm -f "$archive"
}

# A scanner that fails to install is a warning, not a fatal error: Warden runs
# without it and reports the tool as skipped.
echo -e "${CYAN}[*] Checking dependency tools...${NC}"
if ! command -v trivy >/dev/null 2>&1; then
	echo -e "${YELLOW}   -> Installing Trivy...${NC}"
	install_trivy || echo -e "${RED}   Trivy install failed. Warden will report it as unavailable.${NC}"
else
	echo -e "${GREEN}   -> Trivy already installed.${NC}"
fi

if ! command -v gitleaks >/dev/null 2>&1; then
	echo -e "${YELLOW}   -> Installing Gitleaks...${NC}"
	install_gitleaks || echo -e "${RED}   Gitleaks install failed. Warden will report it as unavailable.${NC}"
else
	echo -e "${GREEN}   -> Gitleaks already installed.${NC}"
fi

echo -e "${CYAN}[*] Installing Warden with uv...${NC}"
uv python install 3.11
uv tool install --force --python 3.11 --overrides "$SCRIPT_DIR/uv-tool-overrides.txt" -e "$SCRIPT_DIR"

# These are unset in a non-interactive shell, so every read needs a default.
# Without one, `set -u` would abort the script before it finishes.
LOGIN_SHELL="${SHELL:-}"
if [ -n "${ZSH_VERSION:-}" ] || [ "${LOGIN_SHELL##*/}" = "zsh" ]; then
	SHELL_RC="$HOME/.zshrc"
elif [ -n "${BASH_VERSION:-}" ] || [ "${SHELL:-}" = "/bin/bash" ]; then
	SHELL_RC="$HOME/.bashrc"
else
	SHELL_RC="$HOME/.profile"
fi

# What counts as the profile already putting the directory on PATH: the line uv's own installer
# writes (`. "$HOME/.local/bin/env"`, late-bound) or an `export PATH=` line, like the one below.
# A comment or an unrelated command that merely mentions the directory does not.
PROFILE_PATH_LINE='^[[:space:]]*((\.|source)[[:space:]].*\.local/bin/env|export[[:space:]]+PATH=.*\.local/bin)'

if [[ ":$CALLER_PATH:" == *":$UV_BIN_DIR:"* ]]; then
	echo -e "${GREEN}uv tool bin directory is already on PATH.${NC}"
elif grep -qsE "$PROFILE_PATH_LINE" "$SHELL_RC"; then
	echo -e "${YELLOW}$SHELL_RC already adds '$UV_BIN_DIR' to your PATH.${NC}"
	echo -e "${YELLOW}Restart your terminal or run: source $SHELL_RC${NC}"
else
	echo -e "${CYAN}[*] Adding '$UV_BIN_DIR' to your PATH...${NC}"
	if {
		echo ""
		echo "# Warden and uv tools"
		echo "export PATH=\"$UV_BIN_DIR:\$PATH\""
	} >> "$SHELL_RC"; then
		echo -e "${GREEN}Added to $SHELL_RC${NC}"
		echo -e "${YELLOW}Restart your terminal or run: source $SHELL_RC${NC}"
	else
		echo -e "${YELLOW}Could not write to $SHELL_RC. Add '$UV_BIN_DIR' to your PATH yourself.${NC}"
	fi
fi

echo ""
echo -e "${GREEN}Installation complete!${NC}"
echo -e "Run ${CYAN}warden${NC} from any project directory to start a security audit."
