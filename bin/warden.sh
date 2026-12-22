#!/bin/bash
set -euo pipefail

# The current directory is the project being scanned, and it is what an empty or relative entry
# of PATH or PYTHONPATH means. Bash itself comes from /bin for the same reason, and nothing
# here needs a program before PATH is reduced.
absolute_entries() {
	local unread="$1:" entry kept=""
	while [ -n "$unread" ]; do
		entry="${unread%%:*}"
		unread="${unread#*:}"
		case "$entry" in
			/*) kept="$kept:$entry" ;;
		esac
	done
	printf '%s' "${kept#:}"
}
PATH="$(absolute_entries "$PATH")"
PATH="${PATH:-/dev/null}" # an empty PATH is the current directory too

case "$(uname -s)" in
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
		;;
esac

SOURCE="${BASH_SOURCE[0]}"
# Without a slash the expansions below would leave the file name in place.
[[ "$SOURCE" != */* ]] && SOURCE="./$SOURCE"
while [ -h "$SOURCE" ]; do
	DIR="$(cd -P "${SOURCE%/*}/" && pwd)"
	SOURCE="$(readlink "$SOURCE")"
	[[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done

SCRIPT_DIR="$(cd -P "${SOURCE%/*}/" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# The project's files could otherwise replace the modules Warden imports.
PYTHONPATH="$(absolute_entries "${PYTHONPATH:-}")"

if command -v uv >/dev/null 2>&1 && [ -f "$PROJECT_ROOT/pyproject.toml" ]; then
	exec uv run --project "$PROJECT_ROOT" warden "$@"
fi

export PYTHONPATH="$PROJECT_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

python=python
if command -v python3 >/dev/null 2>&1; then
	python=python3
fi

# -P keeps the current directory, which is the scanned project, off the import path.
# Python before 3.11 does not have it.
if ! "$python" -I -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
	echo "Warden needs Python 3.11 or newer." >&2
	exit 1
fi
exec "$python" -P -m warden "$@"
