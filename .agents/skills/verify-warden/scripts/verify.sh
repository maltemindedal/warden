#!/usr/bin/env bash
# Drive Warden the way a contributor and a CI user do, and keep the evidence.
# Usage: verify.sh <doctor|test|offline|cli|flags|image|cleanup|all>
set -uo pipefail
umask 077

SCRIPTS="$(cd "$(dirname "$0")" && pwd -P)" || exit 1
ROOT="$(cd "$SCRIPTS/../../../.." && pwd)" || exit 1
if [ -n "${VERIFY_ARTIFACTS:-}" ] || [ -n "${VERIFY_RUN:-}" ]; then
  ART="${VERIFY_ARTIFACTS:-/tmp/warden-verify/$VERIFY_RUN}"
  mkdir -p "$ART" || exit 1
else
  ART="$(mktemp -d "${TMPDIR:-/tmp}/warden-verify.XXXXXXXX")" || exit 1
fi
ART="$(cd "$ART" && pwd)" || exit 1
cd "$ROOT" || exit 1
echo "artifacts: $ART"

# run <name> <cmd...>: records command, stdout, stderr and exit code under $ART/<name>.*
run() {
  local name="$1"; shift
  printf '%q ' "$@" > "$ART/$name.cmd"; echo >> "$ART/$name.cmd"
  "$@" > "$ART/$name.stdout" 2> "$ART/$name.stderr"
  local rc=$?
  echo "$rc" > "$ART/$name.exit"
  echo "[$name] exit=$rc  ($ART/$name.*)"
  return "$rc"
}

expect() {
  local desc="$1" file="$2" pattern="$3"
  if grep -E -- "$pattern" "$file" >/dev/null; then echo "  PASS $desc"; else echo "  FAIL $desc (no /$pattern/ in $file)"; FAILED=1; fi
}

# gate <name> <cmd...>: one pre-PR gate step that must exit 0
gate() {
  local name="$1"; shift
  if ! run "$name" "$@"; then
    echo "  FAIL $name (see $ART/$name.stdout and $ART/$name.stderr)"
    FAILED=1
    return 1
  fi
  echo "  PASS $name"
}

FAILED=0
SKIPPED=0

doctor_common() {
  echo "repo: $ROOT @ $(git rev-parse --short HEAD) ($(git rev-parse --abbrev-ref HEAD))"
  command -v uv >/dev/null || { echo "  FAIL uv not on PATH (https://docs.astral.sh/uv/)"; return 1; }
  echo "  PASS uv $(uv --version | cut -d' ' -f2)"
}

result() {
  if [ "$FAILED" != 0 ]; then echo "RESULT: FAIL ($1)"; elif [ "$SKIPPED" != 0 ]; then echo "RESULT: PASS with SKIP ($1): skipped features are unverified"; else echo "RESULT: PASS ($1)"; fi
  exit "$FAILED"
}

doctor() {
  doctor_common || return 1
  run sync uv sync --locked || { echo "  FAIL uv sync --locked (stale uv.lock?)"; return 1; }
  local pv; pv="$(uv run --no-sync python -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  python3 - "$pv" <<'PY' && echo "  PASS python $pv >= 3.11" || { echo "  FAIL python $pv < 3.11"; return 1; }
import sys
sys.exit(0 if tuple(map(int, sys.argv[1].split("."))) >= (3, 11) else 1)
PY
  scanners || return 1
  if command -v docker >/dev/null; then echo "  info docker present"; else echo "  info docker absent"; fi
}

# Only this invocation's preflight determines which tools must leave reports.
scanners() {
  if [ -x .venv/bin/semgrep ] || command -v semgrep >/dev/null; then echo "  PASS semgrep present"; else echo "  FAIL semgrep missing (uv sync installs it)"; FAILED=1; return 1; fi
  MISSING_SCANNERS=""
  local t
  for t in trivy gitleaks; do
    if command -v "$t" >/dev/null; then
      echo "  PASS $t present ($(command -v "$t"))"
    else
      echo "  SKIP $t not on PATH: $t findings are unverified"
      echo "skipped: $t absent" > "$ART/$t.skip"
      MISSING_SCANNERS="${MISSING_SCANNERS:+$MISSING_SCANNERS }$t"
      SKIPPED=1
    fi
  done
}

pytest_gate() {
  local name="$1" log="$ART/$1.stdout" summary
  run "$@" || { echo "  FAIL $name (see $log and $ART/$name.stderr)"; FAILED=1; }
  summary="$(grep -E '[0-9]+ (passed|failed|skipped|error)' "$log" | tail -1)"
  echo "  $name: ${summary:-no summary line}"
  if [ -z "$summary" ] || [[ "$summary" =~ [0-9]+\ (failed|error) ]]; then FAILED=1; fi
  if grep -q '^SKIPPED ' "$log" || [[ "$summary" =~ [1-9][0-9]*\ skipped ]]; then
    grep '^SKIPPED ' "$log"
    if [ "$name" = image-flags ]; then
      echo "  FAIL a required scanner flag check was skipped"
      FAILED=1
    else
      SKIPPED=1
    fi
  fi
}

# CI's quality job in order, with `uv lock --check` standing in for UV_LOCKED=1.
test_gate() {
  gate lock uv lock --check
  gate format uv run --no-sync ruff format --check .
  gate lint uv run --no-sync ruff check .
  gate ty uv run --no-sync ty check
  pytest_gate pytest uv run --no-sync pytest -q -rs --color=no
}

incomplete() {
  local name="$1"
  expect "incomplete scan exits 3" "$ART/$name.exit" '^3$'
  expect "strict reason" "$ART/$name.stdout" '^STRICT: '
  expect "incomplete summary" "$ART/$name.stdout" 'INCOMPLETE:'
  expect "incomplete verdict" "$ART/$name.stdout" 'AUDIT INCOMPLETE!'
  if grep -q 'PASS:' "$ART/$name.stdout"; then
    echo "  FAIL incomplete scan printed PASS"
    FAILED=1
  fi
}

# After doctor, exercise all three installed entry points without running any scanner.
offline() {
  local dir
  dir="$(mktemp -d "$ART/offline.XXXXXXXX")" || { FAILED=1; return; }
  mkdir "$dir/project" "$dir/empty" || { FAILED=1; return; }
  printf 'tools:\n  trivy: false\n  semgrep: false\n  gitleaks: false\n  zap: false\n' > "$dir/project/.warden.yaml" || { FAILED=1; return; }
  printf 'tools:\n  zap: false\nexclude_dirs:\n  - vendor/\n' > "$dir/config.yaml" || { FAILED=1; return; }

  gate config .venv/bin/warden-config "$dir/project" --config "$dir/config.yaml"
  gate config-json python3 "$SCRIPTS/check_report.py" config "$ART/config.stdout"
  run disabled env PATH="$dir/empty" .venv/bin/warden --project-root "$dir/project"
  incomplete disabled
  expect "no tools attempted" "$ART/disabled.stdout" 'STRICT: no scanner ran'
  gate disabled-json python3 "$SCRIPTS/check_report.py" empty "$dir/project/security_audit.json"

  run aggregate .venv/bin/warden-aggregate tests/fixtures "$dir/aggregate.json"
  expect "fixture reports fail the gate" "$ART/aggregate.exit" '^1$'
  gate aggregate-json python3 "$SCRIPTS/check_report.py" aggregate "$dir/aggregate.json"
  gate empty .venv/bin/warden-aggregate "$dir/empty" "$dir/empty.json"
  gate empty-json python3 "$SCRIPTS/check_report.py" empty "$dir/empty.json"
}

# The real user path: `warden --project-root <dir>` on a throwaway project.
# Semgrep must be installed (uv sync does) and fetches its rules over the network.
cli() {
  run cli-help uv run --no-sync warden --help
  expect "--help exits 0" "$ART/cli-help.exit" '^0$'
  expect "--help prints usage" "$ART/cli-help.stdout" '^usage: warden '

  local dir
  dir="$(mktemp -d "$ART/fixtures.XXXXXXXX")" || { FAILED=1; return; }
  local bad="$dir/vulnerable" ok="$dir/clean"
  mkdir "$bad" "$ok" || { FAILED=1; return; }
  printf 'import subprocess\n\nsubprocess.call(input(), shell=True)\n' > "$bad/app.py" || { FAILED=1; return; }
  printf 'def add(a, b):\n    return a + b\n' > "$ok/app.py" || { FAILED=1; return; }

  run cli-vulnerable uv run --no-sync warden --project-root "$bad"
  expect "vulnerable project fails the gate (exit 1)" "$ART/cli-vulnerable.exit" '^1$'
  expect "vulnerable project prints AUDIT FAILED" "$ART/cli-vulnerable.stdout" 'AUDIT FAILED'
  gate vulnerable-json python3 "$SCRIPTS/check_report.py" vulnerable "$bad/security_audit.json" "$MISSING_SCANNERS"

  run cli-clean uv run --no-sync warden --project-root "$ok"
  if [ -n "$MISSING_SCANNERS" ]; then
    incomplete cli-clean
  else
    expect "complete clean scan passes" "$ART/cli-clean.exit" '^0$'
    expect "clean verdict" "$ART/cli-clean.stdout" 'AUDIT COMPLETE!'
  fi
  gate clean-json python3 "$SCRIPTS/check_report.py" clean "$ok/security_audit.json" "$MISSING_SCANNERS"
}

# CI's scan job: build the image and self-scan. Needs Docker and network.
verify_image() {
  if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
    echo "  SKIP $1: no usable Docker daemon for the image build and checks"
    echo "skipped: no docker" > "$ART/image.skip"; SKIPPED=1; return
  fi
  gate image-build docker build --iidfile "$ART/image.id" . || return
  local id
  id="$(cat "$ART/image.id")" || { FAILED=1; return; }
  # Keep the image's Linux binaries and runtime. Install only the locked test
  # dependencies in this disposable container, without a Docker socket.
  pytest_gate image-flags docker run --rm --entrypoint bash -w /opt/warden \
    -v "$ROOT/tests:/opt/warden/tests:ro" "$id" -euo pipefail -c '
      uv export --locked --only-group dev | uv pip install --target /tmp/dev -r -
      PYTHONPATH=/tmp/dev python -m pytest -p no:cacheprovider -q -rs --color=no tests/test_scanner_flags.py
    '
  if [ "$1" = image ]; then
    gate image-selfscan docker run --rm --user "$(id -u):$(id -g)" -e GITHUB_WORKSPACE=/src -v "$ROOT:/src" "$id"
  fi
}

cleanup() {
  # Nothing long-lived is started. The fixtures stay as evidence; only scratch goes.
  echo "cleanup done; evidence kept in $ART"
}

case "${1:-}" in
  doctor) doctor || FAILED=1 ;;
  test) test_gate ;;
  cli) scanners && cli ;;
  offline) offline ;;
  flags|image) verify_image "$1" ;;
  cleanup) cleanup ;;
  all)
    if doctor; then
      test_gate
      offline
      cli
      verify_image image
    else
      FAILED=1
      echo "  doctor failed: not driving this checkout"
    fi
    cleanup ;;
  *) sed -n '2,3p' "$0"; exit 2 ;;
esac
result "$1"
