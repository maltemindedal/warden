# Pre-PR quality gate

Run `doctor` first to sync the locked environment. Then `verify.sh test`
checks the lock, Ruff formatting, Ruff lint, ty and pytest in order.
It uses `uv run --no-sync` to avoid silently relocking. Each command must
exit 0.

Pytest skip reasons appear in `pytest.stdout` and in the verifier output.
Skips give `PASS with SKIP`. Counts depend on the platform and installed
executables. The four expected skips in `AGENTS.md` apply specifically to
its slim Linux replay. Off Linux, check the action and installer gaps with
that replay. Use `flags` for the separate no-skips check in Warden's image.
