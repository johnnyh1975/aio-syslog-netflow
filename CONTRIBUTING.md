# Contributing

- Open an issue before a larger change, so the design can be agreed first.
- Tests use real sockets and the real implementation, no mocks for what
  is under test. Every module keeps 95 % line coverage.
- `ruff check`, `ruff format --check` and `mypy --strict` must pass
  (pinned versions in `.github/workflows/ci.yml`).
- Sample log lines and flow data must be anonymised: use the
  documentation address ranges and placeholder names. CI checks every
  tracked file (`scripts/check_private_data.py --all`).
- Comments and docstrings say what the code does now; history belongs in
  `CHANGELOG.md` (`scripts/check_history_markers.py`).
