# Contributing

- Open an issue before a larger change, so the design can be agreed first.
- Tests use real sockets and the real implementation, no mocks for what
  is under test. Every library module keeps 95 % line coverage; modules
  that read untrusted input (listed under "strict" in
  scripts/coverage_floors.json) keep 100 % of lines and branches. CI
  checks this for the library only; the tools aim for the same without
  a gate.
- A parser change comes with a property test (tests/test_properties.py)
  or a corpus case (tests/corpus/syslog/) whose expectation is written by
  hand from the format's documentation, never copied from the output.
- `ruff check`, `ruff format --check` and `mypy --strict` must pass
  (pinned versions in `.github/workflows/ci.yml`).
- Sample log lines and flow data must be anonymised: use the
  documentation address ranges and placeholder names. CI checks every
  tracked file (`scripts/check_private_data.py --all`).
- Comments and docstrings say what the code does now; history belongs in
  `CHANGELOG.md` (`scripts/check_history_markers.py`).
