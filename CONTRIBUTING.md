# Contributing

- Open an issue before a larger change, so the design can be agreed first.
- Tests use real sockets and the real implementation, no mocks for what
  is under test. Every library module keeps 95 % line coverage; modules
  that read untrusted input (listed under "strict" in
  scripts/coverage_floors.json) keep 100 % of lines and branches. CI
  checks this for the library only; the tools aim for the same without
  a gate.
- [docs/architecture.md](docs/architecture.md) shows how the parts fit
  together, the reasons for the main rules, and how to add a parser. A
  change to one of these updates the page in the same pull request.
- Behaviour that follows an outside format or device rests on the
  documents in [docs/references.md](docs/references.md) (RFCs, the
  Sophos syslog guide and API reference of the firmware version); name
  the source in the test or doc. Agents: see [AGENTS.md](AGENTS.md).
- A parser change comes with a property test (tests/test_properties.py)
  or a corpus case (tests/corpus/syslog/) whose expectation is written by
  hand from the format's documentation, never copied from the output.
- New and changed code keeps unknown, missing and zero apart, from the
  received data to the result: a value the sender left out is `None`, or
  is counted as missing, and never becomes a 0.
- A rule or a calculation lives in one place. Use the existing function
  instead of copying it.
- Test with anonymised recordings of real devices where they exist, and
  check the final result, not only the step in between.
- A test for a fix fails without the fix. Check this before you open the
  pull request.
- A refactoring and a fix never share a pull request.
- A broad `except` that neither raises the exception again nor logs it
  with its traceback (`_LOGGER.exception` or `exc_info=True`) needs
  `# noqa: BLE001 -- <reason>`; ruff checks this.
- `ruff check`, `ruff format --check` and `mypy --strict` must pass
  (pinned versions in `.github/workflows/ci.yml`).
- Sample log lines and flow data must be anonymised: use the
  documentation address ranges and placeholder names. CI checks every
  tracked file (`scripts/check_private_data.py --all`). That check reads
  text, so NetFlow datagrams (`tests/corpus/netflow/**/*.bin`) are
  decoded and checked by a test instead
  (`test_binary_datagrams_hold_no_private_data`); a flow capture is
  best contributed as the anonymised `asnf-verify-netflow --dump` file.
- The public API (`__all__` of the package and of `parsers`) has a
  committed snapshot, `tests/api/public_api.txt`. A change to a
  signature, field, enum member or exported name fails
  `tests/test_public_api.py`; if it is meant, run
  `python scripts/api_snapshot.py --update` and name the change in
  `CHANGELOG.md`, because a removal or renaming breaks callers. From
  1.0 on, [docs/api-stability.md](docs/api-stability.md) says what a
  minor version may change.
- Comments and docstrings say what the code does now; history belongs in
  `CHANGELOG.md` (`scripts/check_history_markers.py`).

## Checking a release

A release is built reproducibly, so anyone can rebuild it and compare
the SHA-256 of the files with those on PyPI and in the GitHub release:

```sh
git clone https://github.com/johnnyh1975/aio-syslog-netflow && cd aio-syslog-netflow
git checkout vX.Y.Z
python -m pip install --upgrade pip   # a current pip: pip 24 refuses the hashed constraint
pip install --require-hashes -r build-requirements.txt
umask 022
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
git ls-files -z | xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
PIP_CONSTRAINT="$PWD/build-requirements.txt" PIP_REQUIRE_HASHES=1 python -m build --outdir dist
PIP_CONSTRAINT="$PWD/build-requirements.txt" PIP_REQUIRE_HASHES=1 python -m build ./tools --outdir dist-tools
python scripts/normalize_sdist.py dist/*.tar.gz dist-tools/*.tar.gz
sha256sum dist/* dist-tools/*
```

Use Python 3.13 on Linux, as the release does. The sdists are
normalised whatever the umask; the wheels take the file modes from the
checkout, so `umask 022` matters for them.
