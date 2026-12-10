# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Project skeleton: package `aio_syslog_netflow`, CI (tests on Python
  3.13 and 3.14, ruff, mypy --strict, coverage per module, private-data
  check, build checks), CodeQL, Dependabot, release workflow with
  Trusted Publishing to TestPyPI and PyPI.
- Tests that pin down the socket behaviour the design relies on.
