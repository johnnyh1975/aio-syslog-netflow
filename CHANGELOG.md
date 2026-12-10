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
- Syslog core without I/O: sender allowlist (IPv4-mapped addresses
  normalised, networks wider than /8 for IPv4 or /16 for IPv6 refused),
  byte-bounded ring and work budget, PRI parsing, UDP and TCP framing
  (line feed and octet counting; a bad frame does not take the good ones
  before it along), strict RFC 5424 with repeated SD parameters kept,
  well-formed RFC 3164, and `decode_syslog`, which never raises for bad
  input.
- Public types so far: `SyslogMessage`, `Format`, `Transport`, the error
  classes including `ParseError`. The parsers live in private modules.
- Test rigour: 100 % line and branch coverage required for every module
  that reads untrusted input, property tests with Hypothesis (200
  examples per push, 20,000 in a nightly run), a corpus of RFC examples
  and device-format lines with hand-written expectations, and a
  documented mutation-testing run (docs/mutation-testing.md), and
  linear-time tests for the worst-case inputs of every parser.
