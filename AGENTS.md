# Notes for coding agents

Read [CONTRIBUTING.md](CONTRIBUTING.md) first; its rules apply to agents
as to people. In short:

- **Architecture.** Read [docs/architecture.md](docs/architecture.md)
  before you change how the modules work together, and update it in the
  same pull request when it no longer fits.
- **Sources.** Behaviour that follows an outside format or device comes
  from the documents in [docs/references.md](docs/references.md): the
  syslog and NetFlow/IPFIX RFCs, and for Sophos Firewall the syslog
  guide and API reference of the firmware version in question. Name the
  source in the test or the doc; a Sophos preset counts as checked only
  once real lines confirmed it. Do not write expectations from the
  code's own output.
- **Unknown is not zero.** Keep unknown, missing and zero apart, from
  the received data to the result.
- **One place.** Do not copy a rule or a calculation; use the existing
  function.
- **Fixes.** The test for a fix fails without it; run it against the old
  code. Never mix a refactoring and a fix in one pull request.
- **Private data.** Test data uses the documentation address ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and
  MACs `02:00:00:00:00:NN`.
- **Public API.** `__all__` of the package and of `parsers` is the
  public API, guarded by `tests/api/public_api.txt`. Change it on
  purpose only: `python scripts/api_snapshot.py --update`, plus a
  CHANGELOG entry. What may change within a major version is in
  [docs/api-stability.md](docs/api-stability.md).
- **History.** Comments and docstrings describe the code as it is; what
  changed goes in `CHANGELOG.md` under `[Unreleased]`.
- **Vendored code.** `src/aio_syslog_netflow/_vendor/netflume` is
  changed only through patches in `scripts/netflume-patches/`
  (`python scripts/vendor_netflume.py --check`).

## Checks CI runs

```bash
ruff check src tests tests_ha scripts tools custom_components
ruff format --check src tests tests_ha scripts tools custom_components
mypy src tests scripts && mypy tools/src tools/tests
pytest                                    # library, real sockets, no mocks
python scripts/check_coverage_per_module.py coverage.xml   # after pytest --cov --cov-report=xml
pytest tools/tests
mypy --config-file tests_ha/mypy.ini tests_ha custom_components
pytest -c tests_ha/pytest.ini tests_ha    # needs tests_ha/requirements.txt
python scripts/check_private_data.py --all
python scripts/check_history_markers.py
python scripts/check_version_pin.py
```
