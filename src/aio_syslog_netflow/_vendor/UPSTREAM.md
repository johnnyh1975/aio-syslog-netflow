# Embedded netflume

What is here, and why it differs from the release. The version, tag commit
and sdist hash are in `vendor.txt`.

- **Source:** https://github.com/mjaksn/netflume, MIT, by mjaksn.
- **Made by:** `scripts/vendor_netflume.py`. Never edit `netflume/` or
  `tests/vendor_netflume/` by hand; CI remakes both and fails on a
  difference.
- **Left out:** `collector.py` (it binds its own socket; the hub does that
  here), and the tests that need it, the upstream benchmark harness or
  the README (`test_collector.py`, `test_bench.py`, `test_exports.py`).
- **Changed:** the patches in `scripts/netflume-patches/`, applied in name
  order:
  - `0001-drop-the-collector.patch`: the package no longer imports or
    exports `Collector`.
- **Tests:** netflume's tests run with ours, imports pointed at this copy.
  Their made-up addresses are upstream's; the private-data check skips
  these paths for that reason.

Patches are offered upstream only after the project owner agrees.
