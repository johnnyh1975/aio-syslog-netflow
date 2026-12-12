# aio-syslog-netflow Diagnose (Home Assistant)

A Home Assistant integration that runs the checks of the
[aio-syslog-netflow tools](../tools/README.md) on the Home Assistant
machine itself, so that testers on Home Assistant OS need no second
computer with Python. It lives in this repository under
`custom_components/asnf_diagnose/` and installs through HACS as a custom
repository.

It is operated from the configuration pages only: no panel, no dashboard
cards, no entities. Like the tools, it only listens; it sends nothing to
a device.

## State

Work in progress. Present: adding the diagnose entry. Coming in the next
steps: the checks in its options (this machine, throughput, a syslog
device, a NetFlow device) with progress and a result page, reports under
`/config/asnf_diagnose/`, and a long-running entry that keeps listening
and turns the library's health into repair issues.

## Versions

The integration's version is the release tag of this repository. Its
manifest requires `aio-syslog-netflow-tools` at exactly that version,
which pins the library at the same version; `scripts/check_version_pin.py`
keeps them in step. The command-line tools stay a package of their own
and work as before.
