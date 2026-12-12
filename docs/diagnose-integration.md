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

## Checks

Add the integration once ("aio-syslog-netflow Diagnose"), then open
**Configure** on its entry. The menu offers:

| Check | What it runs | Takes |
| --- | --- | --- |
| Check this machine | every check of `asnf-validate` | seconds |
| Measure throughput | `asnf-validate --throughput` (loopback only) | about a minute |
| Check a syslog device | `asnf-verify-syslog`: address, port, UDP/TCP/TLS, minutes, time zone | 1 to 30 minutes |
| Check a NetFlow device | `asnf-verify-netflow`: address, port, minutes | 1 to 30 minutes |

While a check runs, Home Assistant shows its progress (for a device: the
messages or flows so far). The result page lists every check with its
verdict and names the report file. Reports are written anonymised, as
the tools write them, to `asnf_diagnose/` in the configuration folder;
with "save anonymised sample lines" a capture file is written next to
the report. Review a capture before sharing it.

For TLS, give the certificate files as paths in the configuration folder,
for example `ssl/syslog.pem`. A check shares its port with an integration
that already listens there with the same settings, through the library's
hub.

## State

Work in progress. Coming next: a long-running entry that keeps
listening, turns the library's health into repair issues, offers a
diagnostics download and optionally fires Sophos Firewall events.

## Versions

The integration's version is the release tag of this repository. Its
manifest requires `aio-syslog-netflow-tools` at exactly that version,
which pins the library at the same version; `scripts/check_version_pin.py`
keeps them in step. The command-line tools stay a package of their own
and work as before.
