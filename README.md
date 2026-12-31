# aio-syslog-netflow

[![PyPI](https://img.shields.io/pypi/v/aio-syslog-netflow.svg?include_prereleases)](https://pypi.org/project/aio-syslog-netflow/)
[![Python](https://img.shields.io/pypi/pyversions/aio-syslog-netflow.svg)](https://pypi.org/project/aio-syslog-netflow/)
[![CI](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/LICENSE)

An async Python library that receives **Syslog** (RFC 5424 and RFC 3164,
over UDP, TCP and TLS) and **NetFlow** (v5, v9 and IPFIX), made to be shared
by several consumers in one process, such as several Home Assistant
integrations.

> **Status: stable (1.0).** Syslog over UDP, TCP and TLS, NetFlow v5,
> v9 and IPFIX, and the Sophos Firewall parser work, and are checked
> against a real Sophos Firewall (SFOS 22.0.3, both syslog formats) and
> in a real Home Assistant (Home Assistant OS, through the Diagnose
> integration). The API stays stable within 1.x
> ([api-stability.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/api-stability.md)). An OpenWrt access point is checked in
> part; every other device is untested so far:
> [please report yours](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85).

## Contents

- [Why another receiver](#why-another-receiver)
- [Install](#install)
- [Quick start](#quick-start)
- [For integration builders](#for-integration-builders)
- [For testers](#for-testers)
- [Documentation](#documentation)
- [Known gaps](#known-gaps)
- [Security and privacy](#security-and-privacy)
- [Development](#development)
- [Licence](#licence)

## Why another receiver

- **One port, many consumers.** The first consumer that asks for a port
  binds it; every further one only subscribes and receives what its own
  senders send. Nobody has to configure a firewall twice, and no packets
  are split between two sockets.
- **Safe by default.** Senders are checked before anything is parsed,
  memory and work per event-loop turn are bounded, and nothing is logged
  per message.
- **No runtime dependencies**, so it cannot clash with anything else in a
  shared environment such as Home Assistant.
- **Fast enough to forget.** On a Home Assistant VM it took 20,000 syslog
  lines and 90,000 NetFlow flows a second without loss; a real firewall
  sends a few dozen ([performance](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/performance.md)).
- **Device parsers.** Sophos Firewall (SFOS) key=value lines arrive
  split into fields, in the standard and the legacy format (legacy lines
  also get the standard field names), checked against real firewall
  lines. The firewall log of pfSense and OPNsense arrives with named
  fields too, read from its source, and so do the firewall lines and
  CEF events of UniFi gateways, and what OpenWrt logs about Wi-Fi
  clients, DHCP, SSH, interfaces and dropped packets, and the log of
  MikroTik's RouterOS, and the packets that EdgeRouter, VyOS, DD-WRT and
  other Linux firewalls log, and logins, tasks, failing disks and firewall
  of a Proxmox VE host; of these only OpenWrt's Wi-Fi lines, web and SSH logins, and
  tasks, sessions and SSH logins of Proxmox VE are checked on a device yet. Other
  messages arrive as RFC 5424, RFC 3164 or plain text. RFC 3164 also in
  the forms real devices send: Cisco sequence numbers, years and
  fractions, RFC 3339 times (rsyslog forwarding), any-case months,
  tags such as `%ASA-6-302013` or UniFi's `U7PG2,a1b2c3,v6.6.55`.
- **Statistics and events on the fly.** Bounded summaries per window
  for syslog and NetFlow (top senders, hosts, protocols, ports, fan-out
  per local host), a history of the last windows, repeats folded into a
  count and grouping rules that turn messages into events ("3 failed
  logins within 60 seconds"), with presets for every device parser.

## Install

```bash
pip install aio-syslog-netflow
```

Python 3.13 or newer, no runtime dependencies.

**Ask for a range** (`aio-syslog-netflow>=1.0,<2`): within 1.x the API
stays compatible
([api-stability.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/api-stability.md)), and the
[changelog](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/CHANGELOG.md) says what changed. The test commands are a separate
distribution, `aio-syslog-netflow-tools`, which pins the library exactly
in turn; to update both, upgrade the tools.

## Quick start

```python
import aio_syslog_netflow as asnf


def on_batch(batch: asnf.Batch) -> None:
    # Runs in the event loop: count and buffer, never block.
    for message in batch.messages:
        print(message.hostname, message.msg)
    if batch.losses:
        ...  # e.g. {"ring_overflow": 12} since the previous batch


hub = asnf.get_hub()
handle = await hub.subscribe(
    asnf.ListenerSpec(asnf.Transport.UDP, 5140),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_batch),
)
...
print(handle.health().status)  # ok, degraded or failing
await handle.close()  # the last subscription releases the port
```

A second consumer that subscribes to the same `ListenerSpec` shares the
port and receives only its own senders. TLS, NetFlow and device parsers
are one argument each: `ListenerSpec(asnf.Transport.TLS, 6514,
tls=asnf.TlsSettings(...))`, `ListenerSpec(asnf.Transport.UDP, 2055,
asnf.Payload.NETFLOW)` with `Subscription(..., on_flows=...)`,
`Subscription(..., parser=asnf.parsers.SOPHOS_SFOS)`.
Everything else is in [docs/usage.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/usage.md).

## For integration builders

The [integration guide](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/integration-guide.md) walks through what a
Home Assistant integration (or any long-running asyncio application)
needs, in order:

1. Pin the exact version in `manifest.json`; never require the tools.
2. Subscribe in `async_setup_entry`, await `handle.close()` in
   `async_unload_entry`.
3. Offer port, sender addresses and bind address in the config flow, and
   map `ConfigError`, `PortInUseError`, `PermissionDeniedError`,
   `AddressNotAvailableError` and `ListenerConflictError` to form errors.
4. Keep to the default limits, so other integrations can share the port.
5. Keep the callback short: buffer, and let a coordinator read the buffer.
6. Change sources and filters with `handle.update()`, without rebinding.
7. Raise repair issues from `handle.health()`, keyed by its stable
   problem names, once a problem persists; set `silent_after` to notice a
   device that stops sending.
8. Put `stats()` and `health()` in diagnostics; redact `last_seen()` and
   the per-exporter `exporters()`.
9. Keep NetFlow v9/IPFIX templates in a `Store` across restarts.
10. Feed summaries, repeat filter and event rules in the callback; close
    windows, flush and prune in the coordinator, and treat events as
    claims, not facts.

## For testers

The commands live in a separate distribution,
[aio-syslog-netflow-tools](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/tools/README.md), so that the library itself puts
nothing on the PATH of the Home Assistant installations it is used in.
They only receive: none sends anything to a device or changes it.

```bash
pip install aio-syslog-netflow-tools   # or: pip install "aio-syslog-netflow[tools]"
asnf-validate                          # the library on this machine, no device needed
asnf-validate --throughput             # also: how much this machine takes (sends only to itself)
asnf-verify-syslog --source 192.0.2.1  # what your device sends
asnf-verify-netflow --source 192.0.2.1 # what your device exports
```

`--dump` writes an anonymised capture (addresses, MACs, host and user
names, e-mail addresses, URLs, certificate names and every word that logs do
not usually use are replaced), which is what the device parsers and NetFlow
decoding are tested against. Read it before you share it: times, ports and
byte counts stay, and so does a name that is an ordinary word.

### On Home Assistant itself: no second computer

The same checks run inside Home Assistant through the **aio-syslog-netflow
Diagnose** integration, which lives in this repository and is operated
only from the configuration pages:

1. HACS → three-dot menu → *Custom repositories* → add
   `https://github.com/johnnyh1975/aio-syslog-netflow` as *Integration*,
   then download "aio-syslog-netflow Diagnose" and restart.
2. *Settings → Devices & services → Add integration →
   aio-syslog-netflow Diagnose → Diagnose entry*.
3. *Configure* on that entry: check this machine, measure throughput, or
   check a syslog or NetFlow device, with a progress display and a result
   page (*Show the last result* opens it again). Reports and captures
   land anonymised in `asnf_diagnose/` in the configuration folder.

It can also keep listening to a device, report problems under *Repairs*
and put its counters, rates and the kinds of recent lines into the
diagnostics download, for a test over days. Details:
[docs/diagnose-integration.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/diagnose-integration.md).
Its version is the library's release tag.

### Tested devices

Checked with the device itself, not only against its documentation:

| Device | Firmware | Syslog | NetFlow | Notes |
|---|---|---|---|---|
| Sophos Firewall (SFOS) | 22.0.3 | UDP, TLS, TLS with client certificates; "Standard syslog protocol" and legacy "Device standard format", read by `parsers.SOPHOS_SFOS` | v5 (two flows per export, numbered per flow) | Over TLS, SFOS connects every 45 minutes or when its syslog server setting is saved, so a collector restart costs up to 45 minutes of logs ([docs/sophos-tls.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md)) |
| OpenWrt access point | 25.12 | UDP (RFC 3164): Wi-Fi clients, web logins and SSH logins, read by `parsers.OPENWRT` | v9 and IPFIX from softflowd 1.1.0 (IPv4 and IPv6) | softflowd numbers IPFIX exports in its own way; both numberings show lost exports |

**Your device is missing?** Run the two `asnf-verify-*` commands above
against it for a few minutes (step by step in
[the call for device reports](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)) and
[file a device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/new?template=device_report.yml),
whether it worked or not. Every report adds a row here, and its
anonymised capture becomes a test. What is wanted most: firewalls and
routers (OPNsense, pfSense, MikroTik, OpenWrt, UniFi, EdgeRouter, VyOS, DD-WRT,
Cisco, Juniper), Linux
hosts forwarding with rsyslog or syslog-ng, and anything that exports
NetFlow v9 or IPFIX. [All device reports](https://github.com/johnnyh1975/aio-syslog-netflow/issues?q=label%3A%22device+report%22).

## Documentation

| Page | For |
|---|---|
| [Usage](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/usage.md) | Everything a consumer can call and every counter: syslog, TLS, NetFlow, summaries, history, repeats and event rules |
| [Integration guide](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/integration-guide.md) | Building it into a Home Assistant integration |
| [Architecture](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/architecture.md) | How devices, library and integrations fit together, and how to add a network switch or an access point |
| [Sophos Firewall](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos.md) | The SFOS parser, both formats, its fields and presets |
| [pfSense and OPNsense](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/pf.md) | The parsers for their firewall log and for gateways, logins, changed settings, VPN and intrusion detection |
| [UniFi](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/unifi.md) | The parser for UniFi gateways: firewall lines and CEF events, fields and presets |
| [OpenWrt](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/openwrt.md) | The parser for OpenWrt routers and access points: Wi-Fi clients, DHCP, SSH, interfaces and the firewall |
| [MikroTik](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/mikrotik.md) | The parser for RouterOS: firewall lines, logins, changed settings, DHCP, links and Wi-Fi clients |
| [Linux firewalls](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/linux-firewall.md) | The parser for the packets EdgeRouter, VyOS, DD-WRT, ufw, firewalld and other Linux firewalls log, and for SSH logins, VPN and links there |
| [Proxmox VE](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/proxmox.md) | The parser for a Proxmox VE host: logins, tasks, backups and its firewall, and how to send them |
| [Sophos Firewall over TLS](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md) | Certificates and firewall settings, step by step |
| [Sophos Firewall: which logs to send](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-log-settings.md) | Which rows of the log settings to tick, what each gives and costs |
| [API stability](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/api-stability.md) | What stays stable from 1.0, and what is not promised |
| [Limits](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/limits.md) | Every bound, and what happens when it is reached |
| [Threat model](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/threat-model.md) | What the library defends against, and what it leaves to you |
| [Performance](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/performance.md) | Measured throughput and how to measure it |
| [Testing](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/testing.md) | Every kind of test, where it runs, and the tests with real devices |
| [Comparison](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/comparison.md) | How it compares with other syslog and NetFlow libraries and collectors, and where they are better |
| [Tools](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/tools/README.md) | The test commands in detail |
| [Diagnose integration](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/diagnose-integration.md) | The checks inside Home Assistant, and listening entries with repair issues |
| [References](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/references.md) | Sophos syslog guides and API references 19.0 to 23.0, the syslog RFCs, NetFlow and IPFIX |
| [Changelog](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/CHANGELOG.md) | What changed in each release |

## Known gaps

- Only a Sophos Firewall and one OpenWrt access point have been checked
  as real devices; others are covered by their documentation, lines other
  projects publish, and the RFCs alone.
- Sophos SFOS 22.0.3 opens its TLS connection every 45 minutes or when
  its syslog server setting is saved; after the receiver restarted it
  stays away until then, and the lines in between are lost
  ([docs/sophos-tls.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md)). UDP is not affected.
- NetFlow v9 and IPFIX have run against one live exporter, softflowd on
  OpenWrt, for minutes, not days. Other exporters (Cisco, nProbe and more)
  are checked with recorded datagrams from Telegraf's test captures, with
  the same flows as Telegraf decodes from them.
- Of the twelve Sophos event presets, only `denied_traffic` has matched
  real firewall lines; the others follow Sophos's documentation until a
  capture with a failover, VPN reconnect or failed login confirms them.
- The long runs on a real Home Assistant (Home Assistant OS) lasted up
  to 14.5 hours each, over five days in all, none for days at a stretch;
  apart from the Diagnose integration no Home Assistant integration uses
  it so far.
- No DTLS: Python's `ssl` module does not offer it.

## Security and privacy

Senders are checked against the subscriptions before anything is parsed,
memory and work are bounded ([limits](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/limits.md)), and the library
logs no message content. `stats()` and `health()` carry no addresses.
Please report vulnerabilities privately, as described in
[SECURITY.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/SECURITY.md). What the library defends against, and the
advice for consumers, is in the [threat model](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/threat-model.md).

## Development

How to contribute, and what every change must keep (coverage, property
tests, anonymised samples), is in [CONTRIBUTING.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/CONTRIBUTING.md).

```bash
pip install -e ".[test]"
pip install -e ./tools --no-deps
pytest
pytest tools/tests
```

The Home Assistant tests (the diagnose integration in
`custom_components/asnf_diagnose`) run on their own, with the harness's
pinned pytest:

```bash
pip install -r tests_ha/requirements.txt -e .
pip install -e ./tools --no-deps
pytest -c tests_ha/pytest.ini tests_ha
```

Tests use real sockets on the loopback interface. Addresses in tests and
documentation come from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

`python scripts/bench.py run` prints the decoding speed per flow and per
message. Every pull request that touches `src/` is measured against its
base on the same runner (`scripts/bench.py ab`) and fails if a workload
got more than 20 % slower. `python scripts/bench_listener.py` measures
the whole UDP path; see [docs/performance.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/performance.md).

`python scripts/soak.py --minutes 60` runs every kind of port at once
for an hour: syslog over UDP, TCP, TLS and mutual TLS, NetFlow v5 and
IPFIX, three subscriptions on each port, reconnecting senders and
collector restarts. It fails on any lost message, error counter or
memory growth, and is scheduled every night (`.github/workflows/soak.yml`).
All kinds of tests at a glance: [docs/testing.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/testing.md).

### The embedded netflume

NetFlow v9 and IPFIX are decoded by
[netflume](https://github.com/mjaksn/netflume) (MIT), embedded under
`aio_syslog_netflow._vendor.netflume` rather than installed, because the
library has no runtime dependencies and Home Assistant ignores pip extras.
`scripts/vendor_netflume.py` is the only way the copy changes: it takes
the release tag, checks it against the sdist on PyPI, applies the patches
in `scripts/netflume-patches/` and rewrites netflume's tests, which run
with ours. CI remakes the copy and fails on any difference, and a weekly
workflow opens an issue for a new release or a security advisory. See
[UPSTREAM.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/src/aio_syslog_netflow/_vendor/UPSTREAM.md).

## Licence

MIT, see [LICENSE](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/LICENSE). The embedded netflume is MIT as well; its
licence is in `src/aio_syslog_netflow/_vendor/netflume/LICENSE` and in
the wheel.
