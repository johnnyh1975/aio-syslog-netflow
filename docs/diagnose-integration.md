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

## Install

1. HACS → three-dot menu → *Custom repositories* → add
   `https://github.com/johnnyh1975/aio-syslog-netflow` as *Integration*.
2. Download "aio-syslog-netflow Diagnose" and restart Home Assistant.
3. *Settings → Devices & services → Add integration → aio-syslog-netflow
   Diagnose*, then choose the diagnose entry or a listening entry.

HACS installs a release tag; the integration is available from the first
release that contains it. It needs Home Assistant 2025.3 or newer; the
progress bar needs 2025.5, the live count of messages 2025.11. Older
versions show the progress text without them.

Home Assistant OS opens no ports by itself: a device reaches the
listener on the port you choose, as long as nothing else holds it. To
check a device that another integration already receives on the same
port with the same settings, use the same port: the library's hub shares
it.

## Checks

Add the integration once ("aio-syslog-netflow Diagnose"), then open
**Configure** on its entry. The menu offers:

| Check | What it runs | Takes |
| --- | --- | --- |
| Check this machine | every check of `asnf-validate` | seconds |
| Measure throughput | `asnf-validate --throughput` (loopback only); Home Assistant's own loop receives, so it may respond slowly meanwhile | about a minute |
| Check a syslog device | `asnf-verify-syslog`: address, port, UDP/TCP/TLS, minutes, time zone | 1 to 30 minutes |
| Check a NetFlow device | `asnf-verify-netflow`: address, port, minutes | 1 to 30 minutes |

Once OpenWrt access points send their measurements, the menu also offers
*Access points: measurements and recommendations*
([Performance of OpenWrt access points](access-points.md)).

Closing the dialog ends a check at once; it then writes no report.
While a check runs, Home Assistant shows its progress (for a device: the
messages or flows so far). The result page lists every check with its
verdict and names the report file. Reports are written anonymised, as
the tools write them, to `asnf_diagnose/` in the configuration folder;
with "save anonymised sample lines" a capture file is written next to
the report. Review a capture before sharing it.

If the app loses its connection while a check runs (a phone that locks
during a five-minute NetFlow check), the progress bar stops, but the
check finishes and writes its report. "Show the last result" in the menu
then opens the result page of the last finished check.

For TLS, give the certificate files as paths in the configuration folder,
for example `ssl/syslog.pem`. A check shares its port with an integration
that already listens there with the same settings, through the library's
hub.

## Listening entries

Besides the diagnose entry, the integration can keep listening: add it
again and choose *Keep listening for syslog* or *Keep listening for
NetFlow*. A syslog entry asks which device sends the lines (*Sophos
Firewall*, *OpenWrt*, *UniFi*, *MikroTik*, *pfSense / OPNsense*, *Linux
firewall*, *Proxmox VE*); *Other
device* receives and counts them without reading their text. Such an
entry receives from the device all the time and

- checks the subscription's health every minute and shows a repair issue
  while it is not ok (see [Health](#health));
- keeps the NetFlow v9 and IPFIX templates of the entry's devices over a
  restart (written on unload, on stop and every six hours, in Home
  Assistant's own storage, deleted with the entry), so flows can be read
  at once instead of after each device's next resend;
- offers a diagnostics download with the state of every entry and why
  one does not run (`entries`), and with its counters and health (addresses
  replaced; formats, severities and the kind of recent messages, such
  as a Sophos log type or an `event` of OpenWrt, never their text; for
  NetFlow the protocols and the ten most common service ports, the lower port of a TCP or UDP flow, ports from 49152 on
  counted as `dynamic`, never addresses), with the time it started
  listening, the time of the download and the messages or flows per
  second since the start, and Home Assistant's memory (`process_memory`:
  resident now and at its peak, in MB; on Linux both, elsewhere the peak
  only) and the library's own share (`library_objects`: live objects of
  the library's and the integration's classes by type, with their
  shallow size; counting them holds the event loop for about 0.1 s per
  million objects in Home Assistant, once per download), so two
  downloads of a long test show whether memory grows and which type
  keeps more; and `memory_history`, one sample an hour from the start
  (time, messages or flows received, both memory figures, the library's
  object count and size), kept for two weeks, so one download shows the
  curve; and `connection_log`, the last 200 TCP or TLS connections that
  ended (`ended` by the sender or `broken`) or opened, looked at every 5
  seconds, each with `open`, the connections open at that look; an
  `opened` after a look that found none open carries `away_seconds`, so
  it shows how long a sender stayed away when it reconnected (a Sophos
  Firewall opens its new TLS connection before it closes the old one,
  every 45 minutes, and is never away); and `drop_log`, for UDP ports
  the last 200 times the kernel dropped datagrams (`count`), each with
  `loop_late_ms`, how late Home Assistant's event loop ran at the worst
  of the last six 5-second looks: drops with a late loop mean Home
  Assistant was busy elsewhere, drops with the loop on time a burst
  from the sender (the library reads the kernel's count every 30
  seconds, so times are that exact);
- optionally fires the library's presets for the device as
  `asnf_diagnose_event` on the event bus (`entry_id`, `rule`, `key`,
  `count`, `state` and `previous` for state rules such as
  `gateway_status` or `wifi_client`, `host`, `message`), for
  automations; [Events](#events) names the rules. Every minute the entry
  fires changes of state the rate limit held back and drops event groups
  with nothing left to count. The recorder stores events in Home
  Assistant's database, the lines of the device included; to keep them
  out, add `asnf_diagnose_event` to the recorder's
  `exclude: event_types:`.

Several entries can share a port when their settings match; each gets
only its own senders. For a port something else holds see
[The port is in use](#the-port-is-in-use).

A listening entry over TLS takes its certificate, key and (for mutual
TLS) client CA either as uploads in the form or as paths in the
configuration folder, such as `ssl/syslog.pem` from a certificate add-on.
Uploaded files are kept in `asnf_diagnose/tls/` in the configuration
folder (`-cert.pem`, `-key.pem` and `-client_ca.pem`, each named by a digest of what
it holds), readable by Home Assistant's user only, and the entry points at them. Files the form
refuses are not kept. Uploading again replaces them, and removing the entry
deletes them, unless another entry uses them too.

To change a listening entry later, for example to turn on
events, choose *Reconfigure* in the entry's menu. The form shows the
entry's values; saving reloads the entry, so its counters start again.

For a long test, download the diagnostics now and then (*Settings >
Devices & services*, the entry's menu, *Download diagnostics*). The
counters count from `started`, so two downloads give the rates in
between. Restarting Home Assistant, reloading the entry or updating the
integration starts them again from 0.

### Events

The rules, and what their `key` holds, are described with each parser:
[Sophos Firewall](sophos.md), [OpenWrt](openwrt.md),
[UniFi](unifi.md), [MikroTik](mikrotik.md),
[pfSense and OPNsense](pf.md), [Linux firewalls](linux-firewall.md) and
[Proxmox VE](proxmox.md). Each page also says which rules were
matched against lines of a real device; the others follow the source or
documentation of the system.

An automation that runs when a phone joins the Wi-Fi of an OpenWrt access
point (the key begins with the phone's MAC address, in lower case):

```yaml
triggers:
  - trigger: event
    event_type: asnf_diagnose_event
    event_data:
      rule: wifi_client
      state: connected
conditions:
  - condition: template
    value_template: >-
      {{ trigger.event.data.key.startswith('02:00:00:00:00:01@') }}
```

Each radio of each access point has its own state. A phone that moves
connects to the new radio before the old one lets it go, so
`disconnected` from one of them does not mean that it left the house.

## Health

| Issue | Meaning |
| --- | --- |
| data is getting through with problems | `degraded`: something was lost, refused or fell behind, but data arrives |
| nothing is getting through | `failing`: closed, everything lost, or silent for the chosen minutes |

The issue names the library's problems (`losses`, `silent`,
`tls_handshake_failures`, `sender_silent` and so on), which
[the library's limits](limits.md) and the `HealthProblem` docstrings
explain. It goes away by itself once the subscription is fine again. A
Sophos Firewall that sends over TLS may not reconnect after Home
Assistant restarted; saving its syslog server again makes it reconnect.

The diagnose entry's own diagnostics download holds the last result of
each check, and the measurements of access points without their names.

## The port is in use

Only one receiver can hold a port, unless both use this library with the
same settings. An entry whose port is taken says who holds it and tries
again, at first after a few seconds, later every 80 seconds or so. From the
second try on a repair issue says the same.

| The entry says | What to do |
| --- | --- |
| the port is used by the ... integration | turn off its receiver, or choose another port here and on the device |
| it is used inside Home Assistant, by another integration | the same; which one could not be told (always so for TCP) |
| it is used by another program | stop the app (add-on) or service, or choose another port |
| it is used with other settings | another entry, a check that is running, or another integration with this library listens there: syslog and NetFlow cannot share a port, and TLS entries need the same certificate and key (files uploaded with version 1.5.1 or older: upload them again in each of these entries with *Reconfigure*); or wait for the check to end |
| it is used on this machine | nothing more could be found out, for example because this is not Linux |

Who starts first gets the port, so this can show up after a restart
although nothing was changed.

Known integrations with a receiver of their own:

| Integration | Setting | Ports |
| --- | --- | --- |
| [OpenWrt](https://github.com/FaserF/ha-openwrt) (as of 2.6.1) | `enable_netflow_receiver` and `enable_syslog_receiver` in the options of each access point or router, off by default | UDP 2055 (NetFlow), UDP 5514 (syslog) |

## Versions

The integration's version is the release tag of this repository. Its
manifest requires `aio-syslog-netflow-tools` at exactly that version,
which pins the library at the same version; `scripts/check_version_pin.py`
keeps them in step. The command-line tools stay a package of their own
and work as before.
