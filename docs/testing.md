# Testing

What is tested, how, and where it runs. The numbers from the
measurements are in [performance.md](performance.md); the rules every
change keeps are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## At a glance

| kind | what it shows | runs |
| --- | --- | --- |
| Test suite (`tests/`, about 2,350 tests) | behaviour with real sockets on the loopback interface, no mocks for what is under test | every push and pull request, Python 3.13 and 3.14 |
| Coverage floors (`scripts/coverage_floors.json`) | every library module 95 % of lines; modules that read untrusted input 100 % of lines and branches | with the test suite |
| Property tests (`tests/test_properties.py`, `tests/test_device_parser_properties.py`, Hypothesis) | parsers and decoders on generated input: no crash, no hang, round trips | 200 examples per test on every push; 20,000 every night (`nightly.yml`) |
| Fuzzing (`fuzz/`, Atheris, [fuzzing.md](fuzzing.md)) | coverage-guided search for inputs that crash a parser, hang it or break a bound: the syslog path, NetFlow v5/v9/IPFIX across datagrams, loading saved templates | 60 seconds per target on every change to `src/`; 20 minutes per target every night (`fuzz.yml`); Python 3.13 and 3.14 |
| Corpus (`tests/corpus/`) | real and documented lines and datagrams, expectations written by hand from the format's documentation | with the test suite |
| Run-time bounds (`tests/test_regex_time.py`, `tests/test_linear_time.py`) | no input makes a parser or regex take more than linear time | with the test suite |
| Public API snapshot (`tests/api/public_api.txt`) | no signature, field or exported name changes unnoticed | with the test suite |
| Tools (`tools/tests/`, about 490 tests) | the `asnf-*` commands, their reports and the anonymiser | every push and pull request |
| Home Assistant (`tests_ha/`, about 100 tests) | the diagnose integration in a real Home Assistant core, a current one and the oldest supported: setup, unload, reload, reconfigure, a shared port, uploads, repair issues, diagnostics | every push and pull request; plus hassfest and HACS validation |
| Decoder benchmark (`scripts/bench.py ab`) | a pull request against its base on the same runner; fails if a workload got more than 20 % slower | every pull request that touches `src/` |
| Soak (`scripts/soak.py`) | an hour of every kind of port at once, see below | scheduled every night (`soak.yml`), and by hand for longer runs |
| Mutation testing ([mutation-testing.md](mutation-testing.md)) | whether the tests notice wrong code | by hand, before a release |
| Static checks | ruff, `mypy --strict`, CodeQL, zizmor and actionlint for the workflows, no private data in any tracked file | every push and pull request; CodeQL also weekly |
| Embedded netflume | the copy matches its release plus our patches; its own tests run with ours; a weekly job reports a new release or advisory | every push; weekly (`netflume-watch.yml`) |

## The test suite

Tests send real datagrams, open real TCP and TLS connections (with
certificates made for the test) and read what the library delivers.
What they cover beyond single parsers:

- every transport (UDP, TCP with both framings, TLS, mutual TLS) and
  NetFlow v5, v9 and IPFIX through a running hub;
- several subscriptions on one port, each getting only its own senders;
- losses counted where they happen (kernel, ring, framing, TLS
  handshakes, missing flows), and the health derived from them;
- lifecycle: close, reopen, reload of TLS files, a port held by another
  program;
- event rules, repeats, summaries and history over a controlled clock
  (`aio_syslog_netflow.testing.advance_clock`).

Addresses come from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and MAC addresses from
`02:00:00:00:00:NN`.

## Soak

`scripts/soak.py` runs every kind of port at once: syslog over UDP
(Sophos lines, RFC 5424/3164, and the lines of each other device
parser), TCP (two senders, LF and
octet-counted), TLS and mutual TLS, NetFlow v5 and IPFIX. Each port has
three subscriptions: a main and a shared one that should get
everything, and a stranger that should get nothing. Senders reconnect
every minute, and every ten minutes the collector closes and reopens
every listener. The main subscriptions with a parser also run its
event rules and hold its repeats back. It fails on any lost message, any error counter, a
health other than ok, a parser's port without repeats or a device
parser's without events, growing library objects (a repeat filter that
keeps more than the lines sent counts as growth), or memory in use
growing faster than 5 MB or 20,000 of Python's blocks an hour. The
process's RSS has a wider limit, 20 MB an hour in runs of an hour or
more: it also holds freed memory the C library keeps, which differs from
run to run. In a run of 22 minutes at 300 lines a second RSS grew from 50
to 68 MB, all of it such freed memory; what was in use stayed at 7.5 to
7.9 MB and 125,000 to 136,000 blocks.

```
python scripts/soak.py --minutes 60
```

The nightly run keeps its JSON report, with a sample every minute, as
an artifact. Results so far: [performance.md](performance.md#soak-every-kind-of-port-for-110-minutes-december-2026).

## With real devices

Tests against documentation show that the library does what the
documents say; only a device shows what it really sends. Every device
checked so far is listed under "Tested devices" in the
[README](../README.md#tested-devices). Before 1.0, a Sophos Firewall
(SFOS 22.0.3) runs into a real Home Assistant (Proxmox VM, Home
Assistant OS, Python 3.14) through the diagnose integration:

| test | what | state (16 December 2026) |
| --- | --- | --- |
| T1 long run | syslog and NetFlow for days, no loss, no growth | passed: two runs of about 14.5 hours each on 0.7.3 (see [performance.md](performance.md#a-real-home-assistant-days-of-a-sophos-firewall)); again 8.7 hours on 1.0.0b2 with four entries at once (standard, legacy, TLS, NetFlow): about 1.1 million lines and 294,888 flows, none lost, library objects flat; the firewall closed and reopened its TLS connection 12 times by itself without losing a line |
| T2 events | the Sophos presets over a day, a gateway change if possible | passed: 196 events in 13 hours on 1.0.0b1, the same from the standard and the legacy entry. Found that prune() forgot gateway states (fixed in 1.0.0b2). Not seen on a real firewall: a gateway change (the test firewall has one WAN), so the gateway text "Gateway <name> is Up/Down" is still unverified |
| T3 TLS | 30 minutes over TLS with a Home Assistant restart in between | passed 15 December 2026: 31,229 lines in 30 minutes, none lost. Over 14 hours on 16 December the firewall opened a new connection every 45 minutes before closing the old one, none lost. After a restart it comes back only at its next 45-minute mark (seen: 16.5 minutes) unless its syslog setting is saved; the lines in between are lost over TLS ([sophos-tls.md](sophos-tls.md)) |
| T4 plain TCP | syslog over TCP without TLS | not possible: SFOS offers TLS only; plain TCP is covered by the soak |
| T5 legacy format | the "Device standard format" for an hour | passed: 13 hours on 1.0.0b1, 554,629 lines, none lost, none unparsed |
| T6 two entries, one port | each entry gets only its own sender | passed through the Home Assistant tests (two entries on one port, each with its own sender); not repeated on the device |
| T7 silence | a repair issue when the device goes quiet, gone when it sends again | passed (16 December 2026, TLS 6514 after a Home Assistant restart: the issue came after the set quiet minutes and cleared once the firewall sent again) |
| T8 reload and restart | the entry comes back and receives again | passed 15 December 2026: after a Home Assistant restart all three UDP entries received again at once (about 19,500 lines each from the standard and the legacy entry and 15,107 flows in 14 minutes, none lost); TLS comes back at the firewall's next 45-minute mark or when its syslog setting is saved, see T3 |

How to run such a test yourself, with any device: the `asnf-verify-*`
commands ([tools/README.md](../tools/README.md)) or the diagnose
integration's listening entries
([diagnose-integration.md](diagnose-integration.md)).
