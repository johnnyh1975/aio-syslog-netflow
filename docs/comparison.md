# How aio-syslog-netflow compares

As of **12 December 2026**. aio-syslog-netflow **0.4.0** (main after
the review-3 fixes) compared with the libraries, integrations and
collectors looked at while it was designed.

This page tries to be fair, and it is written by this project, so read it
with that in mind. Most of the other projects are something else: a
daemon, a pipeline or a full product, not a library for one Python event
loop. The tables compare what overlaps. The section
[Where others are better](#where-others-are-better) lists what they do
and this library does not. If something here is wrong or out of date,
please open an issue.

## Method

- Each project's source was read at the commit given below. Claims about
  behaviour come from that code. Some were also run: framing, RFC 3164
  variants and a TLS ClientHello against this library; GoFlow2's
  NetFlow edge cases against GoFlow2's own decoders; Telegraf's NetFlow
  captures and go-syslog's test lines against this library.
- "Latest release" was looked up on 12 December 2026 (PyPI, or the
  project's git tags). Changes after the analysed commit are not
  reflected.
- Only receiving and decoding are compared: syslog over UDP, TCP and TLS,
  and NetFlow v5, v9 and IPFIX. Storage, outputs and user interfaces are
  named, not rated.
- No code was copied from any of them. The NetFlow v9/IPFIX parser of
  netflume is embedded on purpose, with its MIT licence and the local
  changes kept as patch files (`scripts/netflume-patches/`).

## The projects

| Project | Kind | Language | Licence | Analysed at | Latest release (12 Dec 2026) |
| --- | --- | --- | --- | --- | --- |
| **aio-syslog-netflow** | Library: syslog and NetFlow receiver for asyncio | Python | MIT | — | 0.4.0 |
| [netflume](https://github.com/mjaksn/netflume) | Library: NetFlow v5/v9/IPFIX decoder | Python | MIT | 0.6.0 | 0.6.0 |
| [netflow](https://github.com/bitkeks/python-netflow-v9-softflowd) (bitkeks) | Library and threaded collector: NetFlow v1/v5/v9/IPFIX | Python | MIT | 71fb316 | 0.12.2 (August 2023) |
| [aiosyslogd](https://github.com/cwt/aiosyslogd) | Syslog server with storage and web UI | Python | MIT | 1.6.0 | 1.6.0 (PyPI: 1.5.0) |
| syslog-rfc5424-parser, syslogmp | Syslog parsers only | Python | ISC, MIT | — | 0.3.2 (2019), 0.4 (2021) |
| [homeassistant-syslog-receiver](https://github.com/zollak/homeassistant-syslog-receiver) | Home Assistant integration: syslog events | Python | MIT | c8c4032 (1.2.2) | 1.2.2 |
| [HomeSecurityAssistant](https://github.com/domo-monster/HomeSecurityAssistant), module `netflow.py` | Home Assistant integration with a NetFlow listener | Python | Apache-2.0 | 6531c64 (0.16.1) | 0.16.1 |
| [GoFlow2](https://github.com/netsampler/goflow2) | Flow collector and decoder libraries | Go | BSD-3-Clause | 074cae1 | 2.2.7 |
| [Akvorado](https://github.com/akvorado/akvorado) | Flow analytics: collector, enrichment, ClickHouse, web console | Go | AGPL-3.0 | 89ba380 | 2026.12.0 |
| [Vector](https://github.com/vectordotdev/vector) | Observability pipeline (syslog source) | Rust | MPL-2.0 | fdcdeb8 | 0.63.0 |
| [Fluent Bit](https://github.com/fluent/fluent-bit) | Log and metric pipeline (syslog input) | C | Apache-2.0 | 7b9a074 | 5.2.1 |
| [rsyslog](https://github.com/rsyslog/rsyslog) | Syslog daemon and router | C | Apache-2.0, LGPL-3.0 | 6dbe8ef | 8.2612.1 |
| [syslog-ng](https://github.com/syslog-ng/syslog-ng) | Syslog daemon and router | C | GPL-2.0, LGPL-2.1 | 8a920ed | 4.13.1 |
| [Telegraf](https://github.com/influxdata/telegraf) | Metrics agent (syslog and netflow inputs, using go-syslog and GoFlow2) | Go | MIT | 28a3eb2 | 1.40.4 |
| [OpenTelemetry Collector contrib](https://github.com/open-telemetry/opentelemetry-collector-contrib) | Telemetry collector (syslog receiver; netflow receiver in alpha, using GoFlow2) | Go | Apache-2.0 | de9ae7e | 0.167.0 |

## What each one is for

- **Daemons and pipelines** (rsyslog, syslog-ng, Vector, Fluent Bit,
  Telegraf, OpenTelemetry Collector) run as their own service, use
  several cores, buffer and forward to many destinations. They are the
  right choice when logs have to be stored, routed or shipped.
- **Flow collectors** (GoFlow2, Akvorado) are built for ISP and data
  centre volumes. Akvorado adds enrichment, a database and a web
  console.
- **Home Assistant integrations** (homeassistant-syslog-receiver,
  HomeSecurityAssistant) are ready to install and configure in the UI.
- **Python libraries** (netflume, netflow, the parsers) decode bytes;
  netflow also ships a threaded collector.
- **aio-syslog-netflow** is a library for code that already runs an
  asyncio loop, such as a Home Assistant integration. It receives syslog
  and NetFlow on shared ports inside that loop, with bounded memory and
  time, and has no runtime dependencies. It stores nothing, shows
  nothing and forwards nothing.

## Syslog receiving

✓ yes · ~ partly · ✗ no · — does not apply. "Not checked" where the
analysis did not cover it.

| | aio-syslog-netflow | homeassistant-syslog-receiver | aiosyslogd | Vector | Fluent Bit | rsyslog | syslog-ng | Telegraf / OTel (go-syslog) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| UDP, TCP | ✓ | ✓ | UDP only | ✓ (also Unix sockets) | ✓ (also Unix sockets) | ✓ | ✓ | ✓ |
| TLS | ✓ | ✓ (server certificate only) | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Client certificates (mTLS), CRL | ✓, ✓ (both reloaded on change) | ✗ | — | ✓, not checked | ✓, ✓ (CRL not reloaded) | ✓ | ✓ | not checked |
| Certificates reloaded without restart | ✓ | ✗ | — | ✗ for syslog | ✓ (on each new session) | not checked | not checked | not checked |
| Framing: LF, octet counting, NUL | all three, per frame | LF only | — | LF and octet counting; NUL not a delimiter | one mode per listener; LF or NUL ends a line | LF and octet counting; NUL not a delimiter | all, with options | LF and octet counting |
| Message larger than the limit | dropped and counted; the connection stays | asyncio limit (64 KiB) | — | line skipped, connection stays; bad octet frame closes | connection closed | split into several messages | cut (`trim-large-messages`) or passed on in pieces | not checked |
| Largest message | 2 to 64 KiB, set per listener (default 8 KiB) | 64 KiB | — | 100 KiB | 32 KiB (configurable) | configurable | 64 KiB (configurable) | configurable |
| RFC 5424 and RFC 3164 parsed | ✓ (RFC 3164 with year and zone inference) | ✗ (PRI only) | regex, 3164 rewritten to 5424 | ✓ (syslog_loose) | regex | ✓ (lax) | ✓ | ✓ |
| Line that does not parse | delivered as is, with what was wrong | delivered as text | not checked | dropped | dropped with a warning | delivered | delivered, tagged | not checked |
| Sophos SFOS key=value parser | ✓ | ✗ | ✗ | ✗ (line dropped) | ✗ (line dropped) | via rules | kv-parser (C escapes, which SFOS does not use) | ✗ |
| Senders allowed by network (CIDR) | ✓, before decoding, UDP and TCP | exact address strings | ✗ | TCP only | ✗ | ✓ | not checked | not checked |
| Losses counted, by cause and by sender | ✓ (kernel drops, ring, oversize, framing, rate limits) | ✗ | ✗ | ~ | ~ | ~ (queue counters) | ~ (statistics counters) | not checked |
| Quiet connections kept open | ✓ (keepalive finds dead peers) | ✓ | — | ✓ | idle connections evicted under load | ✓ | ✓ | not checked |
| Connection limits, per sender and in all | ✓ | ✗ | — | in all | in all (64) | in all | in all | not checked |
| Several consumers on one port | ✓ (one shared listener per loop) | ✗ (`SO_REUSEPORT` splits the packets) | ✗ | — | — | — | — | — |

## NetFlow and IPFIX receiving

| | aio-syslog-netflow | netflume | netflow (bitkeks) | HomeSecurityAssistant | GoFlow2 | Akvorado | Telegraf / OTel |
| --- | --- | --- | --- | --- | --- | --- | --- |
| v5, v9, IPFIX | ✓ ✓ ✓ | ✓ ✓ ✓ | ✓ ✓ ✓ (also v1) | ✓ ✓ ✓ | ✓ ✓ ✓ | ✓ ✓ ✓ | ✓ ✓ ✓ (GoFlow2) |
| sFlow | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ (Telegraf) |
| Listener included | ✓ (asyncio) | ✗ (decoder only) | threads | ✓ (asyncio) | ✓ | ✓ | ✓ |
| Template store bounded | ✓ (in all, per address, per domain; learned templates evicted last) | not compared | not checked | ✓ | ✗ | ✗ | as GoFlow2 |
| Templates kept across a restart | ✓ (export/import, 24 h) | not checked | not checked | ✗ | ✗ | ✓ (to disk) | not checked |
| Templates keyed by | address and observation domain | address and observation domain | not checked | address | address and port | address and domain | as GoFlow2 |
| Records per datagram bounded | ✓ | not compared | not checked | not checked | ✗ (a 24-byte v5 header claiming 65,535 records gives 65,535 empty flows) | GoFlow2's decoder | as GoFlow2 |
| A bad set | rest of the datagram still decoded, counted | not compared | not checked | datagram dropped | whole datagram dropped | GoFlow2's decoder | as GoFlow2 |
| Lost flows from sequence numbers | ✓ (learns per exporter whether it numbers flows or exports) | ✗ | not checked | ✗ | ✗ | not checked | not checked |
| Sampling rate applied | ✓ (v5 header, v9/IPFIX options per sampler) | raw fields | not checked | ✗ | ✓ | ✓ (with default and override rates) | not checked |
| Biflows (RFC 5103) | ✗ (reverse counters only in `extra`) | not checked | not checked | ✗ | ✗ | ✓ | not checked |
| Exporter clock checked | ✓ (skew counted, flow times bounded) | not checked | not checked | ✗ (export time used) | ✗ | ✗ | not checked |
| Aggregated views | ✓ (`FlowAggregator`: top pairs and hosts, ports, protocols, interfaces) | ✗ | analyzer script | ✓ (inside the integration) | ✗ | ✓ (database, console) | as metrics |
| Several consumers on one port | ✓ | — | ✗ | ✗ (`SO_REUSEADDR`: the last socket bound gets every packet) | — | — | — |

## Where others are better

- **Speed.** The Go, Rust and C programs use several cores and are far
  faster. This library runs in one Python event loop: on a 4-core
  cloud container about 300,000 NetFlow v5 flows/s, about 90,000 IPFIX
  flows/s, and 20,000 to 40,000 syslog messages/s over UDP without
  loss ([performance.md](performance.md)). That is plenty for a home
  or small office firewall, not for an ISP.
- **Storage, search and dashboards.** Akvorado (ClickHouse and a web
  console) and aiosyslogd (SQLite or Meilisearch with a web UI) keep
  and show the data. This library hands it over and keeps only bounded
  summaries.
- **Durable buffering and forwarding.** Vector, Fluent Bit, rsyslog and
  syslog-ng can buffer to disk and forward to many destinations. Here a
  full ring drops and counts.
- **Enrichment.** Akvorado adds interface names and speeds (SNMP, gNMI),
  BGP data, GeoIP and labelled networks.
- **sFlow and biflows.** GoFlow2, Akvorado and Telegraf read sFlow;
  Akvorado also reads RFC 5103 biflows. Neither is supported here.
- **Maturity.** rsyslog and syslog-ng have run for many years on most
  Linux systems; rsyslog's test bench has over 2,400 cases and Fluent
  Bit is fuzzed on OSS-Fuzz. This library is alpha (0.x), has one
  maintainer and has been checked against one real device type (Sophos
  Firewall). NetFlow v9 and IPFIX have been checked against recorded
  datagrams, not yet against a live exporter.
- **Ready to use.** homeassistant-syslog-receiver and
  HomeSecurityAssistant install from HACS and work from the UI. This
  library needs an integration that uses it.
- **Small and simple.** netflume alone is a small, dependency-free
  decoder. Code that only needs to decode datagrams it already has does
  not need this library's listener.
- **More syslog options.** rsyslog and syslog-ng offer rule languages,
  many parsers, Unix sockets and per-message routing. This library
  parses RFC 3164, RFC 5424 and Sophos SFOS, and hands everything else
  on as it came.

## Where this library is stronger

- It is built to share a Home Assistant event loop: every step has a
  work and time budget, memory is bounded by bytes, and decoding never
  blocks the loop for long ([limits.md](limits.md)).
- Several integrations can listen on one port at the same time: each
  gets the senders it allows, and nobody steals packets.
- Every loss is counted by cause, and per sender where it is known,
  so a consumer can tell "nothing sent" from "sent and lost".
- It reads Sophos SFOS lines and keeps lines that do not parse. For
  RFC 3164 it infers the year from the receive time in both directions
  (a message from late December read in January, and a sender's clock
  a little ahead), where several others use the receive year or shift
  only one way.
- NetFlow decoding is bounded against hostile datagrams, learns how
  each exporter numbers its exports, and keeps templates across a
  restart.
- It has no runtime dependencies, a threat model
  ([threat-model.md](threat-model.md)), 100 % branch coverage on the
  modules that read untrusted input, and reproducible releases.

## Deliberately not done

- Storage, outputs, user interface: left to the consumer.
- sFlow, until someone asks for it.
- Keying NetFlow exporters by address and port. RFC 7011 scopes
  templates by transport session, which includes the port, and two
  exporting processes on one address with the same observation domain
  can therefore disturb each other here. An exporter that restarts
  usually comes back on a new port, though, which would orphan its
  templates and sequence state. This is still being weighed.
- Dropping lines or flows that cannot be read or enriched: they are
  delivered with what is known, and counted.
- Anything taken from Akvorado's code (AGPL); only ideas were used.

## Sources

The detailed notes behind this page (one per project, with file and
line references) are kept outside the repository. Each project's
repository is linked in the table above.
