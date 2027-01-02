# How aio-syslog-netflow compares

As of **2 January 2027**. aio-syslog-netflow **1.6.1** is compared
with every library, Home Assistant integration and collector looked at
while it was designed. Each project is rated on the same criteria, at
its latest release on that date.

This page is written by this project, so read it with that in mind. The
aim is a fair picture. Most of the other projects are something else: a
daemon, a pipeline or a full product rather than a library for one
Python event loop. The section
[Where others are better](#where-others-are-better) lists what they do
and this library does not. If something here is wrong or out of date,
please open an issue.

## Method

1. **Which projects.** Every project considered during the design
   (December 2026) that receives or decodes syslog or NetFlow. Two
   parser-only packages, syslog-rfc5424-parser (last release 2019) and
   syslogmp (2021), are named in the list but not rated: they have no
   receiving side, so most criteria do not apply.
2. **Which version.** The latest release on 2 January 2027, from PyPI
   or the project's git tags. Its source was read at that tag; for
   Vector, Fluent Bit and Telegraf, rated before at an earlier
   release, the changes since then were read. Since the page of
   23 December 2026 only Fluent Bit and this library had a new
   release; no rating of Fluent Bit changed with it.
3. **Which criteria.** The fixed catalogue below, the same for every
   project. A criterion that does not apply to a project (a TLS
   question for a UDP-only server) is marked "—".
4. **How rated.** From the source code at the tag: configuration
   options and their defaults, and what the code does. Defaults are
   rated, with what can be configured in brackets. Some behaviour was
   also run: GoFlow2's NetFlow edge cases with its own decoders, and
   Telegraf's NetFlow captures and go-syslog's test lines with this
   library. Where a behaviour could not be settled from the code,
   the cell says "not settled" rather than guess.
5. **Not rated.** Storage, outputs, user interfaces and speed, where
   the projects are too different to put in one column. They are
   described in [Where others are better](#where-others-are-better).
   netflume is embedded in this library with local patches, so its
   rows on hostile input are left out: rating its release against
   our own patches would not be a like-for-like comparison.

No code was copied from any project. netflume's v9/IPFIX parser is
embedded on purpose, under its MIT licence, with the local changes kept
as patch files (`scripts/netflume-patches/`).

## The projects

| Short name | Project | Kind | Language | Licence | Version rated |
| --- | --- | --- | --- | --- | --- |
| **asnf** | aio-syslog-netflow | Library: syslog and NetFlow receiver for asyncio | Python | MIT | 1.6.1 (2026-12-28) |
| netflume | [mjaksn/netflume](https://github.com/mjaksn/netflume) | Library: NetFlow decoder and small collector | Python | MIT | 0.6.0 (2026-09-11) |
| netflow | [bitkeks/python-netflow-v9-softflowd](https://github.com/bitkeks/python-netflow-v9-softflowd) | Library and threaded collector | Python | MIT | 0.12.2 (2023-08-20) |
| aiosyslogd | [cwt/aiosyslogd](https://github.com/cwt/aiosyslogd) | Syslog server with storage and web UI | Python | MIT | 1.6.0 (PyPI has 1.5.0) |
| syslog-rx | [zollak/homeassistant-syslog-receiver](https://github.com/zollak/homeassistant-syslog-receiver) | Home Assistant integration | Python | MIT | 1.3.0 |
| HomeSec | [domo-monster/HomeSecurityAssistant](https://github.com/domo-monster/HomeSecurityAssistant), `netflow.py` | Home Assistant integration | Python | Apache-2.0 | 0.16.1 |
| GoFlow2 | [netsampler/goflow2](https://github.com/netsampler/goflow2) | Flow collector and decoders | Go | BSD-3-Clause | 2.2.7 |
| Akvorado | [akvorado/akvorado](https://github.com/akvorado/akvorado) | Flow analytics with database and console | Go | AGPL-3.0 | 2026.12.0 |
| Vector | [vectordotdev/vector](https://github.com/vectordotdev/vector), syslog source | Observability pipeline | Rust | MPL-2.0 | 0.64.0 |
| Fluent Bit | [fluent/fluent-bit](https://github.com/fluent/fluent-bit), syslog input | Log pipeline | C | Apache-2.0 | 5.2.3 |
| rsyslog | [rsyslog/rsyslog](https://github.com/rsyslog/rsyslog) | Syslog daemon | C | Apache-2.0, LGPL-3.0 | 8.2612.1 |
| syslog-ng | [syslog-ng/syslog-ng](https://github.com/syslog-ng/syslog-ng) | Syslog daemon | C | GPL-2.0, LGPL-2.1 | 4.13.1 |
| Telegraf | [influxdata/telegraf](https://github.com/influxdata/telegraf), syslog and netflow inputs | Metrics agent | Go | MIT | 1.41.0 |
| OTel | [opentelemetry-collector-contrib](https://github.com/open-telemetry/opentelemetry-collector-contrib), syslog and netflow receivers | Telemetry collector | Go | Apache-2.0 | 0.167.0 |

Telegraf and OTel decode NetFlow with GoFlow2's decoder packages and
syslog with go-syslog; Akvorado decodes packet bytes with GoFlow2 too.

## Criteria

**Syslog (S).** For projects that receive syslog.

| ID | Criterion | What counts |
| --- | --- | --- |
| S1 | Transports | UDP, TCP, TLS, others |
| S2 | Client certificates (mTLS) | the receiver can require and check a client certificate |
| S3 | Revocation lists (CRL) | a CRL can be given for client certificates |
| S4 | Certificates reloaded | a renewed certificate, key or CA takes effect without a restart |
| S5 | Framing | which frame ends are understood (LF, octet counting, NUL) and whether the mode is found per frame or fixed |
| S6 | Largest message | default, and whether it can be set |
| S7 | Message over the limit | what happens to it and to the connection |
| S8 | Formats parsed | RFC 5424, RFC 3164, vendor formats |
| S9 | A line that does not parse | delivered, delivered and marked, or dropped |
| S10 | RFC 3164 year | how the missing year is chosen |
| S11 | Senders allowed | a list of allowed senders, by network, for UDP and TCP |
| S12 | Connection limits | in all, and per sender, by default |
| S13 | Quiet connections | closed after a time by default, or kept |
| S14 | Losses counted | drops counted where they happen, by cause |
| S15 | Memory between socket and consumer | bounded, and how |
| S16 | Several consumers on one port | whether two users in one process can share a port without losing packets |

**NetFlow (N).** For projects that receive or decode NetFlow.

| ID | Criterion | What counts |
| --- | --- | --- |
| N1 | Versions | NetFlow v5, v9, IPFIX, and sFlow |
| N2 | Receiving | how datagrams are read |
| N3 | Exporters allowed | a list of allowed exporters, by network |
| N4 | Template store bounded | a limit on how many templates are kept |
| N5 | Templates scoped by | what keeps two exporters' templates apart |
| N6 | Templates kept across a restart | saved and loaded again |
| N7 | v5 record count checked | the header's count against the datagram's length |
| N8 | One bad set | what happens to the rest of the datagram |
| N9 | Lost flows from sequence numbers | gaps found and counted |
| N10 | Sampling rate | read per flow (v5 header, v9/IPFIX options), and applied |
| N11 | Biflows (RFC 5103) | reverse counters turned into traffic |
| N12 | Exporter clock | a wrong exporter clock is noticed |

**Statistics and events (E).** For projects that work on what they
receive, not only pass it on. New with 0.6.0.

| ID | Criterion | What counts |
| --- | --- | --- |
| E1 | Repeats folded | the same message from one sender becomes one with a count |
| E2 | Counted events | "N matching messages within X seconds per key" raises one event |
| E3 | Summaries per window | counts per sender, field value, host or protocol, closed per interval |
| E4 | Distinct counts | how many different peers or ports, in bounded memory |
| E5 | Rate limit | how many events or messages a rule or stream may pass |

**Project (P).** For every project.

| ID | Criterion | What counts |
| --- | --- | --- |
| P1 | Runtime dependencies | what installing it pulls in |
| P2 | Fits inside an asyncio program | runs in the caller's event loop without threads or a separate process |
| P3 | Tests in the repository | a test suite, and fuzzing if any |
| P4 | Activity | date of the latest release |

## Syslog

| | asnf | syslog-rx | aiosyslogd | Vector | Fluent Bit | rsyslog | syslog-ng | Telegraf | OTel |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **S1** Transports | UDP, TCP, TLS | UDP, TCP, TLS | UDP | UDP, TCP, TLS, Unix | UDP, TCP, TLS, Unix | UDP, TCP, TLS, RELP, Unix | UDP, TCP, TLS, Unix | UDP, TCP, TLS, Unix | UDP, TCP, TLS |
| **S2** mTLS | ✓ | ✗ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **S3** CRL | ✓ (along the whole chain when the file holds every CA's list) | ✗ | — | ✗ | ✓ | ✓ | ✓ | ✗ | ✗ |
| **S4** Certificates reloaded | ✓ (file change seen within 30 s; connections with a certificate revoked since are closed) | ✗ | — | ✗ | ✓ (checked at each new session; CRL not) | ✗ (restart) | on configuration reload | ✗ | ✓ (`reload_interval`) |
| **S5** Framing | LF, octet counting, NUL; per frame | LF | one message per datagram | LF, octet counting; per frame | LF or NUL, or octet counting; fixed per listener | LF, octet counting; per frame | LF, octet counting; per connection | LF or NUL, or octet counting; fixed per listener | LF or NUL, or octet counting; fixed per receiver |
| **S6** Largest message | 8 KiB (2–64 KiB) | 64 KiB (asyncio's limit) | one datagram | 100 KiB (TCP; set) | 32 KiB (set) | 8 KiB (set) | 64 KiB (set) | 8 KiB for octet frames (set) | 1 MiB (set) |
| **S7** Over the limit | dropped and counted, connection kept | not settled | — | LF: skipped, connection kept; octet: skipped, then closed | connection closed | split into several messages | cut, or handed on in pieces | octet: error | connection ends (scanner error) |
| **S8** Formats | RFC 5424, RFC 3164, Sophos SFOS, OpenWrt, UniFi (with CEF), MikroTik, pfSense/OPNsense (`filterlog` and their other programs), Linux firewalls (EdgeRouter, VyOS, DD-WRT); only Sophos and part of OpenWrt checked on a device | PRI only | RFC 5424 regex; RFC 3164 rewritten to 5424; FortiOS | RFC 5424, RFC 3164 | regex parsers (RFC 5424, RFC 3164) | RFC 5424, RFC 3164, many parser modules | RFC 5424, RFC 3164, many parsers | RFC 5424 or RFC 3164 (one per listener) | RFC 5424 or RFC 3164 (one per receiver) |
| **S9** Unparsed line | delivered, marked with the problem | delivered | stored as message; non-UTF-8 dropped | dropped | dropped | delivered | delivered, tagged | dropped, error reported | delivered (`on_error: send`), error logged |
| **S10** RFC 3164 year | latest year at most 31 days ahead, in a set time zone | — | this year, or last year if that would be in the future; host time zone | inferred one way, by UTC month; host time zone | not settled | year of receipt | December/January rule | year of receipt | year of receipt |
| **S11** Senders allowed | by network, UDP and TCP, before decoding | exact addresses | ✗ | TCP only (`permit_origin`) | ✗ | ✓ (`AllowedSender`, by network) | ✗ (filters after receipt) | exact addresses, UDP only | ✗ |
| **S12** Connection limits | 32 in all (set), 4 per sender (fixed) | ✗ | — | ✗ (`connection_limit`) | 64 in all | 200 in all (set) | 10 in all (set) | ✗ (`max_connections`) | ✗ (`max_connections`) |
| **S13** Quiet connections | kept; keepalive finds dead peers; when every slot is taken an idle one can give way | kept | — | kept | closed after 10 minutes (`net.io_timeout`); above half the limit the longest idle goes sooner | kept | kept | kept (`read_timeout`) | kept (`connection_idle_timeout`) |
| **S14** Losses counted | ✓ by cause and sender: kernel, ring, oversize, framing, limits | ✗ | ✗ | ~ | ~ | ✓ (queue statistics) | ✓ (statistics) | ~ | ~ |
| **S15** Memory | byte budget per listener, ring with fair share per sender | asyncio stream buffers | ✗ unbounded queue | buffers, optional disk buffer | chunk buffers, optional filesystem | queues, optional disk | queues, optional disk | not settled | queue (`max_queue_length`, UDP) |
| **S16** Shared port | ✓ one listener per loop and port, many subscriptions | ~ its own entries share one listener (since 1.3.0); another integration on the port gets "address already in use" | ✗ | — | — | — | — | — | — |

## NetFlow and IPFIX

| | asnf | netflume | netflow | HomeSec | GoFlow2 | Akvorado | Telegraf | OTel |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **N1** Versions | v5, v9, IPFIX | v5, v9, IPFIX | v1, v5, v9, IPFIX | v5, v9, IPFIX | v5, v9, IPFIX, sFlow | v5, v9, IPFIX, sFlow | v5, v9, IPFIX, sFlow | v5, v9, IPFIX, sFlow |
| **N2** Receiving | asyncio, burst reads | blocking socket with poll | threads | asyncio | goroutines | worker sockets, then Kafka | goroutine | workers and queue |
| **N3** Exporters allowed | by network, before decoding | ✗ | ✗ | by network | ✗ | ✗ | ✗ | ✗ |
| **N4** Template store bounded | ✓ in all and per address; a template in use is not pushed out | not rated | ✗ | per address (256) | ✗ | ✗ | ✗ (GoFlow2) | ✗ (GoFlow2) |
| **N5** Templates scoped by | address, domain, version | address, domain | template ID only, shared by all exporters | address, version, domain | address and port, domain | address, domain | GoFlow2 | GoFlow2 |
| **N6** Kept across a restart | ✓ (export/import, 24 h) | ✗ | ✗ | ✗ | ✗ | ✓ (to disk) | ✗ | ✗ |
| **N7** v5 count checked | ✓ | not rated | a short record raises; datagram dropped | ✓ | ✗ (a 24-byte header claiming 65,535 records gives 65,535 empty flows) | GoFlow2 | GoFlow2 | GoFlow2 |
| **N8** One bad set | rest decoded, counted | not rated | datagram dropped | datagram dropped | datagram dropped | datagram dropped | datagram dropped | datagram dropped |
| **N9** Lost flows | ✓ learns how an exporter numbers (flows or exports, before or after its own) | ✓ (gap events) | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ (number passed on) |
| **N10** Sampling rate | read per sampler and applied in the aggregator | read (`sampling_rate`) | raw fields | ✗ | read per flow | read and applied, with default and override rates | raw fields | read per flow |
| **N11** Biflows | ✗ (reverse counters kept as fields) | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ |
| **N12** Exporter clock | ✓ skew counted, flow times bounded | ✗ | ✗ | ✗ (export time used) | ✗ | ✗ | ✗ | ✗ |

## Statistics and events

Only the projects that do any of this are listed; the libraries,
integrations and NetFlow collectors not shown have none of E1 to E5,
except Akvorado (E3).

| | asnf | rsyslog | syslog-ng | Vector | Fluent Bit | Telegraf | Akvorado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **E1** Repeats folded | ✓ `RepeatFilter`: per sender, host, app, severity and text, fields that differ per repeat ignored, ends with a count | ✓ "message repeated n times" (off by default) | ✓ `suppress()` per destination | ~ `dedupe` drops copies, no count | not rated | ~ `dedup` drops unchanged metrics | — |
| **E2** Counted events | ✓ `EventRule`: count within a window per key, cooldown, bounded groups; can follow a state (up/down) per key | ✗ | ✓ `grouping-by` (correlation) | ~ `reduce` merges events by condition | ~ `log_to_metrics` counts | not rated | ✗ |
| **E3** Summaries per window | ✓ in memory, bounded: syslog per severity, sender and field; flows per host, pair, protocol, port, network; history of the last windows | ~ `dyn_stats` counters per key | ✗ | ✓ `aggregate` (metrics) | ~ `log_to_metrics` | ✓ `basicstats`, `topk` | ✓ top-N plus "Other", in ClickHouse |
| **E4** Distinct counts | ✓ peers and ports per local host, exact up to 16, then a keyed HyperLogLog | ✗ | ✗ | not rated | not rated | not rated | not rated |
| **E5** Rate limit | events per rule and minute | input rate limits | `throttle()` per destination | `throttle` | `throttle` | not rated | — |

Akvorado works on stored flows with SQL, so its numbers are exact but
need ClickHouse. Vector, Fluent Bit and Telegraf offer more
transforms, configured in their own files; this library offers a few
fixed helpers, bounded and tested, that run in the consumer's event
loop.

## Project

| | asnf | netflume | netflow | aiosyslogd | syslog-rx | HomeSec | GoFlow2 | Akvorado | Vector | Fluent Bit | rsyslog | syslog-ng | Telegraf | OTel |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **P1** Dependencies | none | none | none | 6 (aiosqlite, Meilisearch SDK, Quart, loguru, …) | Home Assistant | Home Assistant | Go binary | Kafka, ClickHouse | binary | binary | binary | binary | binary | binary |
| **P2** In an asyncio program | ✓ | ~ (poll from the loop) | ✗ (threads) | ✗ (its own server) | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **P3** Tests | ✓ 100 % branches on untrusted input, property tests, mutation tests, fuzzing on every code change and nightly | ✓ with fuzz tests | ✓ few | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ OSS-Fuzz | ✓ testbench of over 2,400 cases | ✓ | ✓ | ✓ |
| **P4** Latest release | 2026-12 | 2026-09 | 2023-08 | 2026-08 | 2026-12 | 2026-10 | 2026-09 | 2026-12 | 2026-12 | 2026-12 | 2026-12 | 2026-12 | 2026-12 | 2026-12 |

✓ yes · ~ partly · ✗ no · — does not apply. "(set)" means the value
can be configured. A ✗ followed by an option name means the option
exists but is off or unlimited by default.

## Where others are better

- **Speed.** The Go, Rust and C programs use several cores and are far
  faster. This library runs in one Python event loop: on a 4-core
  cloud container about 225,000 to 300,000 NetFlow v5 flows/s, about
  a third more IPFIX flows/s than the 60,000 to 90,000 measured for
  0.5.0, and 20,000 to 40,000 syslog messages/s over UDP without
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
- **sFlow and biflows (N1, N11).** GoFlow2, Akvorado, Telegraf and OTel
  read sFlow; Akvorado also turns RFC 5103 biflows into traffic.
- **Larger messages (S6).** Vector, syslog-ng and OTel accept larger
  messages by default; here 64 KiB is the most.
- **Unix sockets and RELP (S1).** rsyslog, syslog-ng, Vector, Fluent Bit
  and Telegraf receive on local sockets; rsyslog also speaks RELP.
- **Maturity.** rsyslog and syslog-ng have run for many years on most
  Linux systems; Fluent Bit is fuzzed on OSS-Fuzz and netflume has
  fuzz tests. This library has been stable (1.x) only since
  16 December 2026, has one maintainer, and has been checked against two
  real device types (Sophos Firewall, and OpenWrt access points, with
  softflowd for NetFlow v9 and IPFIX). Apart from its own Diagnose
  integration, no Home Assistant integration uses it in a release yet.
- **Ready to use.** syslog-rx and HomeSec install from HACS and work from
  the UI. This library needs an integration that uses it; its own
  Diagnose integration (HACS, as a custom repository) checks devices and
  raises events, but is no log viewer.
- **Small and simple.** netflume alone is a small, dependency-free
  decoder with its own collector, sequence and sampling handling. Code
  that only needs NetFlow, and owns its socket, does not need this
  library.
- **More transforms.** Vector, Fluent Bit and Telegraf can aggregate,
  deduplicate and throttle any field through configuration; Akvorado
  answers any question about stored flows with SQL. The helpers here
  are fixed in code.
- **Rule languages.** rsyslog and syslog-ng route and rewrite messages
  with rules and offer many parsers. This library parses RFC 3164,
  RFC 5424 and the logs of five kinds of firewall and router (S8), and
  hands everything else on as it came;
  its own rules (`EventRule`, like syslog-ng's grouping-by, and
  `RepeatFilter`) only count and group, they do not rewrite or route.

## Where this library is stronger

Read from the tables above:

- It is the only one built to share another program's event loop with
  a work and time budget, bounded memory (S15) and one shared port for
  several consumers (S16).
- It finds the framing per frame including NUL (S5), keeps the
  connection after an oversize message (S7), and keeps and marks lines
  it cannot parse (S9).
- It allows senders by network before decoding, for UDP and TCP alike
  (S11, N3), and limits connections per sender (S12).
- It counts every loss by cause and sender (S14).
- For NetFlow it bounds the template store (N4), keeps templates across
  a restart (N6), decodes the rest of a datagram after a bad set (N8),
  counts lost flows (N9) and notices a wrong exporter clock (N12).
- It computes summaries, distinct counts, folded repeats and counted
  events in the consumer's own process with fixed memory bounds (E1 to
  E5), without a database or a second program.
- It has no runtime dependencies (P1), a
  [threat model](threat-model.md), and reproducible releases.

## Templates are scoped by address, not port

Templates are scoped by exporter address, not address and port (N5).
RFC 7011 scopes them by transport session, which includes the port, so
two exporting processes on one address with the same observation
domain would disturb each other. That is rare for the devices this
library is built for, while many exporters come back on a new port
after a restart, which would orphan their saved templates and sequence
state. So the address stays the key, and the case is reported when it
happens: give each exporting process its own observation domain.

## Evidence

Where each rating of another project comes from, at the tag rated.

- **syslog-rx:** `server.py` (one regex for PRI, one shared listener per
  port since 1.3.0 instead of `SO_REUSEPORT`, string
  allowlist, `create_default_context(CLIENT_AUTH)` without
  `verify_mode`), no `tests/`.
- **aiosyslogd:** `server.py` (UDP endpoint only, `asyncio.Queue()`
  without a size, non-UTF-8 dropped), `rfc5424.py` (regexes; year from
  `now`, previous year if in the future).
- **netflume:** `collector.py` (selectors, `poll`), `decoder.py`
  (`_exporter_key`: templates, sequences and rates keyed by address),
  `sequence.py`, `sampling.py`.
- **netflow:** `collector.py` ("TODO: use per-client templates",
  threads), `v5.py` (count loop), `v9.py`/`ipfix.py` (templates by ID).
- **HomeSec:** `netflow.py` (`MAX_TEMPLATES_PER_EXPORTER`, length check
  for v5, keys `(host, version, source_id, template_id)`), `coordinator.py`
  (`SO_REUSEADDR`).
- **GoFlow2:** `decoders/netflowlegacy/netflow.go:52` (records allocated
  from the header's count), `decoders/netflow/netflow.go` (error ends
  the datagram), `utils/udp.go` (9,000-byte reads).
- **Akvorado:** `outlet/flow/decoder/netflow` (sampling, biflows),
  templates persisted, `inlet/flow/input/udp` (`SO_REUSEPORT` workers).
- **Vector:** `src/sources/syslog.rs` (`permit_origin`, `connection_limit`,
  `max_length`, no `tls_reloader`), `lib/codecs/src/decoding/framing/octet_counting.rs`,
  `lib/vector-core/src/tls/settings.rs` (`verify_certificate`, no CRL).
- **Fluent Bit:** `plugins/in_syslog/syslog_prot.c` (framing, buffers),
  `src/flb_downstream.c` (`net.max_connections`, `net.io_timeout`),
  `src/tls/` (`crl_file`, file stamps per session).
- **rsyslog:** `runtime/glbl.c:93` (8,096 bytes), `plugins/imtcp/imtcp.c`
  (`maxsessions`), `runtime/netstrm.c` (CRL file), `$AllowedSender`.
- **syslog-ng:** `lib/cfg.c:507` (65,536 bytes),
  `modules/afsocket/afsocket-source.c:1436` (10 connections),
  `lib/transport/tls-context.c` (CRL directory).
- **Telegraf:** `plugins/inputs/syslog/sample.conf` (framing, trailer,
  `max_message_length`, `allowed_sources`, `max_connections`),
  `syslog.go` (`CurrentYear`, parse errors), `plugins/common/tls/server.go`
  (`tls_allowed_cacerts`, no CRL), `plugins/inputs/netflow`.
- **Statistics and events (E):** rsyslog `runtime/syslogd-types.h`
  (`sFEATURERepeatedMsgReduction`), `runtime/dynstats.c`; syslog-ng
  `lib/logwriter.c` (`suppress`, `throttle`), `modules/correlation`
  (`grouping-by`); Vector
  `website/cue/reference/components/transforms/` (`dedupe`, `reduce`,
  `aggregate`, `throttle`); Fluent Bit `plugins/filter_throttle`,
  `plugins/filter_log_to_metrics`; Telegraf `plugins/processors/dedup`,
  `plugins/processors/topk`, `plugins/aggregators/basicstats`.
- **OTel:** `pkg/stanza/operator/input/tcp/config.go` (1 MiB,
  `max_connections`, `connection_idle_timeout`), `input.go` (scanner),
  `pkg/stanza/operator/helper/transformer.go` (`on_error: send`),
  `receiver/netflowreceiver` (GoFlow2 producer).
