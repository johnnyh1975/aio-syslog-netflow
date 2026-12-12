# aio-syslog-netflow

[![CI](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/LICENSE)

An async Python library that receives **Syslog** (RFC 5424 and RFC 3164,
over UDP, TCP and TLS) and **NetFlow** (v5, v9 and IPFIX), made to be shared
by several consumers in one process, such as several Home Assistant
integrations.

> **Status: alpha (0.x).** Syslog over UDP, TCP and TLS, NetFlow v5,
> v9 and IPFIX, and the Sophos Firewall parser work. The API may still change
> between 0.x releases; pin the exact version.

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
- **Device parsers.** Sophos Firewall (SFOS) key=value lines arrive
  split into fields, checked against real firewall lines; other
  messages arrive as RFC 5424, RFC 3164 or plain text. RFC 3164 also in
  the forms real devices send: Cisco sequence numbers, years and
  fractions, RFC 3339 times (rsyslog forwarding), any-case months,
  tags such as `%ASA-6-302013` or UniFi's `U7PG2,a1b2c3,v6.6.55`.

## Install

```bash
pip install aio-syslog-netflow
```

```python
import aio_syslog_netflow as asnf
```

## Use

```python
import aio_syslog_netflow as asnf


def on_batch(batch: asnf.Batch) -> None:
    # Runs in the event loop: count and buffer, never block.
    for message in batch.messages:
        ...
    if batch.losses:
        ...  # e.g. {"ring_overflow": 12} since the previous batch


hub = asnf.get_hub()
handle = await hub.subscribe(
    asnf.ListenerSpec(asnf.Transport.UDP, 5140),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_batch, max_severity=4),
)
...
print(handle.stats())  # {"listener": {...}, "subscription": {...}}, no addresses
await handle.close()  # the last subscription releases the port
```

A second consumer that subscribes to the same `ListenerSpec` shares the
port and receives only its own senders. Different settings for a port
already in use raise `ListenerConflictError`; a port held by another
process raises `PortInUseError`.

A syslog message may be up to 8 KiB by default;
`ListenerSpec(..., max_message=...)` sets 2 to 64 KiB for that port.
Longer messages are cut to the limit on TCP and TLS (`messages_cut`)
and dropped on UDP (`oversize`).

Text is read as UTF-8. Older devices that send another character set
are read correctly with `legacy_encoding`, for example
`Subscription(..., legacy_encoding="cp1252")`: messages that are valid
UTF-8 stay UTF-8, only the others are decoded in that codec. Without it,
their invalid bytes become U+FFFD. Either way, messages that are not
valid UTF-8 are counted as `not_utf8`. The codec
must be ASCII-compatible, since the syslog header is ASCII.

Message text is delivered as the sender sent it. For text shown to
people, `strip_control=True` removes terminal escape sequences (colours,
window titles) and replaces every other control character but tab with
U+FFFD, in every field.

A Sophos Firewall sends key=value pairs and no syslog header. With
`parser=asnf.parsers.SOPHOS_SFOS` each of its messages carries `fields`
(the pairs, values as text, in the line's order), `parser="sophos_sfos"`
the line's own time in `timestamp`, and the firewall's `device_name` as
`hostname`. A line cut short, cut to `max_message` on TCP or TLS, or
over a limit gives the fields it holds,
with `fields_partial` set and counted in `parse_partial`. A line the
parser cannot read is delivered unchanged and counted in the
subscription's `parse_errors`.
See [docs/sophos.md](docs/sophos.md).

Batches reach a subscription at most ten times a second, earlier when
1,000 messages or 1 MiB are waiting. The callback must be a plain
function: it runs in the event loop and is never awaited, so a coroutine
function is refused with `ConfigError`.

Everything not delivered is counted by reason. Losses before routing,
when nobody can tell whose message it was, reach every subscription on
the port in `batch.losses`: `oversize`, `framing_errors` (a TCP frame
with a bad length, skipped to the next line feed, NUL or frame start),
`truncated` (a TCP connection ended inside an octet-counted frame; a
last line without its line feed is delivered), `tls_on_plain_port` (a sender speaks
TLS to a plain TCP port), `ring_overflow` (UDP only; TCP stops
reading instead), `internal_errors` and, on Linux, `kernel_drops` read
from `/proc/net/udp`. They arrive even when nothing else does: a batch
may hold no messages and only losses (it is still true in `if batch:`).
Losses that concern no current subscription
(`unrouted`, `discarded_on_close`) appear only in the statistics.

Every limit (ring, connections, batch size, tracked exporters) is
listed with what happens when it is reached in
[docs/limits.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/limits.md).

What the library defends against, and what it leaves to consumers, is in
[docs/threat-model.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/threat-model.md).

`handle.stats()` returns two groups: `listener` (counters of the shared
port) and `subscription` (`delivered`, `filtered`, `pending`, `batches`,
`callback_errors`, `discarded_on_close`, and how long the callback took).
`handle.health()` sums that up for about the last five minutes:
`status` is `ok`, `degraded` (something was lost or refused, but data
gets through) or `failing` (nothing gets through, every batch raised in
the callback, or the handle is closed), and `problems` says why, with
stable names (`losses`, `all_lost`, `callback_failing`, `backpressure`,
`connections_rejected`, `tls_handshake_failures`, `tls_reload_failed`,
`flows_missing`, `missing_templates`, ...) that a Home Assistant
integration can use as repair-issue keys. A problem that stops drops out
by itself after the window, so wait for it to persist across a few
updates before raising an issue.

A device that simply stops sending loses nothing and refuses nothing.
To hear about that, give the subscription `silent_after` (seconds, 60
to 86,400): the health turns `failing` with `silent` when nothing came
from any sender for that long, and `degraded` with `sender_silent` when
some senders that sent before went quiet. Silence is measured with a
monotonic clock, so a wall clock set by NTP after boot does not fake it.
`handle.last_seen()` maps each sender to the wall-clock time of its last
message or export. It holds addresses, unlike `stats()`, so keep it out
of diagnostics users share. The first 64 senders are tracked; messages
of others are counted in `stats()["subscription"]["senders_not_tracked"]`.
`update()` forgets senders the new `sources` no longer accept. A Sophos Firewall sending over TLS needs this:
it does not reconnect by itself after the receiver restarted
([docs/sophos-tls.md](docs/sophos-tls.md)).

`handle.close()` delivers what was queued when it was called;
`close(flush=False)`, or a close that is cancelled, counts it as
`discarded_on_close` instead. Close every handle before the event loop
ends: an open one keeps its port bound until the process exits.

### Syslog over TLS

A TLS port (RFC 5425, usually 6514) is a TCP port with a certificate:

```python
handle = await hub.subscribe(
    asnf.ListenerSpec(
        asnf.Transport.TLS,
        6514,
        tls=asnf.TlsSettings(
            certfile="/ssl/fullchain.pem",
            keyfile="/ssl/privkey.pem",
            client_ca="/ssl/sender-ca.pem",  # optional: mutual TLS
        ),
    ),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_batch),
)
```

Senders are checked against the subscriptions before the handshake, so a
sender nobody wants costs no TLS work. With `client_ca`, a sender must
present a certificate issued by one of those CAs. Any certificate of
those CAs is accepted from any sender the subscriptions allow: it is not
tied to the sender's address, so give `client_ca` a CA that issues only
to your senders, list revoked ones with `crl="/ssl/sender-ca.crl"` (PEM,
only revocation lists, no certificates; keep it current, since OpenSSL
refuses every sender once the list is past its next update; when the
list changes, open connections of senders it now revokes are closed
within 30 s, `tls_closed_revoked`), or pin the
senders' certificates with `client_fingerprints=["AB:CD:...", ...]`
(SHA-256, as `openssl x509 -noout -fingerprint -sha256 -in sender.pem`
prints it; up to 64). A certificate of the CA that is not pinned is
refused right after the handshake, before anything it sent is read
(`tls_fingerprint_rejected`, which counts for `handle.health()` like a
failed handshake). With `client_ca`, every message carries the
sender's verified certificate as `message.tls_peer` (`subject`, the
common name; `names`, its DNS and IP subject alternative names;
`fingerprint`), so a consumer can tell which device sent it whatever
address it came from. TLS 1.2 is the oldest
version accepted (`min_version=asnf.TlsVersion.TLS_1_3` raises it). A
certificate or key that cannot be loaded, or a key with a password,
raises `ConfigError` naming the field before the port is bound. A
renewed certificate (for example from Let's Encrypt) is loaded within
30 seconds without rebinding (a copy that keeps the modification time
and size, such as `cp -p`, is noticed too); connections already open keep theirs, and
a renewal that cannot be loaded keeps the old one (`tls_reload_failures`).
Finished handshakes are counted as `tls_handshakes`, failed ones as
`tls_handshake_failures`; every TCP or TLS connection let in as
`connections_accepted`. Framing is as
for TCP: octet counting or a line feed, and a NUL ends a message too,
for Sophos firmware that sent one instead of a line feed.

A message longer than the limit is cut to it and delivered
(`messages_cut`, not counted as a loss); a bad frame costs that frame
only (`framing_errors`, its bytes in `bytes_skipped`), and framing goes
on at the next line feed, NUL or, on an octet-counted connection, the
next frame. The listener does
not close a TCP or TLS connection because it is quiet: Sophos SFOS does not connect again over TLS once a collector
closed on it. TCP keepalive finds a peer that is gone within about two
minutes (`connections_broken`). A port keeps up to 32 connections open,
at most 4 per sender; `ListenerSpec(..., max_connections=...)` sets 1 to
1,024. A connection gives its slot up only when a new one needs it:
one that never sent a message, or, when all slots are taken, the one
silent longest if that is over an hour (`connections_evicted`, the
latter also `connections_gave_way`; see
[docs/limits.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/limits.md)).

For a Sophos Firewall, step by step (certificates, firewall settings,
checking with `asnf-verify-syslog`): [docs/sophos-tls.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md).

To try it, make a self-signed certificate:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout privkey.pem -out fullchain.pem -days 825 \
  -subj "/CN=syslog.example.org" -addext "subjectAltName=DNS:syslog.example.org"
```

### NetFlow

A NetFlow port is a UDP port with `payload=asnf.Payload.NETFLOW`. Its
subscriptions receive a `FlowBatch` of `FlowRecord`s, one shape for every
NetFlow version: addresses, ports, protocol, packets, bytes, start and
end as seconds since the epoch, interfaces, TCP flags, ToS, sampling
rate, and further fields in `extra` under IANA IPFIX names. Versions 5,
9 and IPFIX (10) are decoded; a subscription gets version 5 unless its
`NetFlowFilter` names others (Sophos Firewall exports only v5).

```python
def on_flows(batch: asnf.FlowBatch) -> None:
    for flow in batch.flows:
        ...
    if batch.missing:
        ...  # e.g. {"192.0.2.1": 30}: flows that exporter sent that never arrived


handle = await hub.subscribe(
    asnf.ListenerSpec(asnf.Transport.UDP, 2055, asnf.Payload.NETFLOW),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_flows),
)
```

A NetFlow datagram is accepted whole or refused whole and counted
(`malformed`, `unsupported_version`, in `batch.losses` with
`ring_overflow`, `kernel_drops` and `internal_errors`). A datagram
shorter than its header says is refused; bytes after the last record
are padding some exporters add and are ignored (`trailing_bytes` counts
such datagrams), and an export of no records is valid. An exporter whose
clock is more than a day away from the arrival time (no NTP) has its
flows dated from the arrival time instead (`exporter_clock_off`). Exporters number
their flows, as v5 specifies, or some their export datagrams instead; the
listener learns which per exporter from the first exports whose numbers
fit only one rule, learns again after a restart or when the other rule
keeps fitting, and reports no gap before it knows (`exporters_learning` in the statistics). A gap
becomes `batch.missing` (flows) or `batch.missing_exports` (datagrams,
never converted into flows) for the subscriptions that accept that
exporter, and `flows_missing` or `exports_missing` in the statistics. It
is an estimate: an export that arrives late was counted missing first and is
then counted in `flows_recovered` (`exports_recovered`); `out_of_order` and
`exporter_restarts` (a large jump, or three exports in a row behind)
count the rest. Up to 256 exporting processes are tracked per port, 16
per sender address. The listener's counters count datagrams, except
those named `flows…` and `exports_…`; a subscription's `delivered`, `filtered` and
`discarded_on_close` count flows. Syslog options (`max_severity`, `include_no_pri`,
`timezone`, `keep_raw`, `legacy_encoding`, `strip_control`, `parser`) are refused on a NetFlow port, and a
`NetFlowFilter` on a syslog port, with `ConfigError`.

Version 9 and IPFIX describe their records with templates the exporter
sends every few minutes. Data that arrives before its template cannot
be read and is counted (`missing_template`); after a restart of the
listener, flows of these versions appear once each exporter has sent its
templates again. Templates are bounded per port (256), per sender address
(32, in at most 4 observation domains) and in size (at most 64 fields,
records of at least 8 bytes, no field of 0 bytes; `templates_rejected`
counts the others), so that no sender can push out another's templates;
when the port is full, templates that never decoded data go first, then
the address holding the most gives one up. At most 2,048 records are read from one datagram (`records_capped`
counts datagrams cut short). Options records describe the exporter and are
not delivered (`option_records`); the sampling rate and the exporter's
start time are taken from them. The rate is a whole number (one packet
in N): a PSAMP `samplingProbability` of 0.4 becomes 2, so counts scaled
by it are an estimate. Packets and bytes always come from the same pair
of counters (delta, total, post-observation delta or total, initiator),
the first the record has.

So that flows can be read right after a restart, keep the templates:
`handle.export_templates()` gives those of the exporters the subscription
accepts as data JSON can hold (in Home Assistant, put it in a `Store`, for
example when the integration unloads), and `handle.import_templates(state)`
loads them again after `subscribe`. Templates not sent for a day, or
already learned anew, are left out, and so are those that would push out
a live one; a loaded template is replaced by the exporter's next copy.
Options (sampling rate, start time) are not saved; they are read again
from the exporter's next options records.

```python
handle = await hub.subscribe(spec, subscription)
if saved := await store.async_load():
    handle.import_templates(saved)
...
await store.async_save(handle.export_templates())
```

`extra` holds every element that is not a
field of `FlowRecord` under its IANA name, `ie<id>` for elements past
IANA's 351, and `e<enterprise>.<id>` for enterprise elements.

### Who talks to whom: FlowAggregator

`FlowAggregator` sums flows per pair (source, destination, protocol) and
per address, for "how much flows" and "who talks to whom" views. It has
no socket of its own: feed it in the callback, which stays cheap (about
0.4 to 0.8 µs per flow while the talkers repeat; 4 to 10 µs per flow
when nearly every flow brings new addresses, as in a scan), and close a
window on your own schedule. `summary()` and `rotate()` build objects for
every entry, a few µs each: keep `max_pairs` modest (at most 100,000).

```python
aggregator = asnf.FlowAggregator(max_pairs=4096, max_hosts=1024)

def on_flows(batch: asnf.FlowBatch) -> None:
    aggregator.add(batch)

# every minute, say in a coordinator update:
summary = aggregator.rotate()
for pair in summary.top_pairs(10):
    print(pair.src, "->", pair.dst, pair.protocol, pair.bytes)
for host in summary.top_hosts(10):
    print(host.address, host.bytes_out, host.bytes_in)
```

Memory is bounded by `max_pairs` and `max_hosts`. A full table folds its
smallest tenth (by bytes) into `other_pairs` or `other_hosts`, so the
large talkers stay exact unless they had been folded away earlier in the
window (a pair that comes back starts again from zero), and the sums
still add up: `total` is the sum
of `pairs`, `other_pairs` and `unaddressed` (flows without addresses).
`by_port=True` adds the destination port to a pair. Sampled flows count
with bytes and packets multiplied by their sampling rate.

With `local_networks=["192.0.2.0/24", "2001:db8::/32", ...]` (your own
networks, any width), each
host says whether it is `local`, and `summary.directions` splits the
traffic into `outbound`, `inbound`, `internal` and `external`.

`networks` names networks, and the most specific prefix wins:

```python
aggregator = asnf.FlowAggregator(
    networks={
        "192.0.2.0/24": "LAN",
        "192.0.2.128/25": "IoT",
        "198.51.100.0/24": "Guests",
        "2001:db8:1::/48": "LAN",
    },
    ipv6_prefix=64,
)
summary = aggregator.rotate()
for network in summary.networks:  # one entry per name, None for the rest
    print(network.name, network.bytes_out, network.bytes_in)
for pair in summary.network_pairs:  # "IoT" -> None: IoT to the Internet
    print(pair.src, "->", pair.dst, pair.bytes)
```

Each host says its `network`. `networks` and `network_pairs` are summed
as the flows come in and never folded, so they stay exact however many
hosts there are; they cost about 0.35 µs per flow. `ipv6_prefix=64`
counts every IPv6 address as its /64 (`2001:db8:1:2::/64`), in pairs,
hosts and lookups, so a device that changes its temporary addresses
stays one host. IPv4 addresses stay as they are. An IPv6 network in
`networks` or `local_networks` narrower than the prefix could never
match and is refused with `ConfigError`.

`interfaces=True` sums the flows per exporter interface, by SNMP index:
`summary.interfaces` says, for example, how much entered the firewall on
its WAN port (`bytes_in`) and left on it (`bytes_out`). Divided by
`summary.end - summary.start`, that is the line's load. Every summary
also carries what the batches of the window reported lost (`missing`,
`missing_exports`, `losses`, and the `recovered` counts);
`summary.incomplete` is true when anything was lost and did not come
after all (`missing` beyond `recovered`, per exporter), so a view can mark
that window instead of showing a dip in traffic.

## Test it on your machine and with your device

The commands live in a separate distribution,
[aio-syslog-netflow-tools](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/tools/README.md), so that the library itself puts
nothing on the PATH of the Home Assistant installations it is used in:

```bash
pip install aio-syslog-netflow-tools   # or: pip install "aio-syslog-netflow[tools]"
asnf-validate                          # the library on this machine, no device needed
asnf-verify-syslog --source 192.0.2.1  # what your device sends
asnf-verify-netflow --source 192.0.2.1 # what your device exports
```

All of them only receive. `--dump` writes an anonymised capture, which is what
the device parsers and NetFlow decoding are tested against.

### Tested devices

Checked with the device itself, not only against its documentation:

| Device | Firmware | Syslog | NetFlow | Notes |
|---|---|---|---|---|
| Sophos Firewall (SFOS) | 22.0.3 | UDP, TLS, TLS with client certificates; "Standard syslog protocol" format, read by `parsers.SOPHOS_SFOS` | v5 | Over TLS, SFOS connects only when its syslog server setting is saved and does not reconnect after the collector restarts ([docs/sophos-tls.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md)) |

**Your device is missing?** Run the two `asnf-verify-*` commands above
against it for a few minutes (step by step in
[the call for device reports](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)) and
[file a device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/new?template=device_report.yml),
whether it worked or not. Every report adds a row here, and its
anonymised capture becomes a test. What is wanted most: firewalls and
routers (OPNsense, pfSense, MikroTik, UniFi, Cisco, Juniper), Linux
hosts forwarding with rsyslog or syslog-ng, and anything that exports
NetFlow v9 or IPFIX. [All device reports](https://github.com/johnnyh1975/aio-syslog-netflow/issues?q=label%3A%22device+report%22).

## Development

```bash
pip install -e ".[test]"
pip install -e ./tools --no-deps
pytest
pytest tools/tests
```

Tests use real sockets on the loopback interface. Addresses in tests and
documentation come from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

`python scripts/bench.py run` prints the decoding speed per flow and per
message. Every pull request that touches `src/` is measured against its
base on the same runner (`scripts/bench.py ab`) and fails if a workload
got more than 20 % slower. `python scripts/bench_listener.py` measures
the whole UDP path; see [docs/performance.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/performance.md).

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
