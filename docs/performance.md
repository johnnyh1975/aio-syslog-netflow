# Performance

Two scripts measure speed:

- `scripts/bench.py` times the decoders alone (per flow, per message).
  CI compares every pull request that touches `src/` with its base.
- `scripts/bench_listener.py` measures the whole path: a sender process
  paces UDP datagrams, or octet-counted RFC 5424 frames over one TCP or
  TLS connection, to a hub listener on the loopback interface at fixed
  rates, and the script reports how much arrived, where the rest was lost
  (kernel receive buffer or byte ring) and the worst loop lateness seen
  by a 1 ms probe.

```
python scripts/bench_listener.py --payload rfc5424
python scripts/bench_listener.py --payload netflow --rates 2000 5000 10000
python scripts/bench_listener.py --payload tls
```

- `scripts/soak.py` runs every kind of port at once for an hour or
  longer and fails on any loss or growth (see [testing.md](testing.md#soak)).

Loopback numbers depend on the machine; compare runs on the same one.
The tables give the rate asked for; where the sender could not reach
it, the sent rate is given as well. The sections below are in the order
the measurements were made; older ones show the state of their day.

## At a glance (1.0)

Without loss, on the machines named in the sections below:

| path | development machine (loopback) | Home Assistant in a Proxmox VM |
| --- | ---: | ---: |
| syslog over UDP | about 30,000 RFC 5424 messages/s | 20,000 Sophos lines/s |
| syslog over TCP and TLS | about 50,000 messages/s; a stream slows the sender instead of losing | not measured |
| NetFlow v5 | 7,500 exports/s (225,000 flows) | 90,000 flows/s |
| IPFIX | 2,000 to 3,000 messages/s (60,000 to 90,000 flows) | not measured |

A Sophos firewall at home sent 6 to 17 lines and 4 to 16 flows a
second, so the headroom is a factor of about a thousand.

Long runs:

- **Soak on GitHub**, 120 and 60 minutes, every kind of port at once on
  Python 3.13 and 3.14: everything sent was delivered, library objects
  flat, the process grew 0.5 to 3 MB an hour. Both Pythons are equally
  fast on the same machine.
- **A real firewall into a real Home Assistant**, two runs of about
  14.5 hours: about 1.3 million syslog lines and 1 million flows, nothing
  lost, the library's own objects flat at 160 to 200 (16 KiB).

## Baseline (December 2026)

Cloud container, 4 cores, Python 3.14, 2 s per rate. "lost" is the share
of messages (syslog) or flows (NetFlow, 30 per datagram) not delivered.

| datagrams/s | RFC 5424 | RFC 3164 | NetFlow v5 |
| ---: | ---: | ---: | ---: |
| 10,000 | 0 % | 0 % | 30 % |
| 20,000 | 7 % | 0 % | 66 % |
| 40,000 | 51 % | 2 % | 81 % |

All losses were kernel drops, none in the ring, and the loop stayed
within 10 ms. The listener read one datagram per loop turn and decoded
in the same loop, so both reading and decoding set the ceiling.

## After reading in bursts

With up to `READ_BURST` (64) datagrams read per wake-up, same machine:

| datagrams/s | RFC 5424 | RFC 3164 | NetFlow v5 |
| ---: | ---: | ---: | ---: |
| 10,000 | 0 % | 0 % | 13 % |
| 20,000 | 0 % | 0 % | 60 % |
| 40,000 | 32 % | 0 % | 82 % |
| 80,000 | 71 % | 13 % | 89 % |

Syslog now loses only where decoding cannot keep up. NetFlow losses
moved from the kernel into the ring: decoding 300,000 flows/s is the
ceiling, and garbage collection of the decoded records causes the
longest loop stalls (up to about 25 ms in this run; about 7 ms with
the collector off). Faster record construction is the next step. The
lateness figures vary between runs on the shared machine by several
milliseconds; compare them within one table only.

## Faster RFC 5424 structured data

Structured data is read with precompiled patterns and `str.find`
instead of one Python step per character. A differential test against
the old parser (350,000 generated inputs) found the same results and the
same error messages.
`scripts/bench.py` (decoding alone): 22.6 µs to 10.1 µs per RFC 5424
message. End to end, the loopback runs on the shared container were
too noisy to put a number on the gain over burst reading alone.

## Cheaper NetFlow v5 records

The generated `__init__` of the frozen `FlowRecord` sets every field
through `object.__setattr__`, which cost as much as decoding the record.
The v5 decoder now writes the slots directly (`make_record`), unpacks
with `iter_unpack`, converts each address of an export once and
computes flow times inline. `scripts/bench.py`: 2.9 µs to about 1.5 µs
per flow. End to end the listener now takes 10,000 exports/s (300,000
flows/s) without loss, where it lost 13 % before.

Both benchmarks send exports whose records share three addresses, the
best case for the per-export address cache. With a different address
in every record a flow takes about 1.7 to 2.0 µs instead of 1.5 µs
(3.0 µs before); the cache does not slow that case down.

## Fewer objects for the garbage collector

Each flow used to leave three objects for the collector: the record, its
`extra` dict and the read-only proxy around it. The record now keeps
the dict itself, and `FlowRecord.extra` wraps it read-only on access.
On Python 3.13 a dict of numbers and strings is not tracked at all; on
3.14 it is, and the gain is about the same. At 10,000 exports/s
(300,000 flows/s) over 2 s, both versions:

| | before | after |
| --- | ---: | ---: |
| young collections | 550 | 45 to 85 |
| full collections | 4 (up to 9.4 ms each) | 0 |
| time in the collector | 105 ms | 10 to 20 ms |
| worst loop lateness at 10,000 exports/s | 12 to 19 ms | 6 to 7 ms |

`dataclasses.fields(FlowRecord)` now lists `_extra` where it listed
`extra`; constructing a record with `extra=...`, reading `record.extra`,
`dataclasses.replace`, `copy` and `pickle` work as before (the last two
did not work with the proxy).

## TCP and TLS

A stream does not lose messages: when the listener falls behind, TCP
slows the sender down instead, so the "sent/s" column is what to watch.
Loopback, 4 cores, 2 s per rate, RFC 5424 messages of 240 bytes:

| rate/s | TCP sent/s | TLS sent/s | lost | worst lateness |
| ---: | ---: | ---: | ---: | ---: |
| 2,000 | 2,000 | 2,000 | 0 | 4 to 10 ms |
| 10,000 | 10,000 | 10,000 | 0 | 8 to 10 ms |
| 40,000 | 40,000 | 40,000 | 0 | 15 to 18 ms |
| 80,000 | 71,000 | 65,000 | 0 | 24 to 25 ms |

These top rates were not reached again on the same kind of machine in
December 2026 (about 50,000 to 55,000 for both, for 0.4.0 as well):
see [Re-measured after review 3](#re-measured-after-review-3).

TLS costs about a tenth of the top rate. The worst lateness comes from
the garbage collector, not the stream path: messages wait in a batch for
up to 100 ms and so survive young collections, and the one full
collection in a run takes about 9 ms, of which 5 ms is the interpreter's
own heap. Above 40,000 messages/s sender and listener also compete for
the cores.

A sender that closes without `close_notify` lost 0.1 to 6 % of a 2 s
run at first, with no error counted: the listener sent two TLS 1.3
session tickets, the sender never read them, so its close became a
reset, and the kernel here discarded what the listener had not read
yet. The listener sends no tickets now (senders need not resume sessions
anyway), and such a close loses nothing; a test sends 6,000 lines that
way. The benchmark's sender still closes properly.

One sender that sends nothing but TLS 1.3 key updates kept the event loop
busy for 98 % of nine seconds, in steps of about 0.3 s; four of them held it
for up to 1.4 s at once (December 2026, one core of the same kind of
machine). asyncio answers them on its own and does not tell the library.

## NetFlow v9 and IPFIX

A record of thirteen fields (addresses, ports, protocol, counts,
interfaces, flags, ToS, start and end in milliseconds) takes about
7.3 µs to decode, against 1.5 µs for a v5 record: about half of it is
netflume reading the fields by template, the other half the adapter
picking the record's fields out of netflume's dictionary and checking
their types. That is about 135,000 flows a second on one core, far
above what a home or small office network exports. A cheaper adapter is
possible (deciding per template instead of per record what to take) and
is left for when a measurement asks for it.

End to end (`scripts/bench_listener.py --payload ipfix`, eighteen fields,
the template in every message, 30 flows each): 3,000 messages a second
(90,000 flows) arrive without loss on the development machine, 4,000 lose
about 1 % in the ring. Re-measured later, the ceiling lay between 2,000
and 3,000 messages a second, for 0.4.0 as well. Version 5 takes 10,000 a second (300,000 flows)
without loss.

## Re-measured after review 3

12 December 2026, main against the 0.4.0 tag, alternating on the same
machine (cloud container, 4 cores, Python 3.13, 2 s per rate). Absolute
numbers on this shared machine move by several thousand per second
between runs; only the comparison within a row counts.

Decoding alone (`scripts/bench.py ab --base <0.4.0>/src`, time per
message or flow):

| workload | 0.4.0 | main | main/0.4.0 |
| --- | ---: | ---: | ---: |
| NetFlow v5 | 1,795 ns | 1,789 ns | 1.00 |
| RFC 5424 | 12,275 ns | 10,832 ns | 0.88 |
| RFC 3164 | 8,972 ns | 5,656 ns | 0.63 |
| TCP framing | 567 ns | 550 ns | 0.97 |
| SFOS tokenizer | 16,769 ns | 16,081 ns | 0.96 |
| FlowAggregator add | 492 ns | 497 ns | 1.01 |
| IPFIX (13 fields, own script) | 8.4 to 8.7 µs | 8.7 to 9.3 µs | about 1.05 |

The IPFIX record costs a little more for the new bounds per message
(fields, sets, template records) and the relative-time checks; that is
within the noise of two runs.

End to end (`scripts/bench_listener.py`, lost share, two runs each):

| payload, rate/s | 0.4.0 | main |
| --- | ---: | ---: |
| RFC 5424 UDP, 30,000 | 0 % | 0 % |
| NetFlow v5, 7,500 exports | 0 % | 0 % |
| NetFlow v5, 10,000 exports | 0 to 0.2 % | 0 to 1.9 % |
| IPFIX, 2,000 messages | 0 % | 0 % |
| IPFIX, 3,000 messages | 0 to 9.6 % | 11 to 14 % |
| TCP, 80,000 asked | 50,700 sent, 0 lost | 54,400 sent, 0 lost |
| TLS, 80,000 asked | 44,700 sent, 0 lost | 53,400 sent, 0 lost |

Nothing got slower in a way the runs can tell apart, except perhaps
IPFIX at its ceiling. The syslog decoders got faster. Streams lose
nothing and the sender is slowed instead. The worst loop lateness stayed
between 15 and 35 ms at the top rates for both, set by the garbage
collector as described above.

## IPFIX and v9: a plan per template (0.6.0)

A template of fixed-length fields (nearly every one) is now worked out
once: each field's offset and its conversion (integer, address, time)
are chosen when the template arrives, and a record is one dictionary
built from slices, instead of one `decode_value` per field that tries
each kind in turn. A record with no sampling element skips the eight
lookups for a sampling rate. Templates with a variable-length field take
the old path.

12 December 2026, alternating with main on the same machine, the 13-field
IPFIX record of `tests/netflow.py`, 30 records a message:

| | main (0.5.0) | plan per template |
| --- | ---: | ---: |
| decode per flow | 9.2 to 9.9 µs | 6.2 to 6.5 µs |

About a third less per flow. End to end (`scripts/bench_listener.py
--payload ipfix`, two runs each) 3,000 messages a second (90,000 flows)
arrived without loss in both new runs (main: 0 and 0.5 %); at 4,000 one
new run lost 1.8 % and one 26 % (main: 27 and 38 %). The ceiling moved
up a little; the rest of the cost is the socket, the ring and building
the records. A differential test (`tests/test_netflow_compiled.py`)
decodes the corpus and random templates both ways and requires the same
result.

## A real Home Assistant: Proxmox VM (0.7.0)

The first numbers from a real installation rather than a test machine:
Home Assistant OS in a Proxmox VM, run through the Diagnose integration
(`asnf_diagnose` 0.7.0), check "Throughput" and "Machine", 12 December
2026. The checks run in Home Assistant's own event loop, beside
everything else the installation does.

| check | without loss | lost above |
| --- | ---: | ---: |
| Sophos syslog over UDP | 20,000 lines/s | 33.3 % at 40,000/s |
| NetFlow v5 | 90,000 flows/s | 6.6 % at 300,000/s |

The event loop was at most 27 ms late (syslog) and 21 ms late
(NetFlow). The machine check passed 17 of 18 (one skipped: no
certificate of its own given for TLS); the kernel granted a 2 MiB UDP
receive buffer, and its burst of 20,000 datagrams arrived complete, at
about 27,000 messages a second, with no kernel drops.

A Sophos firewall at home sends tens to a few hundred lines a second,
so this leaves room by a factor of about a hundred.

## A real Home Assistant: days of a Sophos firewall

A Sophos Firewall (SFOS 22.0.3, standard format over UDP and NetFlow
v5) sending to Home Assistant OS in a Proxmox VM (Python 3.14), received
by two listening entries of the diagnose integration (0.7.3), 13 to 15
December 2026. Every figure comes from the entries' diagnostics
downloads.

| run | hours | syslog lines | flows | lost |
| --- | ---: | ---: | ---: | ---: |
| 13/14 December | 14.5 | 680,054 (13/s) | 518,646 (10/s) | 0 |
| 14 December | 14.6 | 587,139 (11/s) | 462,395 (9/s) | 0 |

No error counter rose and both entries stayed "ok" throughout; a few
`portions_budget_exhausted` (reading paused for a turn of the event loop
to let others run) are expected under bursts. The library's own live
objects stayed between 160 and 200 (about 16 KiB) from the first hour
to the last. Home Assistant as a whole grew by about 7 MB an hour,
with many other integrations; the library's objects did not grow with
it. Syslog came to about 1.2 GB a day of text; DNS made up three
quarters of the flows.

## Soak: every kind of port for 110 minutes (December 2026)

`scripts/soak.py --minutes 110` on a 4-core Linux container, Python
3.13, at its default rates: 200 syslog lines a second on each syslog
port (TCP split over two senders), 100 NetFlow v5 exports a second
(3,000 flows), 20 IPFIX messages a second (600 flows). Each port had
three subscriptions; senders reconnected every minute; the collector
closed and reopened every listener ten times.

| stream | sent | delivered, main and shared | stranger |
| --- | ---: | ---: | ---: |
| syslog UDP, SFOS lines | 1,209,878 | all | 0 |
| syslog UDP, RFC 5424/3164 | 302,500 | all | 0 |
| syslog TCP, LF and octet-counted | 1,209,941 | all | 0 |
| syslog TLS (every 5th close without close_notify) | 1,209,820 | all | 0 |
| syslog mutual TLS | 1,209,814 | all | 0 |
| NetFlow v5 flows | 18,148,860 | all | 0 |
| IPFIX flows | 3,630,000 | all | 0 |

No error counter rose: no kernel drops, ring overflows, framing
errors, handshake failures or missing flows over 220 TCP and 220 TLS
connections. Every port stayed "ok". The event loop was at most 99 ms
late, usually 10 to 20 ms. The process grew from 46 MB after warm-up
to 56 MB, 2.6 MB an hour over the second half.

The run failed one check, and rightly: the library's own live objects
rose by about 50 with every restart of the collector (580 to 988). A
closed listener stayed reachable through its transport and server until
the next full garbage collection; fixed after this run (closing now drops
those references). The nightly soak run checks this from now on.

## Soak on GitHub after the fix: 120 minutes on 3.13 and 3.14

The same script on GitHub's runners (`soak.yml`, dispatched for 120
minutes; run 49358131504), with the fix for closed listeners: 120
cycles, 11 collector restarts, on both Pythons.

| stream | sent and delivered, 3.13 | 3.14 |
| --- | ---: | ---: |
| syslog UDP, SFOS lines | 1,319,872 | 1,319,866 |
| syslog UDP, RFC 5424/3164 | 330,000 | 330,000 |
| syslog TCP (240 connections) | 1,319,920 | 1,319,928 |
| syslog TLS (120 handshakes) | 1,319,821 | 1,319,787 |
| syslog mutual TLS (120 handshakes) | 1,319,817 | 1,319,780 |
| NetFlow v5 flows | 19,799,130 | 19,798,650 |
| IPFIX flows (12 templates learned) | 3,960,000 | 3,960,000 |

Every stream delivered everything it sent to the main and the shared
subscription, the stranger got nothing. The library's own objects
stayed at 529 from the first quarter to the last on both. The process
grew 0.46 MB an hour over the second half on 3.13 and 1.7 MB on 3.14;
the loop was at most 8 and 8.5 ms late. Callbacks took about 1.7 times
as long in the 3.14 job (8,382 ms against 4,760 ms in total on the UDP
port); see the next section for why that is the runner, not Python.

## 3.13 and 3.14 on the same machine (15 December 2026)

A second GitHub run (`soak.yml`, 60 minutes, run 49477160057, after
#170) passed on both Pythons: everything delivered, library objects at
538 from the first quarter to the last, growth 1.3 and 3.0 MB an hour,
the loop at most 10 ms late. The 3.14 job's callbacks again took longer,
2.5 times this time, and by the same factor for callbacks that only
count flows (63 against 143 ms) as for those that run the Sophos event
rules. A callback that adds a number getting twice as slow points to the
machine: the two jobs run on separate runners that GitHub assigns.

On one machine, alternating, the picture goes away. `scripts/soak.py
--minutes 2` with both Pythons on the same 4-core container:

| port | callbacks, 3.13 | 3.14 |
| --- | ---: | ---: |
| syslog UDP, Sophos lines with the event rules | 168 ms | 172 ms |
| syslog TCP | 162 ms | 165 ms |
| syslog TLS | 165 ms | 169 ms |
| NetFlow v5 | 8.4 ms | 7.6 ms |
| IPFIX | 7.2 ms | 5.9 ms |

`scripts/bench.py run` agrees: each decoder is within the run-to-run
noise of the other version, some faster on 3.14, some on 3.13. Compare
the two versions on one machine, never across two GitHub jobs.

## Processor time at home rates (ARM and x86)

`scripts/bench_listener.py --cpu` reports the listener's processor time
as a share of one core, from the first datagram sent until the last is
delivered (`.github/workflows/load.yml`, 60 s per rate, on GitHub's
`ubuntu-24.04-arm` and `ubuntu-latest` runners). Sophos lines are a real
SFOS 22 standard line with the `SOPHOS_SFOS` parser; NetFlow v5 exports
carry 30 flows each. Nothing was lost at any rate.

| load | ARM 3.13 | ARM 3.14 | x86 3.13 | x86 3.14 |
| --- | ---: | ---: | ---: | ---: |
| 16 Sophos lines/s | 0.6 % | 0.6 % | 0.7 % | 0.5 % |
| 100 Sophos lines/s | 1.2 % | 1.5 % | 1.3 % | 2.0 % |
| 1,000 Sophos lines/s | 8.7 % | 9.0 % | 10.5 % | 12.5 % |
| 30 flows/s | 0.05 % | 0.04 % | 0.06 % | 0.05 % |
| 300 flows/s | 0.4 % | 0.5 % | 0.5 % | 0.5 % |
| 3,000 flows/s | 1.7 % | 2.1 % | 2.0 % | 3.0 % |

A Sophos Firewall at home sends 6 to 17 lines and 4 to 16 flows a
second: well under 1 % of one runner core. A Raspberry Pi core is slower
than a runner core; how much is to be measured on a Pi
(`--cpu` there, or Home Assistant's processor use with the listening
entries on and off).
