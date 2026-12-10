# Performance

Two scripts measure speed:

- `scripts/bench.py` times the decoders alone (per flow, per message).
  CI compares every pull request that touches `src/` with its base.
- `scripts/bench_listener.py` measures the whole path: a sender process
  paces UDP datagrams to a hub listener on the loopback interface at fixed
  rates, and the script reports how much arrived, where the rest was lost
  (kernel receive buffer or byte ring) and the worst loop lateness seen
  by a 1 ms probe.

```
python scripts/bench_listener.py --payload rfc5424
python scripts/bench_listener.py --payload netflow --rates 2000 5000 10000
```

Loopback numbers depend on the machine; compare runs on the same one.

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
longest loop stalls (up to about 25 ms; about 7 ms with the collector
off). Faster record construction is the next step.

## Faster RFC 5424 structured data

Structured data is read with precompiled patterns and `str.find`
instead of one Python step per character; error messages stay the same.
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
