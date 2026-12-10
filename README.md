# aio-syslog-netflow

[![CI](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An async Python library that receives **Syslog** (RFC 5424 and RFC 3164,
over UDP and TCP) and **NetFlow** (v5, v9 and IPFIX), made to be shared
by several consumers in one process, such as several Home Assistant
integrations.

> **Status: in development.** Nothing is released yet. Syslog over UDP
> and TCP works; device parsers and NetFlow follow.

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
- **Device parsers.** Sophos Firewall (SFOS) key=value logs first.

## Install

Not on PyPI yet. Once released:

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

Batches reach a subscription at most ten times a second, earlier when
1,000 messages or 1 MiB are waiting. The callback must be a plain
function: it runs in the event loop and is never awaited, so a coroutine
function is refused with `ConfigError`.

Everything not delivered is counted by reason. Losses before routing,
when nobody can tell whose message it was, reach every subscription on
the port in `batch.losses`: `oversize`, `framing_errors`, `truncated` (a
TCP connection ended mid-message), `ring_overflow` (UDP only; TCP stops
reading instead), `internal_errors` and, on Linux, `kernel_drops` read
from `/proc/net/udp`. Losses that concern no current subscription
(`unrouted`, `discarded_on_close`) appear only in the statistics.

`handle.stats()` returns two groups: `listener` (counters of the shared
port) and `subscription` (`delivered`, `filtered`, `pending`, `batches`,
`callback_errors`, `discarded_on_close`, and how long the callback took).
`handle.close()` delivers what was queued when it was called;
`close(flush=False)`, or a close that is cancelled, counts it as
`discarded_on_close` instead. Close every handle before the event loop
ends: an open one keeps its port bound until the process exits.

## Test it on your machine and with your device

The commands live in a separate distribution,
[aio-syslog-netflow-tools](tools/README.md), so that the library itself puts
nothing on the PATH of the Home Assistant installations it is used in:

```bash
pip install aio-syslog-netflow-tools   # or: pip install "aio-syslog-netflow[tools]"
asnf-validate                          # the library on this machine, no device needed
asnf-verify-syslog --source 192.0.2.1  # what your device sends
```

Both only receive. `asnf-verify-syslog --dump` writes anonymised sample lines,
which is what the device parsers are tested against.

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

## Licence

MIT, see [LICENSE](LICENSE).
