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
1,000 messages or 1 MiB are waiting. Everything not delivered is counted
by reason: `oversize`, `framing_errors`, `truncated` (a TCP connection
ended mid-message), `ring_overflow` (UDP only; TCP stops reading
instead), `unrouted`, `discarded_on_close` and, on Linux, `kernel_drops`
read from `/proc/net/udp`. Losses are counted per port, so every
subscription on a port sees them.

`handle.stats()` returns two groups: `listener` (counters of the shared
port) and `subscription` (`delivered`, `filtered`, `pending`, `batches`,
`callback_errors`, and how long the callback took). `handle.close()`
delivers what is still queued first; `close(flush=False)` counts it as
`discarded_on_close` instead.

## Development

```bash
pip install -e ".[test]"
pytest
```

Tests use real sockets on the loopback interface. Addresses in tests and
documentation come from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

## Licence

MIT, see [LICENSE](LICENSE).
