# aio-syslog-netflow

[![CI](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/johnnyh1975/aio-syslog-netflow/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An async Python library that receives **Syslog** (RFC 5424 and RFC 3164,
over UDP and TCP) and **NetFlow** (v5, v9 and IPFIX), made to be shared
by several consumers in one process, such as several Home Assistant
integrations.

> **Status: planning.** Nothing is released yet. This repository holds
> the project skeleton, CI and the tests that pin down the socket
> behaviour the design relies on.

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
