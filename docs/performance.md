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
within 10 ms. The listener reads one datagram per loop turn and decodes
in the same loop, so both reading and decoding set the ceiling.

## Faster RFC 5424 structured data

Structured data is read with precompiled patterns and `str.find`
instead of one Python step per character; error messages stay the same.
`scripts/bench.py` (decoding alone): 22.6 µs to 10.1 µs per RFC 5424
message. End to end the loopback runs were noisy on the shared
container; the listener now usually takes 20,000 to 30,000 RFC 5424
datagrams/s without loss, where it lost a share at 20,000 before.
