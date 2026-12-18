"""Fuzz the NetFlow input path: v5, v9 and IPFIX, with templates and state.

The input is a series of datagrams, each with a two-byte length in
front, decoded in order by one decoder (so templates from one datagram
apply to the next), from one or two exporters. Afterwards the learned
templates go through export and import, as across a restart. Any
exception is a finding.
"""

from __future__ import annotations

import json

from _common import instrumented, netflow_seeds, run

with instrumented():
    from aio_syslog_netflow._netflow.decoder import NetflowDecoder

EXPORTERS = ("192.0.2.1", "192.0.2.2")
NOW = 1_765_000_000.0


def everyone(exporter: str) -> str | None:
    return exporter


def datagrams(data: bytes) -> list[bytes]:
    found = []
    while len(data) >= 2 and len(found) < 16:  # noqa: PLR2004
        size = int.from_bytes(data[:2])
        found.append(data[2 : 2 + size])
        data = data[2 + size :]
    return found or [data]


def test_one_input(data: bytes) -> None:
    decoder = NetflowDecoder()
    for number, datagram in enumerate(datagrams(data)):
        decoder.decode(datagram, exporter=EXPORTERS[number % 2], received_at=NOW + number)
    # Also each datagram alone, as the first one from a fresh exporter.
    NetflowDecoder().decode(data, exporter=EXPORTERS[0], received_at=NOW)

    state = json.loads(json.dumps(decoder.templates.export_state(everyone, NOW)))
    NetflowDecoder().templates.import_state(state, everyone, NOW + 60)


def seeds() -> list[bytes]:
    """Each capture as one datagram, and all of them as one series."""
    captures = netflow_seeds()
    series = b"".join(len(c).to_bytes(2) + c for c in captures if len(c) < 65536)  # noqa: PLR2004
    return [*captures, series]


if __name__ == "__main__":
    run(test_one_input, seeds)
