"""Fuzz loading saved NetFlow templates (``import_templates``).

The state normally comes from the integration's own storage, but a
damaged or hand-edited file must not break the decoder: the input is
read as JSON and imported. Data that is not template state at all
raises ValueError (documented); entries that are not well formed must
be left out without an exception. A decoder that took templates must then still
decode.
"""

from __future__ import annotations

import json

from _common import instrumented, netflow_seeds, run

with instrumented():
    from aio_syslog_netflow._netflow.decoder import NetflowDecoder

NOW = 1_765_000_000.0


def everyone(exporter: str) -> str | None:
    return exporter


def test_one_input(data: bytes) -> None:
    try:
        state = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return
    decoder = NetflowDecoder()
    try:
        decoder.templates.import_state(state, everyone, NOW)
    except ValueError:  # documented: not template state at all
        return
    for capture in CAPTURES:
        decoder.decode(capture, exporter="192.0.2.1", received_at=NOW)


CAPTURES = netflow_seeds()


def seeds() -> list[bytes]:
    """The state a decoder saves after each capture."""
    found = []
    for capture in CAPTURES:
        decoder = NetflowDecoder()
        decoder.decode(capture, exporter="192.0.2.1", received_at=NOW)
        found.append(json.dumps(decoder.templates.export_state(everyone, NOW)).encode())
    return found


if __name__ == "__main__":
    run(test_one_input, seeds)
