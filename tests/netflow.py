"""Builds NetFlow v5 datagrams for tests, field by field (Cisco's layout).

Addresses are from the documentation ranges of RFC 5737.
"""

from __future__ import annotations

import socket
import struct

HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")

#: 2026-12-10 08:00:00 UTC.
EXPORT_SECS = 1_796_889_600


def v5_record(
    *,
    src: str = "192.0.2.10",
    dst: str = "198.51.100.20",
    next_hop: str = "203.0.113.1",
    input_if: int = 1,
    output_if: int = 2,
    packets: int = 10,
    octets: int = 1500,
    first: int = 9_000,
    last: int = 9_500,
    src_port: int = 50_000,
    dst_port: int = 443,
    tcp_flags: int = 0x18,
    protocol: int = 6,
    tos: int = 0,
    src_as: int = 0,
    dst_as: int = 0,
    src_mask: int = 24,
    dst_mask: int = 24,
) -> bytes:
    return RECORD.pack(
        socket.inet_aton(src),
        socket.inet_aton(dst),
        socket.inet_aton(next_hop),
        input_if,
        output_if,
        packets,
        octets,
        first,
        last,
        src_port,
        dst_port,
        0,
        tcp_flags,
        protocol,
        tos,
        src_as,
        dst_as,
        src_mask,
        dst_mask,
        0,
    )


def v5_export(
    records: list[bytes] | None = None,
    *,
    version: int = 5,
    count: int | None = None,
    uptime: int = 10_000,
    secs: int = EXPORT_SECS,
    nsecs: int = 0,
    sequence: int = 0,
    engine_type: int = 0,
    engine_id: int = 0,
    sampling: int = 0,
) -> bytes:
    """A datagram; ``count`` defaults to the number of records given."""
    records = [v5_record()] if records is None else records
    header = HEADER.pack(
        version,
        len(records) if count is None else count,
        uptime,
        secs,
        nsecs,
        sequence,
        engine_type,
        engine_id,
        sampling,
    )
    return header + b"".join(records)


def teaching_exports(start: int = 0, *, by_exports: bool = False) -> tuple[list[bytes], int]:
    """Four exports of 2 to 5 flows in step, enough for a listener to learn
    how the exporter numbers; and the sequence number after them."""
    exports, sequence = [], start
    for count in (2, 3, 4, 5):
        exports.append(v5_export([v5_record()] * count, sequence=sequence))
        sequence += 1 if by_exports else count
    return exports, sequence
