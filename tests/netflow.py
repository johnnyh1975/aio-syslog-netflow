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


# --- NetFlow v9 (RFC 3954) and IPFIX (RFC 7011) -----------------------------

#: A field specification: (element id, length) or (id, length, enterprise).
Field = tuple[int, int] | tuple[int, int, int]


def field_specs(fields: list[Field]) -> bytes:
    specs = b""
    for spec in fields:
        if len(spec) == 3:
            specs += struct.pack("!HHI", spec[0] | 0x8000, spec[1], spec[2])
        else:
            specs += struct.pack("!HH", spec[0], spec[1])
    return specs


def a_set(set_id: int, body: bytes) -> bytes:
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def template(template_id: int, fields: list[Field], *, v9: bool = False) -> bytes:
    """A template set holding one data template."""
    body = struct.pack("!HH", template_id, len(fields)) + field_specs(fields)
    return a_set(0 if v9 else 2, body)


def options_template(
    template_id: int, scope: list[Field], fields: list[Field], *, v9: bool = False
) -> bytes:
    """An options template set; v9 gives the halves in bytes, IPFIX in fields."""
    if v9:
        head = struct.pack("!HHH", template_id, 4 * len(scope), 4 * len(fields))
        return a_set(1, head + field_specs(scope) + field_specs(fields))
    head = struct.pack("!HHH", template_id, len(scope) + len(fields), len(scope))
    return a_set(3, head + field_specs(scope) + field_specs(fields))


def ipfix(
    sets: list[bytes],
    *,
    sequence: int = 0,
    domain: int = 0,
    export_time: int = EXPORT_SECS,
    length: int | None = None,
    padding: bytes = b"",
) -> bytes:
    """An IPFIX message; ``padding`` comes after the length it declares."""
    body = b"".join(sets)
    declared = 16 + len(body) if length is None else length
    return struct.pack("!HHIII", 10, declared, export_time, sequence, domain) + body + padding


def v9(
    sets: list[bytes],
    *,
    sequence: int = 0,
    source_id: int = 0,
    uptime: int = 10_000,
    secs: int = EXPORT_SECS,
) -> bytes:
    """A NetFlow v9 export."""
    header = struct.pack("!HHIIII", 9, len(sets), uptime, secs, sequence, source_id)
    return header + b"".join(sets)


#: A template for an IPv4 flow: addresses, ports, protocol, counts,
#: interfaces, flags, ToS, start and end in milliseconds since the epoch.
FLOW_FIELDS: list[Field] = [
    (8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 8), (1, 8),
    (10, 4), (14, 4), (6, 1), (5, 1), (152, 8), (153, 8),
]  # fmt: skip


def flow(  # noqa: PLR0913 -- one parameter per field
    *,
    src: str = "192.0.2.10",
    dst: str = "198.51.100.20",
    src_port: int = 50_000,
    dst_port: int = 443,
    protocol: int = 6,
    packets: int = 10,
    octets: int = 1500,
    input_if: int = 1,
    output_if: int = 2,
    tcp_flags: int = 0x18,
    tos: int = 0,
    start_ms: int = EXPORT_SECS * 1000 - 2000,
    end_ms: int = EXPORT_SECS * 1000 - 500,
) -> bytes:
    """A data record for :data:`FLOW_FIELDS`."""
    return struct.pack(
        "!4s4sHHBQQIIBBQQ",
        socket.inet_aton(src),
        socket.inet_aton(dst),
        src_port,
        dst_port,
        protocol,
        packets,
        octets,
        input_if,
        output_if,
        tcp_flags,
        tos,
        start_ms,
        end_ms,
    )
