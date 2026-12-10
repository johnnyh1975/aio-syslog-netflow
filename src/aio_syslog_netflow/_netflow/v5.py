"""NetFlow version 5 exports (Cisco's fixed format).

A datagram is a 24-byte header and up to 30 records of 48 bytes. Only
IPv4. A datagram shorter than its header says is refused as a whole:
half a datagram of flows would look like less traffic, which is worse
than a counted loss. Bytes after the last record are padding some
exporters add; they are ignored and counted (``trailing_bytes``). An
export of no records is valid and carries only its sequence number.

Flow stamps are anchored to the exporter's clock. An exporter whose
clock is more than :data:`CLOCK_TOLERANCE` away from the moment the
export arrived (no NTP, a clock still at 1970) has its exports anchored
to the arrival time instead, so its flows are not dated decades away.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from socket import inet_ntoa
from types import MappingProxyType

from ..errors import ParseError
from .clock import _HALF, _WRAP
from .record import FlowRecord, make_record

VERSION = 5
HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
MAX_RECORDS = 30
#: The longest valid export, 1,464 bytes.
MAX_LENGTH = HEADER.size + MAX_RECORDS * RECORD.size
_NANOS = 1_000_000_000
#: Seconds the exporter's clock may be off before arrival time replaces it.
CLOCK_TOLERANCE = 86_400.0


@dataclass(frozen=True, slots=True)
class V5Header:
    """The fields of the export header that a collector needs."""

    count: int
    sys_uptime: int
    export_time: float
    flow_sequence: int
    engine_type: int
    engine_id: int
    sampling_rate: int | None
    trailing_bytes: int = 0

    @property
    def observation_domain(self) -> int:
        return self.engine_type << 8 | self.engine_id


def parse_v5_header(data: bytes) -> V5Header:
    """The header of a version 5 export, after checking the whole datagram's
    length against it. Raises :class:`ParseError`."""
    if len(data) < HEADER.size:
        raise ParseError(f"NetFlow v5 export of {len(data)} bytes is shorter than its header")
    version, count, uptime, secs, nsecs, sequence, engine_type, engine_id, sampling = (
        HEADER.unpack_from(data)
    )
    if version != VERSION:
        raise ParseError(f"NetFlow version {version} is not version 5")
    if count > MAX_RECORDS:
        raise ParseError(f"NetFlow v5 export claims {count} records; at most 30 are possible")
    expected = HEADER.size + count * RECORD.size
    if len(data) < expected:
        raise ParseError(f"NetFlow v5 export of {len(data)} bytes; {count} records take {expected}")
    # Some exporters leave the nanoseconds undefined; whole seconds are
    # still right.
    fraction = nsecs / _NANOS if nsecs < _NANOS else 0.0
    # The top two bits are the sampling mode, the rest the interval.
    interval = sampling & 0x3FFF
    return V5Header(
        count=count,
        sys_uptime=uptime,
        export_time=secs + fraction,
        flow_sequence=sequence,
        engine_type=engine_type,
        engine_id=engine_id,
        sampling_rate=interval or None,
        trailing_bytes=len(data) - expected,
    )


def clock_is_off(header: V5Header, received_at: float) -> bool:
    """Whether the exporter's clock is too far off to date flows by."""
    return abs(header.export_time - received_at) > CLOCK_TOLERANCE


def parse_v5(
    data: bytes, *, exporter: str, received_at: float
) -> tuple[V5Header, list[FlowRecord]]:
    """The header and records of one version 5 export. Raises :class:`ParseError`."""
    header = parse_v5_header(data)
    domain = header.observation_domain
    uptime = header.sys_uptime
    export_time = received_at if clock_is_off(header, received_at) else header.export_time
    end = HEADER.size + header.count * RECORD.size
    sampling_rate = header.sampling_rate
    # Exports of one exporter repeat addresses; decode each only once.
    addresses: dict[bytes, str] = {}
    records = []
    for (
        src,
        dst,
        next_hop,
        input_if,
        output_if,
        packets,
        octets,
        first,
        last,
        src_port,
        dst_port,
        _pad1,
        tcp_flags,
        protocol,
        tos,
        src_as,
        dst_as,
        src_mask,
        dst_mask,
        _pad2,
    ) in RECORD.iter_unpack(memoryview(data)[HEADER.size : end]):
        src_text = addresses.get(src) or addresses.setdefault(src, inet_ntoa(src))
        dst_text = addresses.get(dst) or addresses.setdefault(dst, inet_ntoa(dst))
        hop_text = addresses.get(next_hop) or addresses.setdefault(next_hop, inet_ntoa(next_hop))
        records.append(
            make_record(
                received_at,
                exporter,
                domain,
                VERSION,
                src_text,
                dst_text,
                src_port,
                dst_port,
                protocol,
                packets,
                octets,
                # clock.absolute_time, inlined: this runs twice per flow.
                export_time - ((uptime - first + _HALF) % _WRAP - _HALF) / 1000,
                export_time - ((uptime - last + _HALF) % _WRAP - _HALF) / 1000,
                input_if,
                output_if,
                tcp_flags,
                tos,
                sampling_rate,
                MappingProxyType(
                    {
                        "ipNextHopIPv4Address": hop_text,
                        "bgpSourceAsNumber": src_as,
                        "bgpDestinationAsNumber": dst_as,
                        "sourceIPv4PrefixLength": src_mask,
                        "destinationIPv4PrefixLength": dst_mask,
                    }
                ),
            )
        )
    return header, records
