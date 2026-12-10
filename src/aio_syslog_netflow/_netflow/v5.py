"""NetFlow version 5 exports (Cisco's fixed format).

A datagram is a 24-byte header and 1 to 30 records of 48 bytes. Only
IPv4. Anything that does not have exactly that shape is refused as a
whole: half a datagram of flows would look like less traffic, which is
worse than a counted loss.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from types import MappingProxyType

from ..errors import ParseError
from .clock import absolute_time
from .record import FlowRecord

VERSION = 5
HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
MAX_RECORDS = 30
#: The longest valid export, 1,464 bytes.
MAX_LENGTH = HEADER.size + MAX_RECORDS * RECORD.size
_NANOS = 1_000_000_000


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
    if not 1 <= count <= MAX_RECORDS:
        raise ParseError(f"NetFlow v5 export claims {count} records; 1 to 30 are possible")
    expected = HEADER.size + count * RECORD.size
    if len(data) != expected:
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
    )


def parse_v5(
    data: bytes, *, exporter: str, received_at: float
) -> tuple[V5Header, list[FlowRecord]]:
    """The header and records of one version 5 export. Raises :class:`ParseError`."""
    header = parse_v5_header(data)
    domain = header.observation_domain
    uptime, export_time = header.sys_uptime, header.export_time
    records = []
    for offset in range(HEADER.size, len(data), RECORD.size):
        (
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
        ) = RECORD.unpack_from(data, offset)
        records.append(
            FlowRecord(
                received_at=received_at,
                exporter=exporter,
                observation_domain=domain,
                version=VERSION,
                src=socket.inet_ntoa(src),
                dst=socket.inet_ntoa(dst),
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packets=packets,
                bytes=octets,
                start=absolute_time(first, uptime, export_time),
                end=absolute_time(last, uptime, export_time),
                input_if=input_if,
                output_if=output_if,
                tcp_flags=tcp_flags,
                tos=tos,
                sampling_rate=header.sampling_rate,
                extra=MappingProxyType(
                    {
                        "ipNextHopIPv4Address": socket.inet_ntoa(next_hop),
                        "bgpSourceAsNumber": src_as,
                        "bgpDestinationAsNumber": dst_as,
                        "sourceIPv4PrefixLength": src_mask,
                        "destinationIPv4PrefixLength": dst_mask,
                    }
                ),
            )
        )
    return header, records
