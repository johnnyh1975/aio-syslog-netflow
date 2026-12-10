"""One flow as an exporter reported it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Final

_EMPTY: Final[Mapping[str, object]] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """A flow record, the same shape for every NetFlow version.

    ``received_at`` is when the export arrived (seconds since the epoch);
    ``start`` and ``end`` are when the exporter saw the first and last
    packet, converted to seconds since the epoch with the exporter's clock.
    ``exporter`` is the sender's address, ``observation_domain`` tells
    several exporting processes on one device apart (for version 5,
    ``engine_type << 8 | engine_id``).

    ``None`` means the exporter did not send the value, never zero.
    ``extra`` holds further fields under IANA IPFIX information element
    names, for example ``bgpSourceAsNumber``; its keys are part of the API.
    """

    received_at: float
    exporter: str
    observation_domain: int
    version: int
    src: str | None
    dst: str | None
    src_port: int | None
    dst_port: int | None
    protocol: int | None
    packets: int | None
    bytes: int | None
    start: float | None
    end: float | None
    input_if: int | None
    output_if: int | None
    tcp_flags: int | None
    tos: int | None
    sampling_rate: int | None
    extra: Mapping[str, object] = _EMPTY

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]


# The generated __init__ of a frozen dataclass sets each field through
# object.__setattr__, which costs as much as decoding the record itself.
# Decoders that build hundreds of thousands of records a second write the
# slots directly instead; the result is the same frozen record. The
# unpacking fails at import if a field is added or removed, and a test
# checks the order.
(
    _set_received_at,
    _set_exporter,
    _set_observation_domain,
    _set_version,
    _set_src,
    _set_dst,
    _set_src_port,
    _set_dst_port,
    _set_protocol,
    _set_packets,
    _set_bytes,
    _set_start,
    _set_end,
    _set_input_if,
    _set_output_if,
    _set_tcp_flags,
    _set_tos,
    _set_sampling_rate,
    _set_extra,
) = (getattr(FlowRecord, field.name).__set__ for field in fields(FlowRecord))
_new = object.__new__


def make_record(  # noqa: PLR0913 -- one parameter per field
    received_at: float,
    exporter: str,
    observation_domain: int,
    version: int,
    src: str | None,
    dst: str | None,
    src_port: int | None,
    dst_port: int | None,
    protocol: int | None,
    packets: int | None,
    bytes: int | None,
    start: float | None,
    end: float | None,
    input_if: int | None,
    output_if: int | None,
    tcp_flags: int | None,
    tos: int | None,
    sampling_rate: int | None,
    extra: Mapping[str, object],
) -> FlowRecord:
    """The same as ``FlowRecord(...)`` with positional arguments, about
    twice as fast. For decoders: the values are not checked."""
    record: FlowRecord = _new(FlowRecord)
    _set_received_at(record, received_at)
    _set_exporter(record, exporter)
    _set_observation_domain(record, observation_domain)
    _set_version(record, version)
    _set_src(record, src)
    _set_dst(record, dst)
    _set_src_port(record, src_port)
    _set_dst_port(record, dst_port)
    _set_protocol(record, protocol)
    _set_packets(record, packets)
    _set_bytes(record, bytes)
    _set_start(record, start)
    _set_end(record, end)
    _set_input_if(record, input_if)
    _set_output_if(record, output_if)
    _set_tcp_flags(record, tcp_flags)
    _set_tos(record, tos)
    _set_sampling_rate(record, sampling_rate)
    _set_extra(record, extra)
    return record
