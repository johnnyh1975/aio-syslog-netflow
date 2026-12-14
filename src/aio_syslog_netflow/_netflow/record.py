"""One flow as an exporter reported it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from types import MappingProxyType
from typing import Final

#: A value in :attr:`FlowRecord.extra`: numbers as numbers, addresses
#: and octet arrays as text.
type ExtraValue = int | float | str

_EMPTY: Final[Mapping[str, ExtraValue]] = MappingProxyType({})
#: Tells an ``extra`` not given apart from an empty one.
_UNSET: Final[Mapping[str, ExtraValue]] = MappingProxyType({})


@dataclass(frozen=True, slots=True, init=False)
class FlowRecord:
    """A flow record, the same shape for every NetFlow version.

    ``received_at`` is when the export arrived (seconds since the epoch);
    ``start`` and ``end`` are when the exporter saw the first and last
    packet, converted to seconds since the epoch with the exporter's clock.
    ``exporter`` is the sender's address, ``observation_domain`` tells
    several exporting processes on one device apart (for version 5,
    ``engine_type << 8 | engine_id``; for version 9 the source ID).

    ``None`` means the exporter did not send the value, never zero.
    ``packets`` and ``bytes`` count what passed since the exporter's
    previous record of this flow; ``totals`` is True when the exporter
    sent running totals since the flow began instead (IPFIX
    ``octetTotalCount`` and the like), which must not be added up across
    records of one flow.
    ``extra`` holds further fields under IANA IPFIX information element
    names, for example ``bgpSourceAsNumber``; its keys are part of the API.
    It is read-only: a record may be shared by several subscriptions.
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
    totals: bool
    # The extra fields live in a plain dict, shown read-only through
    # ``extra``. A mapping proxy per flow was one more object for the
    # garbage collector to count and walk; at hundreds of thousands of
    # flows a second it multiplied the collections (docs/performance.md).
    _extra: dict[str, ExtraValue] = field(repr=False)

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]
    # Positional patterns bind the read-only view, not the dict behind it.
    __match_args__ = (
        "received_at", "exporter", "observation_domain", "version", "src", "dst",
        "src_port", "dst_port", "protocol", "packets", "bytes", "start", "end",
        "input_if", "output_if", "tcp_flags", "tos", "sampling_rate", "extra",
        "totals",
    )  # fmt: skip

    def __init__(  # noqa: PLR0913 -- one parameter per field, as the dataclass had
        self,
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
        bytes: int | None,  # noqa: A002 -- the field's name
        start: float | None,
        end: float | None,
        input_if: int | None,
        output_if: int | None,
        tcp_flags: int | None,
        tos: int | None,
        sampling_rate: int | None,
        extra: Mapping[str, ExtraValue] = _UNSET,
        *,
        totals: bool = False,
        _extra: Mapping[str, ExtraValue] | None = None,
    ) -> None:
        # ``_extra`` is how dataclasses.replace() hands the fields over;
        # an ``extra`` given to replace() as well wins over it.
        if extra is _UNSET:
            extra = _EMPTY if _extra is None else _extra
        _fill(
            self,
            received_at,
            exporter,
            observation_domain,
            version,
            src,
            dst,
            src_port,
            dst_port,
            protocol,
            packets,
            bytes,
            start,
            end,
            input_if,
            output_if,
            tcp_flags,
            tos,
            sampling_rate,
            totals,
            dict(extra),
        )

    @property
    def extra(self) -> Mapping[str, ExtraValue]:
        """Further fields by IPFIX information element name, read-only."""
        return MappingProxyType(self._extra)

    def __repr__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in _NAMES)
        return f"FlowRecord({shown}, extra={self._extra!r})"


# Fields are written straight into the slots, past the frozen
# dataclass's object.__setattr__ (which costs as much as decoding the
# record). The unpacking fails at import if a field is added or removed,
# and a test checks the order.
_NAMES: Final = tuple(field.name for field in fields(FlowRecord))[:-1]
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
    _set_totals,
    _set_extra,
) = (getattr(FlowRecord, field.name).__set__ for field in fields(FlowRecord))
_new = object.__new__


def _fill(  # noqa: PLR0913 -- one parameter per field
    record: FlowRecord,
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
    totals: bool,
    extra: dict[str, ExtraValue],
) -> None:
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
    _set_totals(record, totals)
    _set_extra(record, extra)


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
    totals: bool,
    extra: dict[str, ExtraValue],
) -> FlowRecord:
    """The same as ``FlowRecord(...)`` with positional arguments, without
    the checks and copies: for decoders. ``extra`` becomes the record's
    own; the caller must not keep it."""
    record: FlowRecord = _new(FlowRecord)
    _fill(
        record,
        received_at,
        exporter,
        observation_domain,
        version,
        src,
        dst,
        src_port,
        dst_port,
        protocol,
        packets,
        bytes,
        start,
        end,
        input_if,
        output_if,
        tcp_flags,
        tos,
        sampling_rate,
        totals,
        extra,
    )
    return record
