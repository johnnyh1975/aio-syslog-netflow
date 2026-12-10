"""NetFlow version 9 (RFC 3954) and IPFIX (RFC 7011) exports.

Both describe their records with templates that the exporter sends now
and then, so decoding needs state: a template store per listener, from
the embedded netflume parser, bounded per exporter and in all (one
exporter cannot push out another's templates), and per template (at
most :data:`MAX_TEMPLATE_FIELDS` fields, data records of at least
:data:`MIN_DATA_RECORD` bytes, so that one datagram cannot become tens
of thousands of flows). Data that arrives before its template cannot be
read and is counted (``missing_template``).

As for version 5, a datagram is taken whole or refused whole: before
anything is parsed, its sets must fit the datagram (and an IPFIX
message the length its header gives). Zero bytes after the last set are
padding, counted in ``trailing_bytes`` as for version 5.

Records become :class:`FlowRecord` s. Addresses are the IPv4 or IPv6
element that is filled in; ``packets`` and ``bytes`` the delta counts
(the total counts if an exporter sends only those); start and end the
absolute flow times if the record has them, otherwise the times relative
to the export (``flowStartDeltaMicroseconds``) or to the exporter's
uptime (``flowStartSysUpTime``: with the version 9 header's uptime, for
IPFIX with ``systemInitTimeMilliseconds`` from the record or an options
record). Every other element stays in ``extra`` under its IANA name,
including any value of an unusual length that could not be taken.

Options records describe the exporter, not traffic, and are not
delivered. The listener reads two things from them per exporting
process: the sampling rate (per sampler, if the exporter has several)
and the time the exporter started. An exporter whose clock is more than
:data:`~aio_syslog_netflow._netflow.v5.CLOCK_TOLERANCE` away from the
arrival time has its flow times moved by its error, as for version 5.
"""

from __future__ import annotations

import struct
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Final, cast

from .._vendor.netflume.parse import TemplateStore, parse_v9_or_ipfix
from ..errors import ParseError
from .clock import absolute_time
from .elements import ELEMENTS
from .record import FlowRecord, make_record
from .v5 import CLOCK_TOLERANCE

V9: Final = 9
IPFIX: Final = 10
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")
_SET_HEADER = struct.Struct("!HH")

#: Templates per listener, per sender address, and observation domains
#: per sender address with templates. Past a bound the template used
#: least recently goes, first that address's own.
MAX_TEMPLATES: Final = 256
MAX_TEMPLATES_PER_EXPORTER: Final = 32
MAX_DOMAINS_PER_EXPORTER: Final = 4
#: Fields in one template, and the fewest bytes a data record may take;
#: a template outside these is refused (``templates_rejected``).
MAX_TEMPLATE_FIELDS: Final = 64
MIN_DATA_RECORD: Final = 8
#: Exporting processes whose options (sampling, start time) are kept, and
#: samplers per exporting process.
MAX_CONTEXTS: Final = 256
MAX_SAMPLERS: Final = 16

_V4_ZERO: Final = "0.0.0.0"  # noqa: S104 -- an unset address, not a bind
_V6_ZERO: Final = "::"
#: (element, divisor to seconds) of absolute flow times, in order of preference.
_ABSOLUTE_STARTS: Final = (
    ("flowStartMilliseconds", 1000),
    ("flowStartSeconds", 1),
    ("flowStartMicroseconds", 1),
    ("flowStartNanoseconds", 1),
)
_ABSOLUTE_ENDS: Final = (
    ("flowEndMilliseconds", 1000),
    ("flowEndSeconds", 1),
    ("flowEndMicroseconds", 1),
    ("flowEndNanoseconds", 1),
)


@dataclass(frozen=True, slots=True)
class TemplateHeader:
    """The fields of a version 9 or IPFIX header that a collector needs.
    ``sys_uptime`` is None for IPFIX, which has none."""

    version: int
    export_time: int
    sequence: int
    observation_domain: int
    sys_uptime: int | None
    trailing_bytes: int = 0


@dataclass(slots=True)
class TemplateExport:
    """What one datagram held."""

    header: TemplateHeader
    records: list[FlowRecord]
    options: int
    templates_learned: int
    missing_template: int
    clock_off: bool


@dataclass(slots=True)
class _Context:
    """What options records said about one exporting process."""

    sampling_rate: int | None = None
    samplers: dict[int, int] = field(default_factory=dict)
    init_time_ms: int | None = None


_NO_CONTEXT: Final = _Context()


def parse_template_header(data: bytes) -> TemplateHeader:
    """The header of a version 9 or IPFIX export, after checking that its
    sets fit the datagram. Raises :class:`ParseError`."""
    version = int.from_bytes(data[:2])
    if version == IPFIX:
        if len(data) < _IPFIX_HEADER.size:
            raise ParseError(f"IPFIX message of {len(data)} bytes is shorter than its header")
        _, length, export_time, sequence, domain = _IPFIX_HEADER.unpack_from(data)
        if not _IPFIX_HEADER.size <= length <= len(data):
            raise ParseError(f"IPFIX message of {len(data)} bytes says it has {length}")
        trailing = _walk_sets(data, _IPFIX_HEADER.size, length) + len(data) - length
        return TemplateHeader(IPFIX, export_time, sequence, domain, None, trailing)
    if len(data) < _V9_HEADER.size:
        raise ParseError(f"NetFlow v9 export of {len(data)} bytes is shorter than its header")
    _, _, uptime, export_time, sequence, source_id = _V9_HEADER.unpack_from(data)
    trailing = _walk_sets(data, _V9_HEADER.size, len(data))
    return TemplateHeader(V9, export_time, sequence, source_id, uptime, trailing)


def _walk_sets(data: bytes, offset: int, end: int) -> int:
    """Bytes of padding after the last set. Raises :class:`ParseError`
    if a set does not fit."""
    while end - offset >= _SET_HEADER.size:
        set_id, length = _SET_HEADER.unpack_from(data, offset)
        if length < _SET_HEADER.size:
            if not any(data[offset:end]):
                break
            raise ParseError(f"set {set_id} at byte {offset} has a length of {length}")
        if offset + length > end:
            over = offset + length - end
            raise ParseError(f"set {set_id} at byte {offset} runs {over} bytes past the end")
        offset += length
    return end - offset


class TemplateDecoder:
    """Decodes version 9 and IPFIX exports for one listener; keeps the
    templates and the exporters' options."""

    __slots__ = ("_contexts", "store")

    def __init__(self) -> None:
        self.store = TemplateStore(  # type: ignore[no-untyped-call]
            max_templates=MAX_TEMPLATES,
            max_per_exporter=MAX_TEMPLATES_PER_EXPORTER,
            max_domains=MAX_DOMAINS_PER_EXPORTER,
            max_fields=MAX_TEMPLATE_FIELDS,
            min_data_record=MIN_DATA_RECORD,
        )
        self._contexts: OrderedDict[tuple[str, int], _Context] = OrderedDict()

    def decode(self, data: bytes, *, exporter: str, received_at: float) -> TemplateExport:
        """The flows of one export. Raises :class:`ParseError`."""
        header = parse_template_header(data)
        stats: Counter[str] = Counter()
        _, flows, options = cast(
            "tuple[object, list[dict[str, object]], list[dict[str, object]]]",
            parse_v9_or_ipfix(data, exporter, self.store, stats, ELEMENTS),  # type: ignore[no-untyped-call]
        )
        domain = header.observation_domain
        key = (exporter, domain)
        for option in options:
            self._learn(key, option)
        context = self._contexts.get(key, _NO_CONTEXT)
        clock_off = abs(header.export_time - received_at) > CLOCK_TOLERANCE
        shift = received_at - header.export_time if clock_off else 0.0
        version = header.version
        records = [
            make_record(
                received_at,
                exporter,
                domain,
                version,
                _take_address(flow, "sourceIPv4Address", "sourceIPv6Address"),
                _take_address(flow, "destinationIPv4Address", "destinationIPv6Address"),
                _take_int(flow, "sourceTransportPort"),
                _take_int(flow, "destinationTransportPort"),
                _take_int(flow, "protocolIdentifier"),
                _take_count(flow, "packetDeltaCount", "packetTotalCount"),
                _take_count(flow, "octetDeltaCount", "octetTotalCount"),
                _take_time(
                    flow,
                    _ABSOLUTE_STARTS,
                    "flowStartDeltaMicroseconds",
                    "flowStartSysUpTime",
                    header,
                    context,
                    shift,
                ),  # fmt: skip
                _take_time(
                    flow,
                    _ABSOLUTE_ENDS,
                    "flowEndDeltaMicroseconds",
                    "flowEndSysUpTime",
                    header,
                    context,
                    shift,
                ),  # fmt: skip
                _take_int(flow, "ingressInterface"),
                _take_int(flow, "egressInterface"),
                _take_int(flow, "tcpControlBits"),
                _take_int(flow, "ipClassOfService"),
                _sampling_rate(flow, context),
                flow,
            )
            for flow in flows
        ]
        return TemplateExport(
            header, records, len(options), stats["templates_new"], stats["deferred"], clock_off
        )

    def _learn(self, key: tuple[str, int], option: dict[str, object]) -> None:
        """Keep what an options record says about the exporting process."""
        rate = _rate(option)
        start = _int(option.get("systemInitTimeMilliseconds"))
        if rate is None and not start:
            return
        context = self._contexts.get(key)
        if context is None:
            if len(self._contexts) >= MAX_CONTEXTS:
                self._contexts.popitem(last=False)
            context = self._contexts[key] = _Context()
        else:
            self._contexts.move_to_end(key)
        if start:
            context.init_time_ms = start
        if rate is not None:
            context.sampling_rate = rate
            sampler = _sampler(option)
            if sampler is not None and (
                sampler in context.samplers or len(context.samplers) < MAX_SAMPLERS
            ):
                context.samplers[sampler] = rate


def _int(value: object) -> int | None:
    return value if type(value) is int else None


def _take_int(flow: dict[str, object], name: str) -> int | None:
    value = flow.get(name)
    if type(value) is not int:
        return None
    del flow[name]
    return value


def _take_count(flow: dict[str, object], delta: str, total: str) -> int | None:
    count = _take_int(flow, delta)
    return _take_int(flow, total) if count is None else count


def _is_address(value: object) -> bool:
    # A value of the wrong length decodes to an integer or to hexadecimal
    # text, which has neither dots nor colons.
    return type(value) is str and ("." in value or ":" in value)


def _take_address(flow: dict[str, object], v4: str, v6: str) -> str | None:
    """The address of the family that is filled in. A template that
    carries both sends the unused one as zeros, which is dropped."""
    four, six = flow.get(v4), flow.get(v6)
    four_ok, six_ok = _is_address(four), _is_address(six)
    if four_ok and (four != _V4_ZERO or not six_ok or six == _V6_ZERO):
        chosen, other, unused = v4, v6, _V6_ZERO
    elif six_ok:
        chosen, other, unused = v6, v4, _V4_ZERO
    else:
        return None
    if flow.get(other) == unused:
        del flow[other]
    return cast(str, flow.pop(chosen))


def _take_time(  # noqa: PLR0913 -- the record, where to look, and three anchors
    flow: dict[str, object],
    absolute: tuple[tuple[str, int], ...],
    delta: str,
    uptime: str,
    header: TemplateHeader,
    context: _Context,
    shift: float,
) -> float | None:
    """A flow time in seconds since the epoch, from the first element that
    the record has and that can be read; None if there is none."""
    for name, divisor in absolute:
        value = flow.get(name)
        # Zero is an unset field, not 1970 (or 1900).
        if type(value) in (int, float) and value:
            del flow[name]
            return cast(float, value) / divisor + shift
    anchor = header.export_time + shift
    micros = _int(flow.get(delta))
    if micros is not None:
        del flow[delta]
        return anchor - micros / 1_000_000
    stamp = _int(flow.get(uptime))
    if stamp is None:
        return None
    if header.sys_uptime is not None:
        del flow[uptime]
        return absolute_time(stamp, header.sys_uptime, anchor)
    started = _int(flow.get("systemInitTimeMilliseconds")) or context.init_time_ms
    if not started:
        return None
    del flow[uptime]
    return (started + stamp) / 1000 + shift


def _rate(record: dict[str, object]) -> int | None:
    """The sampling rate (one packet in N) a record gives, if any."""
    for name in ("samplingInterval", "samplerRandomInterval"):
        value = _int(record.get(name))
        if value:
            return value
    selected = _int(record.get("samplingPacketInterval"))
    skipped = _int(record.get("samplingPacketSpace"))
    if selected and skipped is not None:
        return (selected + skipped) // selected
    size = _int(record.get("samplingSize"))
    population = _int(record.get("samplingPopulation"))
    if size and population:
        return max(1, population // size)
    return None


def _sampler(record: dict[str, object]) -> int | None:
    sampler = _int(record.get("samplerId"))
    return _int(record.get("selectorId")) if sampler is None else sampler


def _sampling_rate(flow: dict[str, object], context: _Context) -> int | None:
    """A flow's sampling rate: its own, its sampler's, or its exporting
    process's last known one."""
    rate = _rate(flow)
    if rate is not None:
        return rate
    sampler = _sampler(flow)
    if sampler is None:
        return context.sampling_rate
    return context.samplers.get(sampler, context.sampling_rate)
