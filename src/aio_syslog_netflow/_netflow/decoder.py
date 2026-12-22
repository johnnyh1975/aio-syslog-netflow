"""From one datagram to flow records, with the counters a listener keeps."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..errors import ParseError
from .ipfix import TemplateDecoder
from .record import FlowRecord
from .sequence import Numbering, SequenceTracker, stream
from .v5 import clock_is_off, parse_v5

#: NetFlow versions this library decodes: 5, 9 and IPFIX (10).
SUPPORTED_VERSIONS = frozenset({5, 9, 10})


class Refusal(StrEnum):
    """Why a datagram gave no flows. The values are counter names."""

    UNSUPPORTED_VERSION = "unsupported_version"
    MALFORMED = "malformed"


@dataclass(slots=True)
class Export:
    """The flows of one datagram and what its sequence number says;
    ``missing`` and ``recovered`` are in ``numbering``'s unit. The last
    three are for version 9 and IPFIX: options records (not delivered),
    templates learned or changed, and data sets whose template is not
    known yet."""

    version: int
    records: list[FlowRecord]
    missing: int = 0
    recovered: int = 0
    out_of_order: bool = False
    restarted: bool = False
    numbering: Numbering | None = None
    trailing_bytes: int = 0
    clock_off: bool = False
    options: int = 0
    templates_learned: int = 0
    missing_template: int = 0
    templates_seen: int = 0
    capped: bool = False
    data_sets: int = 0
    times_out_of_range: int = 0
    records_truncated: int = 0
    #: Templates changed again soon after an earlier change (version 9
    #: and IPFIX): two exporting processes on one address and domain.
    templates_churned: int = 0
    #: The exporter's numbering rule is still not known after
    #: ``sequence.UNLEARNED_AFTER`` exports.
    unlearned: bool = False
    #: The exporting process: :func:`sequence.stream` of version and domain.
    stream: int = 0
    #: The export before this one jumped far and this one did not follow
    #: on from it: that sequence number was not believed.
    outlier: bool = False
    #: Its address had too many exporting processes heard lately to track it.
    crowded: bool = False


class NetflowDecoder:
    """Decodes the datagrams of one listener; keeps sequence state per exporter."""

    __slots__ = ("_templates", "_tracker")

    def __init__(self, tracker: SequenceTracker | None = None) -> None:
        self._tracker = tracker or SequenceTracker()
        self._templates = TemplateDecoder()

    @property
    def tracker(self) -> SequenceTracker:
        return self._tracker

    @property
    def templates(self) -> TemplateDecoder:
        return self._templates

    def decode(self, data: bytes, *, exporter: str, received_at: float) -> Export | Refusal:
        """The flows in ``data``, or why there are none."""
        version = int.from_bytes(data[:2]) if len(data) >= 2 else 0
        if version not in SUPPORTED_VERSIONS:
            return Refusal.UNSUPPORTED_VERSION if len(data) >= 2 else Refusal.MALFORMED
        if version != 5:  # noqa: PLR2004 -- the version
            return self._decode_templated(data, exporter, received_at)
        try:
            header, records = parse_v5(data, exporter=exporter, received_at=received_at)
        except ParseError:
            return Refusal.MALFORMED
        process = stream(5, header.observation_domain)
        gap = self._tracker.observe(
            exporter, process, header.flow_sequence, header.count, at=received_at
        )
        return Export(
            version,
            records,
            gap.missing,
            gap.recovered,
            gap.out_of_order,
            gap.restarted,
            gap.numbering,
            header.trailing_bytes,
            clock_is_off(header, received_at),
            unlearned=gap.unlearned,
            stream=process,
            outlier=gap.outlier,
            crowded=gap.crowded,
        )

    def _decode_templated(self, data: bytes, exporter: str, received_at: float) -> Export | Refusal:
        try:
            export = self._templates.decode(data, exporter=exporter, received_at=received_at)
        except ParseError:
            return Refusal.MALFORMED
        header = export.header
        # A data set whose template is unknown, or records past the cap,
        # cannot be counted: the next export's number is taken as it comes.
        process = stream(header.version, header.observation_domain)
        gap = self._tracker.observe(
            exporter,
            process,
            header.sequence,
            len(export.records) + export.options,
            options=export.options,
            complete=not (export.missing_template or export.capped),
            at=received_at,
        )
        return Export(
            header.version,
            export.records,
            gap.missing,
            gap.recovered,
            gap.out_of_order,
            gap.restarted,
            gap.numbering,
            header.trailing_bytes,
            export.clock_off,
            export.options,
            export.templates_learned,
            export.missing_template,
            export.templates_seen,
            export.capped,
            export.data_sets,
            export.times_out_of_range,
            export.records_truncated,
            export.templates_churned,
            gap.unlearned,
            process,
            gap.outlier,
            gap.crowded,
        )
