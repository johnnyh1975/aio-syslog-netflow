"""From one datagram to flow records, with the counters a listener keeps."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..errors import ParseError
from .record import FlowRecord
from .sequence import Numbering, SequenceTracker
from .v5 import clock_is_off, parse_v5

#: NetFlow versions this library decodes.
SUPPORTED_VERSIONS = frozenset({5})


class Refusal(StrEnum):
    """Why a datagram gave no flows. The values are counter names."""

    UNSUPPORTED_VERSION = "unsupported_version"
    MALFORMED = "malformed"


@dataclass(slots=True)
class Export:
    """The flows of one datagram and what its sequence number says;
    ``missing`` and ``recovered`` are in ``numbering``'s unit."""

    version: int
    records: list[FlowRecord]
    missing: int = 0
    recovered: int = 0
    out_of_order: bool = False
    restarted: bool = False
    numbering: Numbering | None = None
    trailing_bytes: int = 0
    clock_off: bool = False


class NetflowDecoder:
    """Decodes the datagrams of one listener; keeps sequence state per exporter."""

    __slots__ = ("_tracker",)

    def __init__(self, tracker: SequenceTracker | None = None) -> None:
        self._tracker = tracker or SequenceTracker()

    @property
    def tracker(self) -> SequenceTracker:
        return self._tracker

    def decode(self, data: bytes, *, exporter: str, received_at: float) -> Export | Refusal:
        """The flows in ``data``, or why there are none."""
        version = int.from_bytes(data[:2]) if len(data) >= 2 else 0
        if version not in SUPPORTED_VERSIONS:
            return Refusal.UNSUPPORTED_VERSION if len(data) >= 2 else Refusal.MALFORMED
        try:
            header, records = parse_v5(data, exporter=exporter, received_at=received_at)
        except ParseError:
            return Refusal.MALFORMED
        gap = self._tracker.observe(
            exporter, header.observation_domain, header.flow_sequence, header.count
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
        )
