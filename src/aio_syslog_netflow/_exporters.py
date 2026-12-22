"""What a NetFlow port knows about each exporter that sends to it."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ._netflow.sequence import MAX_DOMAINS_PER_ADDRESS, MAX_EXPORTERS, Numbering

if TYPE_CHECKING:
    from ._netflow.decoder import Export

#: Weight of the newest export in the moving averages of delay and
#: decode time: about the last 16 exports count.
SMOOTHING = 1 / 16


@dataclass(frozen=True, slots=True)
class ExporterStats:
    """One exporter, as a NetFlow port saw it since it started.

    ``exports`` counts datagrams decoded, ``refused`` those that could
    not be (``malformed``, ``unsupported_version``). ``flows`` and
    ``options`` count the records in them; ``missing`` and ``recovered``
    are the flows (``missing_exports``, ``recovered_exports``: datagrams)
    the sequence numbers say were lost or came late. ``numbering`` is what
    the exporter's sequence numbers count: :attr:`Numbering.FLOWS` (NetFlow
    v5 and IPFIX by the standard; Sophos firewalls; softflowd's
    IPFIX, which counts each export's own flows in) or
    :attr:`Numbering.EXPORTS` (version 9 by the standard, and some v5
    exporters); None while it is being learned, or when the exporting
    processes of one address count differently. ``templates`` is how many version 9
    or IPFIX templates of it the port holds; ``missing_template`` counts
    data sets that arrived before their template. ``sampling_rate`` is the
    newest flow's (one packet in N), ``clock_off`` counts exports whose
    clock was more than a day off. ``delay`` is how long after a flow
    ended its export arrived, in seconds, averaged over about the last 16
    exports that carried flow times; ``decode_us`` is the decode time per
    export, in microseconds, averaged the same way. ``first_seen`` and
    ``last_seen`` are wall-clock times.
    """

    versions: frozenset[int]
    exports: int
    refused: int
    flows: int
    options: int
    missing: int
    recovered: int
    missing_exports: int
    recovered_exports: int
    numbering: Numbering | None
    templates: int
    missing_template: int
    sampling_rate: int | None
    clock_off: int
    delay: float | None
    decode_us: float | None
    first_seen: float
    last_seen: float


@dataclass(slots=True)
class _Exporter:
    first_seen: float
    last_seen: float
    versions: set[int] = field(default_factory=set)
    exports: int = 0
    refused: int = 0
    flows: int = 0
    options: int = 0
    missing: int = 0
    recovered: int = 0
    missing_exports: int = 0
    recovered_exports: int = 0
    #: What each exporting process's numbers count, once learned.
    numbering: dict[int, Numbering] = field(default_factory=dict)
    missing_template: int = 0
    sampling_rate: int | None = None
    clock_off: int = 0
    delay: float | None = None
    decode_us: float | None = None


def _agreed(numbering: dict[int, Numbering]) -> Numbering | None:
    """The numbering all of an address's processes share; None if they
    differ or none is learned yet."""
    kinds = set(numbering.values())
    return kinds.pop() if len(kinds) == 1 else None


def _average(old: float | None, new: float) -> float:
    return new if old is None else old + (new - old) * SMOOTHING


class ExporterTable:
    """Per exporter address, bounded like the sequence tracker: the
    exporter heard from longest ago gives way to a new one."""

    __slots__ = ("_exporters", "_limit", "evicted")

    def __init__(self, limit: int = MAX_EXPORTERS) -> None:
        self._exporters: OrderedDict[str, _Exporter] = OrderedDict()
        self._limit = limit
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._exporters)

    def _get(self, exporter: str, received_at: float) -> _Exporter:
        entry = self._exporters.get(exporter)
        if entry is None:
            if len(self._exporters) >= self._limit:
                self._exporters.popitem(last=False)
                self.evicted += 1
            entry = self._exporters[exporter] = _Exporter(received_at, received_at)
        else:
            self._exporters.move_to_end(exporter)
            entry.last_seen = received_at
        return entry

    def refused(self, exporter: str, received_at: float) -> None:
        self._get(exporter, received_at).refused += 1

    def observe(self, exporter: str, export: Export, received_at: float, seconds: float) -> None:
        entry = self._get(exporter, received_at)
        entry.versions.add(export.version)
        entry.exports += 1
        records = export.records
        entry.flows += len(records)
        entry.options += export.options
        if export.numbering is Numbering.EXPORTS:
            entry.missing_exports += export.missing
            entry.recovered_exports += export.recovered
        else:
            entry.missing += export.missing
            entry.recovered += export.recovered
        if export.numbering is not None:
            numbering = entry.numbering
            if export.stream not in numbering and len(numbering) >= MAX_DOMAINS_PER_ADDRESS:
                numbering.pop(next(iter(numbering)))
            numbering[export.stream] = export.numbering
        entry.missing_template += export.missing_template
        entry.clock_off += export.clock_off
        entry.decode_us = _average(entry.decode_us, seconds * 1e6)
        if records:
            newest = records[-1]
            entry.sampling_rate = newest.sampling_rate
            ends = [end for flow in records if (end := flow.end) is not None]
            if ends:
                entry.delay = _average(entry.delay, max(0.0, received_at - max(ends)))

    def snapshot(
        self, accepts: Callable[[str], str | None], templates: Mapping[str, int]
    ) -> dict[str, ExporterStats]:
        """The exporters ``accepts`` takes, with ``templates`` held per address."""
        result: dict[str, ExporterStats] = {}
        for exporter, entry in self._exporters.items():
            if accepts(exporter) is None:
                continue
            result[exporter] = ExporterStats(
                versions=frozenset(entry.versions),
                exports=entry.exports,
                refused=entry.refused,
                flows=entry.flows,
                options=entry.options,
                missing=entry.missing,
                recovered=entry.recovered,
                missing_exports=entry.missing_exports,
                recovered_exports=entry.recovered_exports,
                numbering=_agreed(entry.numbering),
                templates=templates.get(exporter, 0),
                missing_template=entry.missing_template,
                sampling_rate=entry.sampling_rate,
                clock_off=entry.clock_off,
                delay=None if entry.delay is None else round(entry.delay, 3),
                decode_us=None if entry.decode_us is None else round(entry.decode_us, 1),
                first_seen=entry.first_seen,
                last_seen=entry.last_seen,
            )
        return result
