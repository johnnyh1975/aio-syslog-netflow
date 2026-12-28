"""Syslog messages summed per window: per severity, per sender (and its
severities), and the most frequent values of chosen fields, within fixed
bounds.

Which fields are worth counting depends on the sender: the library only
counts, a parser or the integration names the fields (an SFOS line's
``log_type`` or ``src_ip``, say). Values the tables have no room for are
folded into an ``other`` count, as in :class:`FlowAggregator`: the
least frequent tenth goes when a table is full, so the counts of what
stays are exact for this window, unless it had been folded away earlier
in the window and came back (its earlier count stays in ``other``).
"""

from __future__ import annotations

import operator
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from . import _fieldnames
from ._aggregate import FOLD_SHARE, MAX_ENTRIES, MIN_ENTRIES
from ._batch import Batch
from ._clockstep import window_span
from ._frozen import reduce_frozen
from ._names import Severity
from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: Fields one aggregator counts values of, at most.
MAX_FIELDS: Final = 16
#: Characters of a field value that are kept; longer values are cut, so
#: that a sender cannot fill the tables with long text.
MAX_VALUE: Final = 256
#: Longest field name.
MAX_FIELD_NAME: Final = 64
_NO_LOSSES: Final[Mapping[str, int]] = MappingProxyType({})

#: Index of messages without a severity in a sender's counts.
_NO_SEVERITY: Final = 8
_SEVERITIES: Final = (*Severity, None)


@dataclass(frozen=True, slots=True)
class SeverityCount:
    """Messages of one severity; ``severity`` is None for messages that
    carry none (no PRI)."""

    severity: Severity | None
    messages: int


@dataclass(frozen=True, slots=True)
class SenderTotals:
    """One sender's messages, in all and per severity (most severe first,
    only those it sent)."""

    source: str
    messages: int
    severities: tuple[SeverityCount, ...]

    @property
    def worst(self) -> Severity | None:
        """The most severe severity the sender used, None if it sent only
        messages without one."""
        for count in self.severities:
            if count.severity is not None:
                return count.severity
        return None


@dataclass(frozen=True, slots=True)
class ValueCount:
    """How many messages carried one value of a field."""

    value: str
    messages: int


@dataclass(frozen=True, slots=True)
class FieldValues:
    """The values of one field, most frequent first. ``other`` counts the
    messages whose value was folded away; ``missing`` those without the
    field."""

    field: str
    values: tuple[ValueCount, ...]
    other: int
    missing: int

    def top(self, count: int) -> tuple[ValueCount, ...]:
        """The ``count`` most frequent values."""
        return self.values[: _whole(count)]


@dataclass(frozen=True, slots=True)
class SyslogSummary:
    """The messages of one window, from ``start`` to ``end`` (seconds
    since the epoch). ``messages`` equals the sum of ``severities``, and
    the sum of the senders' messages and ``other_senders``. ``losses``
    sums the batches' losses by reason, as :class:`FlowSummary` does;
    ``incomplete`` says whether there were any."""

    start: float
    end: float
    messages: int
    severities: tuple[SeverityCount, ...]
    senders: tuple[SenderTotals, ...]
    other_senders: int
    fields: tuple[FieldValues, ...]
    losses: Mapping[str, int] = _NO_LOSSES

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]
    # Picklable and deep-copyable despite the read-only mapping.
    __reduce__ = reduce_frozen

    @property
    def seconds(self) -> float:
        """The window's length."""
        return self.end - self.start

    @property
    def incomplete(self) -> bool:
        """Whether the batches of the window reported anything lost."""
        return any(count > 0 for count in self.losses.values())

    def per_second(self, count: int) -> float | None:
        """``count`` messages as a rate over the window; None for a window
        of no length, as :meth:`FlowSummary.bits_per_second`."""
        seconds = self.seconds
        return count / seconds if seconds > 0 else None

    def top_senders(self, count: int) -> tuple[SenderTotals, ...]:
        """The ``count`` senders with the most messages."""
        return self.senders[: _whole(count)]

    def field(self, name: str) -> FieldValues | None:
        """The values of one counted field, None if it is not counted."""
        for values in self.fields:
            if values.field == name:
                return values
        return None


class SyslogAggregator:
    """Sums syslog messages per window.

    ``fields`` names the fields whose values are counted: keys of
    ``SyslogMessage.fields`` (what a parser such as ``parsers.SOPHOS_SFOS``
    read), or, starting with ``@``, the message's own attributes
    ``@source``, ``@hostname``, ``@app_name``, ``@procid``, ``@msgid``
    and ``@msg``, as in :class:`EventRule`. A value that is not text
    counts as missing.
    ``max_senders`` and ``max_values`` bound the tables (per field).

    Not thread-safe; use it in the event loop, where callbacks run.
    :meth:`detach` hands a window over to build it elsewhere.
    """

    def __init__(
        self,
        *,
        fields: Iterable[str] = (),
        max_senders: int = 1024,
        max_values: int = 1024,
        clock: Callable[[], float] = time.time,
    ) -> None:
        for name, value in (("max_senders", max_senders), ("max_values", max_values)):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not MIN_ENTRIES <= value <= MAX_ENTRIES
            ):
                raise ConfigError(name, f"{value!r} is not between {MIN_ENTRIES} and {MAX_ENTRIES}")
        if isinstance(fields, str | bytes):
            raise ConfigError("fields", "is a single string, not a list of field names")
        names = tuple(fields)
        if len(names) > MAX_FIELDS:
            raise ConfigError("fields", f"name at most {MAX_FIELDS} fields")
        for name in names:
            if not isinstance(name, str) or not 0 < len(name) <= MAX_FIELD_NAME:
                raise ConfigError(
                    "fields", f"{name!r} is not a name of 1 to {MAX_FIELD_NAME} characters"
                )
        if len(set(names)) != len(names):
            raise ConfigError("fields", "names a field twice")
        for name in names:
            _fieldnames.check(name, "fields")
        self._fields = names
        self._max_senders = max_senders
        self._max_values = max_values
        self._elapsed = time.monotonic if clock is time.time else clock
        self._wall = clock
        self._reset(clock())

    @property
    def fields(self) -> tuple[str, ...]:
        return self._fields

    @property
    def max_senders(self) -> int:
        return self._max_senders

    @property
    def max_values(self) -> int:
        return self._max_values

    def _reset(self, start: float) -> None:
        self._start = start
        self._started = self._elapsed()
        self._messages = 0
        self._severities = [0] * (_NO_SEVERITY + 1)
        self._senders: dict[str, list[int]] = {}
        self._other_senders = [0]
        self._values: list[dict[str, int]] = [{} for _ in self._fields]
        self._other_values = [[0] for _ in self._fields]
        self._missing = [0] * len(self._fields)
        self._losses: dict[str, int] = {}

    def add(self, messages: Batch | Iterable[SyslogMessage]) -> None:
        """Add the messages of a batch (with its losses), or any messages."""
        if isinstance(messages, Batch):
            losses = self._losses
            for reason, count in messages.losses.items():
                losses[reason] = losses.get(reason, 0) + count
            messages = messages.messages
        severities = self._severities
        senders = self._senders
        max_senders = self._max_senders
        lookups = [
            (index, name, _fieldnames.ATTRIBUTES.get(name), table)
            for index, (name, table) in enumerate(zip(self._fields, self._values, strict=True))
        ]
        added = 0
        try:
            for message in messages:
                severity = message.severity
                slot = _NO_SEVERITY if severity is None else int(severity)
                if not 0 <= slot < _NO_SEVERITY:
                    # Outside 0-7 (a hand-made message): no severity,
                    # decided before anything is counted.
                    slot = _NO_SEVERITY
                entry = senders.get(message.source)
                if entry is None:
                    if len(senders) >= max_senders:
                        _fold(senders, self._other_senders)
                    entry = senders[message.source] = [0] * (_NO_SEVERITY + 2)
                entry[0] += 1
                entry[slot + 1] += 1
                severities[slot] += 1
                for index, name, attribute, table in lookups:
                    value = (
                        message.fields.get(name)
                        if attribute is None
                        else getattr(message, attribute)
                    )
                    # Not text (an integration's own message, say): missing,
                    # so nothing below can fail halfway through a message.
                    if value.__class__ is not str:
                        self._missing[index] += 1
                        continue
                    value = value[:MAX_VALUE]
                    seen = table.get(value)
                    if seen is None:
                        if len(table) >= self._max_values:
                            _fold_counts(table, self._other_values[index])
                        table[value] = 1
                    else:
                        table[value] = seen + 1
                added += 1
        finally:
            self._messages += added

    def _span(self) -> tuple[float, float]:
        return window_span(self._start, self._elapsed() - self._started, self._wall)

    def summary(self) -> SyslogSummary:
        """The window so far, without closing it."""
        return self._summary(*self._span())

    def rotate(self) -> SyslogSummary:
        """Close the window: its summary, and a new empty window begins."""
        return self.detach().summary()

    def detach(self) -> SyslogWindow:
        """Close the window and hand it over unbuilt; a new empty window
        begins. Its :meth:`SyslogWindow.summary` may run in an executor
        thread: nothing here touches the detached window again."""
        start, end = self._span()
        window = object.__new__(SyslogAggregator)
        window.__dict__.update(self.__dict__)
        window._start = start
        self._reset(end)
        return SyslogWindow(window, end, _token=_WINDOW)

    def _summary(self, start: float, end: float) -> SyslogSummary:
        senders = sorted(self._senders.items(), key=lambda item: (-item[1][0], item[0]))
        return SyslogSummary(
            start=start,
            end=end,
            messages=self._messages,
            severities=_counts(self._severities),
            senders=tuple(
                SenderTotals(source, entry[0], _counts(entry[1:])) for source, entry in senders
            ),
            other_senders=self._other_senders[0],
            fields=tuple(
                FieldValues(
                    name,
                    tuple(ValueCount(value, count) for value, count in _ranked(table)),
                    other[0],
                    missing,
                )
                for name, table, other, missing in zip(
                    self._fields, self._values, self._other_values, self._missing, strict=True
                )
            ),
            losses=MappingProxyType(dict(sorted(self._losses.items()))),
        )


#: Only detach() makes windows; the type is public for annotations.
_WINDOW = object()


class SyslogWindow:
    """A closed window from :meth:`SyslogAggregator.detach`."""

    __slots__ = ("_aggregator", "_end", "_summary")

    def __init__(self, aggregator: SyslogAggregator, end: float, *, _token: object = None) -> None:
        if _token is not _WINDOW:
            raise TypeError("use SyslogAggregator.detach(): it copies the live tables")
        self._aggregator = aggregator
        self._end = end
        self._summary: SyslogSummary | None = None

    def summary(self) -> SyslogSummary:
        """The window's summary, built once."""
        if self._summary is None:
            self._summary = self._aggregator._summary(  # noqa: SLF001
                self._aggregator._start,  # noqa: SLF001
                self._end,
            )
        return self._summary


def _ranked(table: dict[str, int]) -> list[tuple[str, int]]:
    return sorted(table.items(), key=lambda item: (-item[1], item[0]))


def _counts(slots: list[int]) -> tuple[SeverityCount, ...]:
    """The non-zero counts, most severe first, messages without a
    severity last."""
    return tuple(
        SeverityCount(severity, count)
        for severity, count in zip(_SEVERITIES, slots, strict=True)
        if count
    )


def _fold(table: dict[str, list[int]], other: list[int]) -> None:
    """Fold the senders with the fewest messages (FOLD_SHARE of them, at
    least one) into ``other``."""
    count = max(1, int(len(table) * FOLD_SHARE))
    for key in sorted(table, key=lambda key: table[key][0])[:count]:
        other[0] += table.pop(key)[0]


def _fold_counts(table: dict[str, int], other: list[int]) -> None:
    count = max(1, int(len(table) * FOLD_SHARE))
    for key in sorted(table, key=table.__getitem__)[:count]:
        other[0] += table.pop(key)


def _whole(count: int) -> int:
    return max(operator.index(count), 0)
