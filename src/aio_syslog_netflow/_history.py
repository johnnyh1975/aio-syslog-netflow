"""The last N windows of a FlowAggregator, for "now against before".

A :class:`FlowHistory` keeps the last ``windows`` summaries in reduced
form: the totals, every named network and protocol, and the
``max_hosts`` hosts with the most bytes of each window. From them it
gives a series per key (for a sparkline), the change of the current
window against the mean of the ones before, and the keys that are
largest now or were at their peak.

Memory is fixed by ``windows`` and ``max_hosts``. Baselines over days,
seasonality and anomaly scores stay with the caller, which can store
the series it wants.
"""

from __future__ import annotations

import operator
from collections import deque
from dataclasses import dataclass
from typing import Final, Literal

from ._aggregate import FlowSummary
from .errors import ConfigError

#: Bounds of ``windows`` (288: a day of five-minute windows) and
#: ``max_hosts``.
MIN_WINDOWS: Final = 2
MAX_WINDOWS: Final = 288
MIN_HOSTS: Final = 1
MAX_HOSTS: Final = 1024

#: What :class:`FlowHistory` keeps a series of. Its names: None for
#: ``total``, an address for ``host``, a network's name (or None) for
#: ``network``, a protocol number (or None) for ``protocol``.
type HistoryKind = Literal["total", "host", "network", "protocol"]
_KINDS: Final = ("total", "host", "network", "protocol")


@dataclass(frozen=True, slots=True)
class HistoryPoint:
    """One window of one key: its bytes and flows from ``start`` to
    ``end``. ``bytes`` and ``flows`` are ``None`` where the window does
    not know them: a host outside that window's ``max_hosts``. ``bytes``
    alone is ``None`` where the key's flows came without a byte count. A key
    absent from a window that lists all of its kind counts 0."""

    start: float
    end: float
    bytes: int | None
    flows: int | None

    @property
    def bits_per_second(self) -> float | None:
        """The average rate over the window; ``None`` if unknown or the
        window had no length."""
        seconds = self.end - self.start
        if self.bytes is None or seconds <= 0:
            return None
        return self.bytes * 8 / seconds


@dataclass(frozen=True, slots=True)
class FlowChange:
    """The current window's rate against the mean rate of the windows
    before it that know the key (bits per second). ``ratio`` is
    ``current / before``, ``None`` when ``before`` is 0."""

    current: float
    before: float
    ratio: float | None


@dataclass(frozen=True, slots=True)
class HistoryRank:
    """One name of a kind in :meth:`FlowHistory.top`, with its rate in
    bits per second (in the current window, or at its peak)."""

    name: str | int | None
    bits_per_second: float


class _Window:
    __slots__ = (
        "end",
        "hosts",
        "hosts_complete",
        "networks",
        "networks_known",
        "protocols",
        "start",
        "total",
    )

    def __init__(self, summary: FlowSummary, max_hosts: int) -> None:
        self.start = summary.start
        self.end = summary.end
        # Flows without a byte count are summed as 0: in a window that had
        # any, flows that come to 0 bytes have an unknown sum.
        gaps = bool(summary.without_counts)

        def known(octets: int, flows: int) -> tuple[int | None, int]:
            return (None if gaps and flows and not octets else octets), flows

        self.total = known(summary.total.bytes, summary.total.flows)
        # Hosts are sorted by bytes already; the rest is unknown.
        self.hosts: dict[str | int | None, tuple[int | None, int]] = {
            host.address: known(host.bytes, host.flows_out + host.flows_in)
            for host in summary.hosts[:max_hosts]
        }
        # Every host of the window is here: one absent had no traffic.
        self.hosts_complete = len(summary.hosts) <= max_hosts and not summary.other_hosts.flows
        self.networks: dict[str | int | None, tuple[int | None, int]] = {
            network.name: known(network.bytes, network.flows_out + network.flows_in)
            for network in summary.networks
        }
        # An aggregator without ``networks`` sums none: a network is
        # unknown then, not idle. Without addressed flows it is idle.
        self.networks_known = bool(summary.networks) or (
            summary.total.flows == summary.unaddressed.flows
        )
        self.protocols: dict[str | int | None, tuple[int | None, int]] = {
            protocol.protocol: known(protocol.bytes, protocol.flows)
            for protocol in summary.protocols
        }


class FlowHistory:
    """The last ``windows`` (2 to 288, default 12) flow summaries.

    Keys are a kind and a name: ``("total", None)``, ``("host",
    address)``, ``("network", name)`` (a name of the aggregator's
    ``networks``, ``None`` for addresses in none; unknown in a window
    whose aggregator had no ``networks``) and ``("protocol",
    number)``. Each window keeps its ``max_hosts`` (1 to 1,024, default
    64) largest hosts. Not thread-safe.
    """

    def __init__(self, *, windows: int = 12, max_hosts: int = 64) -> None:
        for field, value, low, high in (
            ("windows", windows, MIN_WINDOWS, MAX_WINDOWS),
            ("max_hosts", max_hosts, MIN_HOSTS, MAX_HOSTS),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ConfigError(field, f"{value!r} is not between {low} and {high}")
        self._max_hosts = max_hosts
        self._count = windows
        self._windows: deque[_Window] = deque(maxlen=windows)

    @property
    def windows(self) -> int:
        """How many windows are kept at most."""
        return self._count

    @property
    def max_hosts(self) -> int:
        return self._max_hosts

    def __len__(self) -> int:
        """Windows kept now."""
        return len(self._windows)

    def add(self, summary: FlowSummary) -> None:
        """Keeps ``summary`` as the current window; the oldest goes once
        ``windows`` are kept."""
        if not isinstance(summary, FlowSummary):
            raise TypeError(f"{summary!r} is not a FlowSummary")
        self._windows.append(_Window(summary, self._max_hosts))

    def clear(self) -> None:
        self._windows.clear()

    def series(self, kind: HistoryKind, name: str | int | None = None) -> tuple[HistoryPoint, ...]:
        """The key's points, oldest first."""
        _check(kind)
        return tuple(
            HistoryPoint(window.start, window.end, *_lookup(window, kind, name))
            for window in self._windows
        )

    def change(self, kind: HistoryKind, name: str | int | None = None) -> FlowChange | None:
        """The current window against the mean of the windows before it;
        ``None`` before two windows, or where the current window or all
        windows before it do not know the key."""
        rates = [point.bits_per_second for point in self.series(kind, name)]
        if len(rates) < 2:  # noqa: PLR2004 -- now and before
            return None
        current = rates[-1]
        before = [rate for rate in rates[:-1] if rate is not None]
        if current is None or not before:
            return None
        mean = sum(before) / len(before)
        return FlowChange(current, mean, current / mean if mean else None)

    def top(
        self, count: int, *, kind: HistoryKind = "host", by: Literal["current", "peak"] = "current"
    ) -> tuple[HistoryRank, ...]:
        """The ``count`` names of ``kind`` with the highest rate (bits per
        second): in the current window (``by="current"``), or at their
        highest over the kept windows (``by="peak"``). Highest first,
        ties by name as text."""
        _check(kind)
        if by not in ("current", "peak"):
            raise ValueError('by must be "current" or "peak"')
        count = max(operator.index(count), 0)
        windows = list(self._windows)
        if by == "current":
            windows = windows[-1:]
        best: dict[str | int | None, float] = {}
        for window in windows:
            seconds = window.end - window.start
            if seconds <= 0:
                continue
            for name, (octets, _flows) in _table(window, kind).items():
                if octets is None:
                    continue
                rate = octets * 8 / seconds
                if rate > best.get(name, -1.0):
                    best[name] = rate
        ranked = sorted(best.items(), key=lambda item: (-item[1], str(item[0])))
        return tuple(HistoryRank(name, rate) for name, rate in ranked[:count])


def _table(window: _Window, kind: str) -> dict[str | int | None, tuple[int | None, int]]:
    if kind == "total":
        return {None: window.total}
    if kind == "host":
        return window.hosts
    if kind == "network":
        return window.networks
    return window.protocols


def _check(kind: object) -> None:
    if kind not in _KINDS:
        raise ValueError(f"kind must be one of {', '.join(_KINDS)}, not {kind!r}")


def _lookup(window: _Window, kind: str, name: str | int | None) -> tuple[int | None, int | None]:
    found = _table(window, kind).get(None if kind == "total" else name)
    if found is not None:
        return found
    if kind == "host" and not window.hosts_complete:
        # Only the largest hosts were kept: one not among them is unknown.
        return None, None
    if kind == "network" and not window.networks_known:
        return None, None
    return 0, 0
