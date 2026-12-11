"""Who talks to whom, and how much: flow records summed per window.

A :class:`FlowAggregator` sits in a NetFlow subscription's callback and
only adds; the consumer calls :meth:`FlowAggregator.rotate` on its own
schedule (a Home Assistant coordinator update, say) and gets a
:class:`FlowSummary` of the window since the last call.

Memory is bounded. With more pairs (or hosts) than allowed, the smallest
tenth by bytes is folded into ``other`` in one go, so a sum over the
summary still equals what went in, the largest talkers stay exact, and
the cost stays amortised constant per flow. A pair that comes back after
it was folded starts again from zero; its earlier traffic stays in
``other``.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ._allowlist import Allowlist
from ._batch import FlowBatch
from ._frozen import reduce_frozen
from ._netflow.record import FlowRecord
from .errors import ConfigError

#: Bounds of ``max_pairs`` and ``max_hosts``.
MIN_ENTRIES = 16
MAX_ENTRIES = 100_000
#: Share of the entries folded into ``other`` when a table is full.
FOLD_SHARE = 0.1
#: First 12 bytes of an IPv4-mapped IPv6 address (::ffff:a.b.c.d).
_MAPPED = bytes(10) + b"\xff\xff"

#: (source local, destination local) -> outbound, inbound, internal, external.
_WAY = {(True, False): 0, (False, True): 1, (True, True): 2, (False, False): 3}

# Per entry: [bytes, packets, flows], or for hosts
# [bytes_out, packets_out, flows_out, bytes_in, packets_in, flows_in, local]
# with local True, False or (without local networks) None.
_Pair = tuple[str, str, int | None, int | None]


@dataclass(frozen=True, slots=True)
class FlowTotals:
    """Bytes, packets and flows, summed."""

    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class PairTotals:
    """The traffic from ``src`` to ``dst`` over ``protocol`` (and
    ``dst_port`` when the aggregator counts by port) in a window."""

    src: str
    dst: str
    protocol: int | None
    dst_port: int | None
    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class HostTotals:
    """One address's traffic in a window: ``out`` as source, ``in`` as
    destination."""

    address: str
    bytes_out: int
    packets_out: int
    flows_out: int
    bytes_in: int
    packets_in: int
    flows_in: int
    #: Whether the address is in ``local_networks``; ``None`` without them.
    local: bool | None = None

    __reduce__ = reduce_frozen

    @property
    def bytes(self) -> int:
        """Bytes in both directions."""
        return self.bytes_out + self.bytes_in


@dataclass(frozen=True, slots=True)
class Directions:
    """Addressed flows split by whether their ends are local."""

    outbound: FlowTotals
    inbound: FlowTotals
    internal: FlowTotals
    external: FlowTotals

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class FlowSummary:
    """The flows of one window, from ``start`` to ``end`` (seconds since
    the epoch, when the window opened and closed).

    ``total`` is everything that went in. ``pairs`` and ``hosts`` are
    sorted by bytes, largest first; ``other_pairs`` and ``other_hosts``
    hold what was folded away to stay within the bounds. ``unaddressed``
    counts flows without a source or destination address (only in
    ``total`` and here). ``total`` equals the sum of ``pairs``,
    ``other_pairs`` and ``unaddressed``. A host counts each flow once per
    end, so the bytes of ``hosts`` (in and out) and ``other_hosts``
    together are twice those of ``total`` less ``unaddressed``.

    With ``local_networks``, ``directions`` splits the addressed flows by
    where they run: ``outbound`` (local to elsewhere), ``inbound``,
    ``internal`` (local to local) and ``external`` (neither end local,
    such as traffic routed through). ``None`` without ``local_networks``.
    """

    start: float
    end: float
    total: FlowTotals
    pairs: tuple[PairTotals, ...]
    other_pairs: FlowTotals
    hosts: tuple[HostTotals, ...]
    other_hosts: FlowTotals
    unaddressed: FlowTotals
    directions: Directions | None = None

    __reduce__ = reduce_frozen

    def top_pairs(self, count: int) -> tuple[PairTotals, ...]:
        """The ``count`` pairs with the most bytes."""
        return self.pairs[: max(count, 0)]

    def top_hosts(self, count: int) -> tuple[HostTotals, ...]:
        """The ``count`` addresses with the most bytes, in and out."""
        return self.hosts[: max(count, 0)]


class _LocalNetworks:
    """Whether an address (as text) is in the local networks: integer
    masks instead of ``ipaddress`` objects, a tenth of the cost, since
    every new host is looked up once."""

    __slots__ = ("_v4", "_v6")

    def __init__(self, allowlist: Allowlist) -> None:
        self._v4: list[tuple[int, int]] = []
        self._v6: list[tuple[int, int]] = []
        for network in allowlist.networks():
            bits = 32 if network.version == 4 else 128  # noqa: PLR2004 -- the version
            mask = ((1 << bits) - 1) ^ ((1 << (bits - network.prefixlen)) - 1)
            table = self._v4 if bits == 32 else self._v6  # noqa: PLR2004 -- IPv4 width
            table.append((int(network.network_address), mask))

    def __call__(self, address: str) -> bool:
        try:
            packed = socket.inet_pton(socket.AF_INET, address)
        except OSError:
            # IPv6, or text with a scope (fe80::1%eth0): without the scope.
            try:
                packed = socket.inet_pton(socket.AF_INET6, address.partition("%")[0])
            except OSError:
                return False
            if packed[:12] == _MAPPED:
                packed = packed[12:]
        value = int.from_bytes(packed)
        table = self._v4 if len(packed) == 4 else self._v6  # noqa: PLR2004 -- IPv4 width
        return any(value & mask == network for network, mask in table)


class FlowAggregator:
    """Sums flow records per (source, destination, protocol) and per
    address, within ``max_pairs`` and ``max_hosts`` entries.

    ``by_port`` adds the destination port to a pair's key: finer, but
    many more pairs. Sampled flows (``sampling_rate`` above 1) count
    with their bytes and packets multiplied by the rate, as estimates of
    the traffic they stand for.

    Not thread-safe; use it in the event loop, where callbacks run.
    """

    def __init__(
        self,
        *,
        max_pairs: int = 4096,
        max_hosts: int = 1024,
        by_port: bool = False,
        local_networks: Iterable[str] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        for name, value in (("max_pairs", max_pairs), ("max_hosts", max_hosts)):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not MIN_ENTRIES <= value <= MAX_ENTRIES
            ):
                raise ConfigError(name, f"{value!r} is not between {MIN_ENTRIES} and {MAX_ENTRIES}")
        if not isinstance(by_port, bool):
            raise ConfigError("by_port", f"{by_port!r} is not True or False")
        self.max_pairs = max_pairs
        self.max_hosts = max_hosts
        self.by_port = by_port
        self._local = (
            None
            if local_networks is None
            else _LocalNetworks(
                Allowlist(local_networks, field="local_networks", limit_width=False)
            )
        )
        self._clock = clock
        self._reset(clock())

    def _reset(self, start: float) -> None:
        self._start = start
        self._pairs: dict[_Pair, list[int]] = {}
        self._hosts: dict[str, list[Any]] = {}
        self._total = [0, 0, 0]
        self._other_pairs = [0, 0, 0]
        self._other_hosts = [0, 0, 0]
        self._unaddressed = [0, 0, 0]
        # outbound, inbound, internal, external: [bytes, packets, flows]
        self._directions = [[0, 0, 0] for _ in range(4)]

    def add(self, flows: FlowBatch | Iterable[FlowRecord]) -> None:
        """Add the flows of a batch (or any flow records)."""
        records = flows.flows if isinstance(flows, FlowBatch) else flows
        pairs = self._pairs
        hosts = self._hosts
        total = self._total
        by_port = self.by_port
        max_pairs = self.max_pairs
        max_hosts = self.max_hosts
        local = self._local
        directions = self._directions
        added_bytes = added_packets = added_flows = 0
        try:
            for flow in records:
                octets = flow.bytes or 0
                packets = flow.packets or 0
                rate = flow.sampling_rate
                if rate is not None and rate > 1:
                    octets *= rate
                    packets *= rate
                src = flow.src
                dst = flow.dst
                # Counted in total only once the flow is in: a failure
                # half way through a batch keeps the sums matching.
                if src is None or dst is None:
                    unaddressed = self._unaddressed
                    unaddressed[0] += octets
                    unaddressed[1] += packets
                    unaddressed[2] += 1
                else:
                    key = (src, dst, flow.protocol, flow.dst_port if by_port else None)
                    entry = pairs.get(key)
                    if entry is not None:
                        entry[0] += octets
                        entry[1] += packets
                        entry[2] += 1
                    else:
                        if len(pairs) >= max_pairs:
                            _fold(pairs, self._other_pairs)
                        pairs[key] = [octets, packets, 1]
                    out = hosts.get(src)
                    if out is None:
                        if len(hosts) >= max_hosts:
                            _fold(hosts, self._other_hosts, hosts=True)
                        out = hosts[src] = [0, 0, 0, 0, 0, 0, local and local(src)]
                    out[0] += octets
                    out[1] += packets
                    out[2] += 1
                    into = hosts.get(dst)
                    if into is None:
                        if len(hosts) >= max_hosts:
                            _fold(hosts, self._other_hosts, hosts=True)
                        into = hosts[dst] = [0, 0, 0, 0, 0, 0, local and local(dst)]
                    into[3] += octets
                    into[4] += packets
                    into[5] += 1
                    if local is not None:
                        way = directions[_WAY[out[6], into[6]]]
                        way[0] += octets
                        way[1] += packets
                        way[2] += 1
                added_bytes += octets
                added_packets += packets
                added_flows += 1
        finally:
            total[0] += added_bytes
            total[1] += added_packets
            total[2] += added_flows

    def summary(self) -> FlowSummary:
        """The window so far, without closing it."""
        return self._summary(max(self._clock(), self._start))

    def rotate(self) -> FlowSummary:
        """Close the window: its summary, and a new empty window begins."""
        end = max(self._clock(), self._start)
        summary = self._summary(end)
        self._reset(end)
        return summary

    def _summary(self, end: float) -> FlowSummary:
        pairs = sorted(
            (
                PairTotals(src, dst, protocol, port, *values)
                for (src, dst, protocol, port), values in self._pairs.items()
            ),
            key=lambda pair: (-pair.bytes, -pair.flows),
        )
        hosts = sorted(
            (
                HostTotals(
                    address,
                    values[0],
                    values[1],
                    values[2],
                    values[3],
                    values[4],
                    values[5],
                    values[6],
                )
                for address, values in self._hosts.items()
            ),
            key=lambda host: (-host.bytes, -(host.flows_out + host.flows_in)),
        )
        return FlowSummary(
            start=self._start,
            end=end,
            total=FlowTotals(*self._total),
            pairs=tuple(pairs),
            other_pairs=FlowTotals(*self._other_pairs),
            hosts=tuple(hosts),
            other_hosts=FlowTotals(*self._other_hosts),
            unaddressed=FlowTotals(*self._unaddressed),
            directions=None
            if self._local is None
            else Directions(*(FlowTotals(*values) for values in self._directions)),
        )


def _fold[K](table: dict[K, list[Any]], other: list[int], *, hosts: bool = False) -> None:
    """Fold the smallest FOLD_SHARE of ``table`` (at least one entry) into
    ``other``, by bytes. A host's traffic counts in both directions, as
    it did for the host."""
    count = max(1, int(len(table) * FOLD_SHARE))
    if hosts:
        ranked = sorted(table, key=lambda key: table[key][0] + table[key][3])
    else:
        ranked = sorted(table, key=lambda key: table[key][0])
    for key in ranked[:count]:
        values = table.pop(key)
        if hosts:
            other[0] += values[0] + values[3]
            other[1] += values[1] + values[4]
            other[2] += values[2] + values[5]
        else:
            other[0] += values[0]
            other[1] += values[1]
            other[2] += values[2]
