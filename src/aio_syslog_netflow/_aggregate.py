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

Named networks (``networks={"192.0.2.0/25": "IoT", ...}``) are summed per
name and per pair of names as the flows come in, so folding never
touches them. ``ipv6_prefix`` counts IPv6 addresses by their prefix, so a
device that changes its temporary addresses stays one host.
``interfaces=True`` sums the traffic per exporter interface, and a
summary carries what the window's batches reported lost.
``fan_out=True`` counts, per local host, how many different addresses
and destination ports it sent to: exactly up to 16, estimated after, in
bounded memory.
"""

from __future__ import annotations

import operator
import socket
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final, Protocol

from ._allowlist import Allowlist, _normalise_network
from ._batch import FlowBatch
from ._clockstep import window_span
from ._distinct import Distinct
from ._frozen import reduce_frozen
from ._names import protocol_name
from ._netflow.ipfix import rate_missing
from ._netflow.record import FlowRecord
from ._netflow.v5 import VERSION as V5
from .errors import ConfigError

#: Bounds of ``max_pairs`` and ``max_hosts``.
MIN_ENTRIES = 16
#: A full table is sorted to fold its smallest entries, and a summary
#: builds an object per entry: at 16,384 pairs and hosts, about 6 ms and
#: 55 ms on a desktop core (four times that on a Raspberry Pi 4); use
#: :meth:`FlowAggregator.detach` to build large summaries off the loop.
MAX_ENTRIES = 16_384
#: Share of the entries folded into ``other`` when a table is full.
FOLD_SHARE = 0.1
#: First 12 bytes of an IPv4-mapped IPv6 address (::ffff:a.b.c.d).
_MAPPED = bytes(10) + b"\xff\xff"
#: Most prefixes in ``networks``, most distinct names, longest name.
MAX_NETWORKS = 1024
MAX_NAMES = 64
MAX_NAME = 64
#: Bounds of ``ipv6_prefix``.
MIN_IPV6_PREFIX = 16
MAX_IPV6_PREFIX = 127
#: Most interfaces (exporter, index) summed per window.
MAX_INTERFACES = 1024
_NOTHING: Final[Mapping[str, int]] = MappingProxyType({})
#: ICMP and ICMPv6: exporters put type and code where the port goes.
_NO_PORTS: Final = frozenset({1, 58})
#: Addresses remembered with their IPv6 prefix, for the aggregator's
#: whole life (not per window), before the memo starts again (it only
#: saves work).
_GROUP_MEMO = 65_536

#: (source local, destination local) -> outbound, inbound, internal, external.
_WAY = {(True, False): 0, (False, True): 1, (True, True): 2, (False, False): 3}

# Per entry: [bytes, packets, flows], or for hosts
# [bytes_out, packets_out, flows_out, bytes_in, packets_in, flows_in, local, name]
# with local True, False or (without local networks) None, and name the
# host's named network or None; with fan_out, a local host that sent
# flows has two more: Distinct peers and Distinct (protocol, port).
_Pair = tuple[str, str, int | None, int | None]


@dataclass(frozen=True, slots=True)
class FlowTotals:
    """Bytes, packets and flows, summed."""

    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class ProtocolTotals:
    """The traffic over one IP ``protocol`` (None: the record had none) in a window."""

    protocol: int | None
    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen

    @property
    def name(self) -> str | None:
        """IANA's keyword for the protocol, such as ``"TCP"``, or None."""
        return protocol_name(self.protocol)


@dataclass(frozen=True, slots=True)
class PortTotals:
    """The traffic to one destination ``port`` over ``protocol`` in a window."""

    protocol: int | None
    port: int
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
    #: The name of the most specific of ``networks`` the address is in;
    #: ``None`` in none of them, or without ``networks``.
    network: str | None = None
    #: With ``fan_out=True``, for a local address: how many different
    #: addresses it sent flows to, and how many different (protocol,
    #: destination port); ``None`` otherwise. Exact up to 16, estimated
    #: above (about 6.5 % off typically, up to 13 % in 95 % of cases), as
    #: ``fan_out_estimated`` says; of sampled flows, only those sampled. With
    #: ``ipv6_prefix``, IPv6 peers count by their prefix; a host folded
    #: into ``other_hosts`` starts counting again if it comes back.
    peer_count: int | None = None
    port_count: int | None = None
    fan_out_estimated: bool = False

    __reduce__ = reduce_frozen

    @property
    def bytes(self) -> int:
        """Bytes in both directions."""
        return self.bytes_out + self.bytes_in


@dataclass(frozen=True, slots=True)
class PeerTotals:
    """What one host sent to one address in a window."""

    address: str
    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class NetworkTotals:
    """One named network's traffic in a window: ``out`` from its
    addresses, ``in`` to them. ``name`` is ``None`` for addresses in none
    of the named networks."""

    name: str | None
    bytes_out: int
    packets_out: int
    flows_out: int
    bytes_in: int
    packets_in: int
    flows_in: int

    __reduce__ = reduce_frozen

    @property
    def bytes(self) -> int:
        """Bytes in both directions."""
        return self.bytes_out + self.bytes_in


@dataclass(frozen=True, slots=True)
class NetworkPairTotals:
    """The traffic from named network ``src`` to ``dst`` in a window
    (``None``: in none of them)."""

    src: str | None
    dst: str | None
    bytes: int
    packets: int
    flows: int

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class Directions:
    """Addressed flows split by whether their ends are local."""

    outbound: FlowTotals
    inbound: FlowTotals
    internal: FlowTotals
    external: FlowTotals

    __reduce__ = reduce_frozen


@dataclass(frozen=True, slots=True)
class InterfaceTotals:
    """One interface of one exporter in a window, by its SNMP index:
    ``in`` the flows that entered the exporter there (``input_if``),
    ``out`` those that left it there (``output_if``)."""

    exporter: str
    index: int
    bytes_in: int
    packets_in: int
    flows_in: int
    bytes_out: int
    packets_out: int
    flows_out: int

    __reduce__ = reduce_frozen

    @property
    def bytes(self) -> int:
        """Bytes in both directions."""
        return self.bytes_in + self.bytes_out


class HasBytes(Protocol):
    """Any of the totals: what :meth:`FlowSummary.bits_per_second` reads."""

    @property
    def bytes(self) -> int: ...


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

    With ``networks``, ``networks`` sums the addressed flows per named
    network and ``network_pairs`` per pair of names, both sorted by
    bytes and never folded: the ``out`` sides of ``networks`` and the
    sum of ``network_pairs`` each equal ``total`` less ``unaddressed``.
    Both are empty without ``networks``.

    With ``interfaces=True``, ``interfaces`` sums every flow (addressed
    or not) per exporter interface, on the ``in`` side of its
    ``input_if`` and the ``out`` side of its ``output_if``; a flow
    without an index is not counted there. Past 1024 interfaces, new
    interfaces count in ``other_interfaces``, once per end.

    ``losses``, ``missing``, ``missing_exports``, ``recovered``,
    ``recovered_exports`` and ``undecoded`` sum what the :class:`FlowBatch` objects added
    in the window reported (see there); ``incomplete`` says whether
    anything was lost, so a view can mark the window.

    ``protocols`` sums every flow (addressed or not) per IP protocol, so
    its sum equals ``total``; folding never touches it. With
    ``by_port=True``, ``ports`` sums the addressed flows with a
    destination port per (protocol, port), and ``other_ports`` what of
    them was folded away with their pairs; without, both are empty. ICMP
    and ICMPv6 are left out of both: exporters put type and code in the
    port field. Both
    tuples are sorted by bytes.

    :meth:`bits_per_second` turns any of these totals into an average rate
    over the window.

    ``totals_skipped`` counts flows left out because their exporter sent
    running totals (:attr:`FlowRecord.totals`): added up, every update of
    a long flow would count its bytes again.

    ``without_counts`` counts the flows whose record had no byte count or no
    packet count (``None``). They are in the sums as flows, and what they
    lack as 0, so with any of them the bytes or packets are a lower bound.
    ``incomplete`` stays as it is: nothing was lost, the exporter does not
    send it.

    ``without_rate`` counts the flows that name a sampler whose rate is not
    known, as after a restart until the exporter's next options record. They
    are in the sums unscaled, so with any of them the bytes and packets are
    a lower bound too, possibly far too low. An exporter that samples and
    does not say so in the flow cannot be noticed.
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
    networks: tuple[NetworkTotals, ...] = ()
    network_pairs: tuple[NetworkPairTotals, ...] = ()
    interfaces: tuple[InterfaceTotals, ...] = ()
    other_interfaces: FlowTotals = FlowTotals(0, 0, 0)
    losses: Mapping[str, int] = _NOTHING
    missing: Mapping[str, int] = _NOTHING
    missing_exports: Mapping[str, int] = _NOTHING
    recovered: Mapping[str, int] = _NOTHING
    recovered_exports: Mapping[str, int] = _NOTHING
    totals_skipped: int = 0
    protocols: tuple[ProtocolTotals, ...] = ()
    ports: tuple[PortTotals, ...] = ()
    other_ports: FlowTotals = FlowTotals(0, 0, 0)
    undecoded: Mapping[str, int] = _NOTHING
    without_counts: int = 0
    without_rate: int = 0
    # Built on the first top_peers(): source -> {destination: sums}.
    _peers_by_source: dict[str, dict[str, list[int]]] | None = field(
        default=None, init=False, compare=False, repr=False
    )

    # Comparable, but not hashable: the mappings inside are not.
    __hash__ = None  # type: ignore[assignment]
    __reduce__ = reduce_frozen

    @property
    def incomplete(self) -> bool:
        """Whether the batches of the window reported anything lost that
        did not come after all (``missing`` less ``recovered``), or that
        came and could not be read (``undecoded``)."""
        if self.undecoded or any(value > 0 for value in self.losses.values()):
            return True
        return any(
            value > recovered.get(exporter, 0)
            for missing, recovered in (
                (self.missing, self.recovered),
                (self.missing_exports, self.recovered_exports),
            )
            for exporter, value in missing.items()
        )

    @property
    def seconds(self) -> float:
        """How long the window ran."""
        return self.end - self.start

    def bits_per_second(self, totals: HasBytes | None = None) -> float | None:
        """The average rate of ``totals`` (any of this summary's totals,
        ``total`` if None) over the window, in bits per second; None for a
        window of no length."""
        seconds = self.end - self.start
        if seconds <= 0:
            return None
        return (self.total if totals is None else totals).bytes * 8 / seconds

    def top_pairs(self, count: int) -> tuple[PairTotals, ...]:
        """The ``count`` pairs with the most bytes."""
        return self.pairs[: max(operator.index(count), 0)]

    def top_hosts(self, count: int) -> tuple[HostTotals, ...]:
        """The ``count`` addresses with the most bytes, in and out."""
        return self.hosts[: max(operator.index(count), 0)]

    def top_peers(self, host: str, count: int) -> tuple[PeerTotals, ...]:
        """The ``count`` addresses ``host`` sent the most bytes to, summed
        over protocols and ports from the pairs kept (what was folded
        into ``other_pairs`` is not there). ``host`` as the summary names
        it (with ``ipv6_prefix``, the prefix)."""
        count = max(operator.index(count), 0)
        index = self._peers_by_source
        if index is None:
            # Once per summary: asking for every host is then one pass.
            index = {}
            for pair in self.pairs:
                peers = index.setdefault(pair.src, {})
                entry = peers.get(pair.dst)
                if entry is None:
                    peers[pair.dst] = [pair.bytes, pair.packets, pair.flows]
                else:
                    entry[0] += pair.bytes
                    entry[1] += pair.packets
                    entry[2] += pair.flows
            object.__setattr__(self, "_peers_by_source", index)
        peers = index.get(host, {})
        ranked = sorted(peers.items(), key=lambda item: (-item[1][0], -item[1][2], item[0]))
        return tuple(PeerTotals(address, *values) for address, values in ranked[:count])


def _packed(address: str) -> bytes | None:
    """An address as text, packed: 4 bytes for IPv4 (also IPv4-mapped
    IPv6), 16 for IPv6, without a scope (``fe80::1%eth0``) or a prefix
    length (``2001:db8::/64``, from ``ipv6_prefix``); ``None`` for
    anything else."""
    try:
        return socket.inet_pton(socket.AF_INET, address)
    except OSError:
        pass
    try:
        packed = socket.inet_pton(socket.AF_INET6, address.partition("%")[0].partition("/")[0])
    except OSError:
        return None
    return packed[12:] if packed[:12] == _MAPPED else packed


def _mask(bits: int, prefixlen: int) -> int:
    return ((1 << bits) - 1) ^ ((1 << (bits - prefixlen)) - 1)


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
            table = self._v4 if bits == 32 else self._v6  # noqa: PLR2004 -- IPv4 width
            table.append((int(network.network_address), _mask(bits, network.prefixlen)))

    def __call__(self, address: str) -> bool:
        packed = _packed(address)
        if packed is None:
            return False
        value = int.from_bytes(packed)
        table = self._v4 if len(packed) == 4 else self._v6  # noqa: PLR2004 -- IPv4 width
        return any(value & mask == network for network, mask in table)


def _refuse_narrower(field: str, entries: Iterable[str] | None, prefix: int) -> None:
    """Raise ConfigError for an IPv6 network in ``entries`` narrower than ``prefix``."""
    for entry in entries or ():
        network = _normalise_network(entry, field, limit_width=False)
        if network.version == 6 and network.prefixlen > prefix:  # noqa: PLR2004 -- the version
            raise ConfigError(
                field,
                f"{entry!r} is narrower than ipv6_prefix /{prefix}: its addresses are "
                "counted as their prefix, which it cannot match",
            )


class _NamedNetworks:
    """The name of the most specific named network an address is in:
    the prefixes are kept longest first, so the first match wins."""

    __slots__ = ("_v4", "_v6")

    def __init__(self, networks: Mapping[str, str]) -> None:
        if not isinstance(networks, Mapping):
            raise ConfigError("networks", "expected a mapping of network to name")
        if not 0 < len(networks) <= MAX_NETWORKS:
            raise ConfigError("networks", f"name 1 to {MAX_NETWORKS} networks")
        named: dict[Any, str] = {}
        for entry, name in networks.items():
            network = _normalise_network(entry, "networks", limit_width=False)
            if not isinstance(name, str) or not 0 < len(name.strip()) <= MAX_NAME:
                raise ConfigError(
                    "networks", f"the name of {entry!r} must be 1 to {MAX_NAME} characters"
                )
            name = name.strip()
            if named.setdefault(network, name) != name:
                raise ConfigError("networks", f"{entry!r} has two names")
        if len(set(named.values())) > MAX_NAMES:
            raise ConfigError("networks", f"use at most {MAX_NAMES} different names")
        self._v4: list[tuple[int, int, str]] = []
        self._v6: list[tuple[int, int, str]] = []
        for network, name in sorted(named.items(), key=lambda item: -item[0].prefixlen):
            bits = 32 if network.version == 4 else 128  # noqa: PLR2004 -- the version
            table = self._v4 if bits == 32 else self._v6  # noqa: PLR2004 -- IPv4 width
            table.append((int(network.network_address), _mask(bits, network.prefixlen), name))

    def __call__(self, address: str) -> str | None:
        packed = _packed(address)
        if packed is None:
            return None
        value = int.from_bytes(packed)
        table = self._v4 if len(packed) == 4 else self._v6  # noqa: PLR2004 -- IPv4 width
        for network, mask, name in table:
            if value & mask == network:
                return name
        return None


class _Ipv6Prefix:
    """An IPv6 address as its prefix (``2001:db8:1:2::/64``); any other
    text unchanged. Remembered per address, since a host repeats."""

    __slots__ = ("_memo", "_mask", "_suffix")

    def __init__(self, prefixlen: int) -> None:
        self._mask = _mask(128, prefixlen)
        self._suffix = f"/{prefixlen}"
        self._memo: dict[str, str] = {}

    def __call__(self, address: str) -> str:
        if ":" not in address:
            return address
        grouped = self._memo.get(address)
        if grouped is not None:
            return grouped
        try:
            packed = socket.inet_pton(socket.AF_INET6, address.partition("%")[0])
        except OSError:
            grouped = address
        else:
            if packed[:12] == _MAPPED:
                grouped = address
            else:
                value = int.from_bytes(packed) & self._mask
                grouped = socket.inet_ntop(socket.AF_INET6, value.to_bytes(16)) + self._suffix
        if len(self._memo) >= _GROUP_MEMO:
            self._memo.clear()
        self._memo[address] = grouped
        return grouped


class FlowAggregator:
    """Sums flow records per (source, destination, protocol) and per
    address, within ``max_pairs`` and ``max_hosts`` entries.

    ``by_port`` adds the destination port to a pair's key: finer, but
    many more pairs. Sampled flows (``sampling_rate`` above 1) count
    with their bytes and packets multiplied by the rate, as estimates of
    the traffic they stand for.

    ``networks`` names networks (``{"192.0.2.0/25": "IoT"}``, up to
    1,024 prefixes and 64 names; the most specific prefix wins) for the
    per-network sums of the summary. ``ipv6_prefix`` (16 to 127, 64 for
    a home network) counts every IPv6 address as its prefix, in pairs,
    hosts and all lookups; IPv4 and IPv4-mapped addresses stay as they
    are. ``interfaces`` sums the flows per exporter interface.

    Not thread-safe; use it in the event loop, where callbacks run.
    """

    def __init__(
        self,
        *,
        max_pairs: int = 4096,
        max_hosts: int = 1024,
        by_port: bool = False,
        local_networks: Iterable[str] | None = None,
        networks: Mapping[str, str] | None = None,
        ipv6_prefix: int | None = None,
        interfaces: bool = False,
        fan_out: bool = False,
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
        if not isinstance(interfaces, bool):
            raise ConfigError("interfaces", f"{interfaces!r} is not True or False")
        self._with_interfaces = interfaces
        if not isinstance(fan_out, bool):
            raise ConfigError("fan_out", f"{fan_out!r} is not True or False")
        if fan_out and local_networks is None:
            raise ConfigError("fan_out", "needs local_networks, the hosts it counts for")
        self._fan_out = fan_out
        if ipv6_prefix is not None and (
            isinstance(ipv6_prefix, bool)
            or not isinstance(ipv6_prefix, int)
            or not MIN_IPV6_PREFIX <= ipv6_prefix <= MAX_IPV6_PREFIX
        ):
            raise ConfigError(
                "ipv6_prefix",
                f"{ipv6_prefix!r} is not between {MIN_IPV6_PREFIX} and {MAX_IPV6_PREFIX}",
            )
        self._ipv6_prefix = ipv6_prefix
        if isinstance(local_networks, str | bytes):
            # Allowlist's message, before _refuse_narrower reads it letter by letter.
            raise ConfigError("local_networks", "is a single string, not a list of networks")
        if local_networks is not None:
            local_networks = tuple(local_networks)  # read twice below
        self._names = None if networks is None else _NamedNetworks(networks)
        if ipv6_prefix is not None:
            # Lookups see an IPv6 address as its prefix: a network inside
            # one prefix could never match, and its flows would vanish
            # into the surrounding network silently.
            for field, entries in (("networks", networks), ("local_networks", local_networks)):
                _refuse_narrower(field, entries, ipv6_prefix)
        self._group = None if ipv6_prefix is None else _Ipv6Prefix(ipv6_prefix)
        self._max_pairs = max_pairs
        self._max_hosts = max_hosts
        self._port_keys = by_port
        self._local = (
            None
            if local_networks is None
            else _LocalNetworks(
                Allowlist(local_networks, field="local_networks", limit_width=False)
            )
        )
        # The window's length is measured on a clock that NTP does not set:
        # a step of the wall clock would make it nil or hours long. A clock
        # given for tests measures both.
        self._elapsed = time.monotonic if clock is time.time else clock
        self._wall = clock
        self._reset(clock())

    # The settings are read-only: changing one mid-window would mix keys
    # of two kinds, or lift a bound. Build a new aggregator instead.

    @property
    def max_pairs(self) -> int:
        return self._max_pairs

    @property
    def max_hosts(self) -> int:
        return self._max_hosts

    @property
    def by_port(self) -> bool:
        return self._port_keys

    @property
    def ipv6_prefix(self) -> int | None:
        return self._ipv6_prefix

    @property
    def interfaces(self) -> bool:
        return self._with_interfaces

    @property
    def fan_out(self) -> bool:
        return self._fan_out

    def _reset(self, start: float) -> None:
        self._start = start
        self._started = self._elapsed()
        self._pairs: dict[_Pair, list[int]] = {}
        self._hosts: dict[str, list[Any]] = {}
        self._total = [0, 0, 0]
        self._other_pairs = [0, 0, 0]
        self._other_hosts = [0, 0, 0]
        self._unaddressed = [0, 0, 0]
        self._totals_skipped = 0
        self._without_counts = 0
        self._without_rate = 0
        # outbound, inbound, internal, external: [bytes, packets, flows]
        self._directions = [[0, 0, 0] for _ in range(4)]
        # name -> [bytes_out, packets_out, flows_out, bytes_in, packets_in, flows_in]
        self._networks: dict[str | None, list[int]] = {}
        # (source name, destination name) -> [bytes, packets, flows]
        self._network_pairs: dict[tuple[str | None, str | None], list[int]] = {}
        # (exporter, index) -> [bytes_in, packets_in, flows_in, bytes_out, ...]
        self._interfaces: dict[tuple[str, int], list[int]] = {}
        self._other_interfaces = [0, 0, 0]
        # Per protocol, what left the pairs (folded or unaddressed):
        # [bytes, packets, flows]. The pairs hold the rest.
        self._protocols_aside: dict[int | None, list[int]] = {}
        # With by_port: folded pairs that had a destination port.
        self._other_ports = [0, 0, 0]
        # losses, missing, missing_exports, recovered, recovered_exports,
        # undecoded
        self._reported: tuple[dict[str, int], ...] = ({}, {}, {}, {}, {}, {})

    def add(self, flows: FlowBatch | Iterable[FlowRecord]) -> None:
        """Add the flows of a batch (or any flow records)."""
        if isinstance(flows, FlowBatch):
            records: Iterable[FlowRecord] = flows.flows
            for sums, counts in zip(
                self._reported,
                (
                    flows.losses,
                    flows.missing,
                    flows.missing_exports,
                    flows.recovered,
                    flows.recovered_exports,
                    flows.undecoded,
                ),
                strict=True,
            ):
                for reported, value in counts.items():
                    sums[reported] = sums.get(reported, 0) + value
        else:
            records = flows
        pairs = self._pairs
        hosts = self._hosts
        total = self._total
        by_port = self._port_keys
        max_pairs = self._max_pairs
        max_hosts = self._max_hosts
        local = self._local
        directions = self._directions
        names = self._names
        group = self._group
        networks = self._networks
        network_pairs = self._network_pairs
        interfaces = self._interfaces if self._with_interfaces else None
        fan_out = self._fan_out
        added_bytes = added_packets = added_flows = 0
        try:
            for flow in records:
                if flow.totals:
                    self._totals_skipped += 1
                    continue
                octets = flow.bytes or 0
                packets = flow.packets or 0
                rate = flow.sampling_rate
                if rate is not None and rate > 1:
                    octets *= rate
                    packets *= rate
                if interfaces is not None:
                    self._count_interfaces(interfaces, flow, octets, packets)
                src = flow.src
                dst = flow.dst
                # Counted in total only once the flow is in: a failure
                # half way through a batch keeps the sums matching.
                if src is None or dst is None:
                    unaddressed = self._unaddressed
                    unaddressed[0] += octets
                    unaddressed[1] += packets
                    unaddressed[2] += 1
                    _add(self._protocols_aside, flow.protocol, octets, packets)
                else:
                    if group is not None:
                        src = group(src)
                        dst = group(dst)
                    key = (src, dst, flow.protocol, flow.dst_port if by_port else None)
                    entry = pairs.get(key)
                    if entry is not None:
                        entry[0] += octets
                        entry[1] += packets
                        entry[2] += 1
                    else:
                        if len(pairs) >= max_pairs:
                            self._fold_pairs()
                        pairs[key] = [octets, packets, 1]
                    out = hosts.get(src)
                    if out is None:
                        if len(hosts) >= max_hosts:
                            _fold(hosts, self._other_hosts, hosts=True)
                        out = hosts[src] = [
                            0, 0, 0, 0, 0, 0,
                            local and local(src),
                            names and names(src),
                        ]  # fmt: skip
                    out[0] += octets
                    out[1] += packets
                    out[2] += 1
                    if fan_out and out[6]:
                        if len(out) == 8:  # noqa: PLR2004 -- the entry without counters
                            out.append(Distinct())
                            out.append(Distinct())
                        out[8].add(dst)
                        port = flow.dst_port
                        protocol = flow.protocol
                        if port is not None and protocol not in _NO_PORTS:
                            out[9].add((protocol, port))
                    into = hosts.get(dst)
                    if into is None:
                        if len(hosts) >= max_hosts:
                            _fold(hosts, self._other_hosts, hosts=True)
                        into = hosts[dst] = [
                            0, 0, 0, 0, 0, 0,
                            local and local(dst),
                            names and names(dst),
                        ]  # fmt: skip
                    into[3] += octets
                    into[4] += packets
                    into[5] += 1
                    if local is not None:
                        way = directions[_WAY[out[6], into[6]]]
                        way[0] += octets
                        way[1] += packets
                        way[2] += 1
                    if names is not None:
                        # Inline: a method call per flow would cost more than the sums.
                        net_out = networks.get(out[7])
                        if net_out is None:
                            net_out = networks[out[7]] = [0, 0, 0, 0, 0, 0]
                        net_out[0] += octets
                        net_out[1] += packets
                        net_out[2] += 1
                        net_in = networks.get(into[7])
                        if net_in is None:
                            net_in = networks[into[7]] = [0, 0, 0, 0, 0, 0]
                        net_in[3] += octets
                        net_in[4] += packets
                        net_in[5] += 1
                        names_key = (out[7], into[7])
                        net_pair = network_pairs.get(names_key)
                        if net_pair is None:
                            net_pair = network_pairs[names_key] = [0, 0, 0]
                        net_pair[0] += octets
                        net_pair[1] += packets
                        net_pair[2] += 1
                added_bytes += octets
                added_packets += packets
                added_flows += 1
                if flow.bytes is None or flow.packets is None:
                    self._without_counts += 1
                # A version 5 record cannot name a sampler.
                if rate is None and flow.version != V5 and rate_missing(flow):
                    self._without_rate += 1
        finally:
            total[0] += added_bytes
            total[1] += added_packets
            total[2] += added_flows

    def _fold_pairs(self) -> None:
        """Fold the smallest pairs away, keeping their protocol (and, by
        port, their port's share in ``other_ports``)."""
        aside = self._protocols_aside
        other_ports = self._other_ports if self._port_keys else None
        for (_src, _dst, protocol, port), values in _fold(self._pairs, self._other_pairs):
            _add(aside, protocol, values[0], values[1], values[2])
            if other_ports is not None and port is not None and protocol not in _NO_PORTS:
                other_ports[0] += values[0]
                other_ports[1] += values[1]
                other_ports[2] += values[2]

    def _count_interfaces(
        self,
        interfaces: dict[tuple[str, int], list[int]],
        flow: FlowRecord,
        octets: int,
        packets: int,
    ) -> None:
        for index, side in ((flow.input_if, 0), (flow.output_if, 3)):
            if index is None:
                continue
            key = (flow.exporter, index)
            entry = interfaces.get(key)
            if entry is None:
                if len(interfaces) >= MAX_INTERFACES:
                    other = self._other_interfaces
                    other[0] += octets
                    other[1] += packets
                    other[2] += 1
                    continue
                entry = interfaces[key] = [0, 0, 0, 0, 0, 0]
            entry[side] += octets
            entry[side + 1] += packets
            entry[side + 2] += 1

    def _span(self) -> tuple[float, float]:
        return window_span(self._start, self._elapsed() - self._started, self._wall)

    def summary(self) -> FlowSummary:
        """The window so far, without closing it."""
        return self._summary(*self._span())

    def rotate(self) -> FlowSummary:
        """Close the window: its summary, and a new empty window begins."""
        return self.detach().summary()

    def detach(self) -> FlowWindow:
        """Close the window and hand it over unbuilt; a new empty window
        begins. Detaching costs nothing however full the tables are, and
        nothing here touches the detached window again, so its
        :meth:`FlowWindow.summary` may run in an executor thread
        (``await hass.async_add_executor_job(window.summary)``)."""
        start, end = self._span()
        window = object.__new__(FlowAggregator)
        window.__dict__.update(self.__dict__)
        window._start = start
        self._reset(end)
        return FlowWindow(window, end, _token=_WINDOW)

    def _by_protocol(self) -> tuple[ProtocolTotals, ...]:
        sums: dict[int | None, list[int]] = {
            protocol: list(values) for protocol, values in self._protocols_aside.items()
        }
        for (_src, _dst, protocol, _port), values in self._pairs.items():
            _add(sums, protocol, values[0], values[1], values[2])
        return _sorted_totals(
            ProtocolTotals(protocol, *values) for protocol, values in sums.items()
        )

    def _by_port(self) -> tuple[PortTotals, ...]:
        if not self._port_keys:
            return ()
        sums: dict[tuple[int | None, int], list[int]] = {}
        for (_src, _dst, protocol, port), values in self._pairs.items():
            if port is None or protocol in _NO_PORTS:
                continue
            entry = sums.get((protocol, port))
            if entry is None:
                sums[(protocol, port)] = list(values)
            else:
                entry[0] += values[0]
                entry[1] += values[1]
                entry[2] += values[2]
        return _sorted_totals(
            PortTotals(protocol, port, *values) for (protocol, port), values in sums.items()
        )

    def _summary(self, start: float, end: float) -> FlowSummary:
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
                    values[7],
                    *self._fan_out_of(values),
                )
                for address, values in self._hosts.items()
            ),
            key=lambda host: (-host.bytes, -(host.flows_out + host.flows_in)),
        )
        return FlowSummary(
            start=start,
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
            networks=tuple(
                sorted(
                    (NetworkTotals(name, *values) for name, values in self._networks.items()),
                    key=lambda network: (-network.bytes, -(network.flows_out + network.flows_in)),
                )
            ),
            network_pairs=tuple(
                sorted(
                    (
                        NetworkPairTotals(src, dst, *values)
                        for (src, dst), values in self._network_pairs.items()
                    ),
                    key=lambda pair: (-pair.bytes, -pair.flows),
                )
            ),
            interfaces=tuple(
                sorted(
                    (
                        InterfaceTotals(exporter, index, *values)
                        for (exporter, index), values in self._interfaces.items()
                    ),
                    key=lambda interface: (-interface.bytes, interface.exporter, interface.index),
                )
            ),
            other_interfaces=FlowTotals(*self._other_interfaces),
            losses=MappingProxyType(dict(self._reported[0])),
            missing=MappingProxyType(dict(self._reported[1])),
            missing_exports=MappingProxyType(dict(self._reported[2])),
            recovered=MappingProxyType(dict(self._reported[3])),
            recovered_exports=MappingProxyType(dict(self._reported[4])),
            totals_skipped=self._totals_skipped,
            protocols=self._by_protocol(),
            ports=self._by_port(),
            other_ports=FlowTotals(*self._other_ports),
            undecoded=MappingProxyType(dict(self._reported[5])),
            without_counts=self._without_counts,
            without_rate=self._without_rate,
        )

    def _fan_out_of(self, values: list[Any]) -> tuple[int | None, int | None, bool]:
        if not self._fan_out or not values[6]:
            return None, None, False
        if len(values) == 8:  # noqa: PLR2004 -- a local host that sent nothing
            return 0, 0, False
        peers: Distinct = values[8]
        ports: Distinct = values[9]
        return peers.count(), ports.count(), peers.estimated or ports.estimated


#: Only detach() makes windows; the type is public for annotations.
_WINDOW = object()


class FlowWindow:
    """A closed window from :meth:`FlowAggregator.detach`."""

    __slots__ = ("_aggregator", "_end", "_summary")

    def __init__(self, aggregator: FlowAggregator, end: float, *, _token: object = None) -> None:
        if _token is not _WINDOW:
            raise TypeError("use FlowAggregator.detach(): it copies the live tables")
        self._aggregator = aggregator
        self._end = end
        self._summary: FlowSummary | None = None

    def summary(self) -> FlowSummary:
        """The window's summary, built once."""
        if self._summary is None:
            self._summary = self._aggregator._summary(  # noqa: SLF001
                self._aggregator._start,  # noqa: SLF001
                self._end,
            )
        return self._summary


def _add(
    table: dict[int | None, list[int]], key: int | None, octets: int, packets: int, flows: int = 1
) -> None:
    entry = table.get(key)
    if entry is None:
        table[key] = [octets, packets, flows]
    else:
        entry[0] += octets
        entry[1] += packets
        entry[2] += flows


def _sorted_totals[T: (ProtocolTotals, PortTotals)](entries: Iterable[T]) -> tuple[T, ...]:
    return tuple(sorted(entries, key=lambda entry: (-entry.bytes, -entry.flows)))


def _fold[K](
    table: dict[K, list[Any]], other: list[int], *, hosts: bool = False
) -> list[tuple[K, list[Any]]]:
    """Fold the smallest FOLD_SHARE of ``table`` (at least one entry) into
    ``other``, by bytes, and return what was folded. A host's traffic
    counts in both directions, as it did for the host."""
    count = max(1, int(len(table) * FOLD_SHARE))
    if hosts:
        ranked = sorted(table, key=lambda key: table[key][0] + table[key][3])
    else:
        ranked = sorted(table, key=lambda key: table[key][0])
    folded = []
    for key in ranked[:count]:
        values = table.pop(key)
        folded.append((key, values))
        if hosts:
            other[0] += values[0] + values[3]
            other[1] += values[1] + values[4]
            other[2] += values[2] + values[5]
        else:
            other[0] += values[0]
            other[1] += values[1]
            other[2] += values[2]
    return folded
