"""Which senders a consumer accepts.

Checked before anything a sender sent is decoded. A listed host costs a
set lookup, any other address a scan of the listed networks; the
listener remembers the answer per sender, so a sender seen before costs
one dict lookup either way. Addresses are normalised first: a dual-stack socket reports
IPv4 senders as ``::ffff:a.b.c.d``, and a link-local IPv6 sender may carry
a scope (``fe80::1%eth0``). The scope is dropped on both sides: an entry
``fe80::1%eth0`` accepts ``fe80::1`` arriving on any interface, because the
socket reports the interface the packet came in on, not one the sender
chose. IPv4 addresses have no scope, so a ``%`` there is an error.
Consumers should list global or unique local IPv6 addresses, which need
no scope.
"""

from __future__ import annotations

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

from .errors import ConfigError

#: The widest network an entry may name, per IP version. A home or office
#: network is far narrower (an IPv6 site gets a /48 at most); anything
#: wider is a mistake or an open door.
MIN_PREFIX = {4: 8, 6: 48}

type IPAddress = IPv4Address | IPv6Address
type IPNetwork = IPv4Network | IPv6Network


def _without_scope(text: str) -> str:
    """``fe80::1%eth0`` without ``%eth0``; a prefix after the scope stays."""
    if ":" not in text or "%" not in text:
        return text
    address, _, rest = text.partition("%")
    _, slash, prefix = rest.partition("/")
    return f"{address}{slash}{prefix}"


def normalise_address(host: str) -> IPAddress:
    """The address a sender is known by. Raises ``ValueError`` for anything else."""
    address = ip_address(_without_scope(host))
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _normalise_network(entry: object, field: str, *, limit_width: bool = True) -> IPNetwork:
    if not isinstance(entry, str):
        raise ConfigError(field, f"{entry!r} is not a string")
    try:
        network = ip_network(_without_scope(entry.strip()), strict=False)
    except ValueError:
        raise ConfigError(field, f"{entry!r} is not an IP address or network") from None
    if isinstance(network, IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            network = IPv4Network(f"{mapped}/{network.prefixlen - 96}", strict=False)
    shortest = MIN_PREFIX[network.version]
    if limit_width and network.prefixlen < shortest:
        # Not only /0: 0.0.0.0/1 and 128.0.0.0/1 together accept everyone too.
        raise ConfigError(
            field, f"{entry!r} is wider than /{shortest}: list the networks the senders are in"
        )
    return network


class Allowlist:
    """Addresses and networks a consumer accepts. Never empty, never everything."""

    __slots__ = ("_hosts", "_networks", "entries")

    def __init__(
        self, entries: Iterable[str], *, field: str = "sources", limit_width: bool = True
    ) -> None:
        """``limit_width=False`` accepts networks wider than MIN_PREFIX, for
        lists that name networks rather than senders (local networks)."""
        if isinstance(entries, str | bytes):
            raise ConfigError(field, "expected a list of addresses, not a single string")
        self.entries: tuple[str, ...] = tuple(entries)
        if not self.entries:
            raise ConfigError(field, "at least one address or network is required")
        hosts: set[IPAddress] = set()
        networks: list[IPNetwork] = []
        for entry in self.entries:
            network = _normalise_network(entry, field, limit_width=limit_width)
            if network.num_addresses == 1:
                hosts.add(network.network_address)
            elif network not in networks:
                networks.append(network)
        self._hosts = frozenset(hosts)
        self._networks = tuple(networks)

    def __contains__(self, address: object) -> bool:
        if address in self._hosts:
            return True
        if not isinstance(address, IPv4Address | IPv6Address):
            return False
        return any(address in network for network in self._networks)

    def accepts(self, host: str) -> IPAddress | None:
        """The normalised sender if this list accepts it, else ``None``."""
        try:
            address = normalise_address(host)
        except ValueError:
            return None
        return address if address in self else None

    def networks(self) -> tuple[IPNetwork, ...]:
        """Every entry as a network, single addresses as /32 or /128."""
        return tuple(ip_network(host) for host in self._hosts) + self._networks

    @classmethod
    def union(cls, lists: Iterable[Allowlist]) -> Allowlist:
        """One list accepting what any of ``lists`` accepts."""
        entries = [entry for allowlist in lists for entry in allowlist.entries]
        return cls(dict.fromkeys(entries))

    def __repr__(self) -> str:
        return f"Allowlist({list(self.entries)!r})"
