"""What a consumer asks for: a listener, and its own subscription on it.

Kept apart on purpose. A :class:`ListenerSpec` says how a port is bound
and is shared by every consumer of that port; a :class:`Subscription`
says what one consumer wants from it. Two consumers that agree on the
spec share the listener; two that disagree get a
:class:`~aio_syslog_netflow.errors.ListenerConflictError` instead of
silently changing each other's port.

Both are immutable and can be validated without a running listener, so
a config flow can check user input before anything is bound.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import tzinfo
from enum import StrEnum
from ipaddress import ip_address
from typing import TYPE_CHECKING

from ._allowlist import Allowlist
from ._transport import Transport
from .errors import ConfigError

if TYPE_CHECKING:
    from ._batch import Batch

#: Ports below this need privileges on most systems.
_PRIVILEGED_BELOW = 1024


class Payload(StrEnum):
    """What a listener receives. One payload per port."""

    SYSLOG = "syslog"
    NETFLOW = "netflow"


@dataclass(frozen=True, slots=True)
class ListenerSpec:
    """How a port is bound. Equal specs share one listener.

    ``bind`` is the local address; ``None`` binds every address, IPv6 and
    IPv4 alike where the host has IPv6.
    """

    transport: Transport
    port: int
    payload: Payload = Payload.SYSLOG
    bind: str | None = None

    def __post_init__(self) -> None:
        # Config entries store strings: "udp" is taken for Transport.UDP.
        for name, kind in (("transport", Transport), ("payload", Payload)):
            value = getattr(self, name)
            if isinstance(value, str) and not isinstance(value, kind):
                try:
                    object.__setattr__(self, name, kind(value))
                except ValueError:
                    pass  # validate() names the field
        # "0::1" and "::1" are one address and must share one listener.
        if isinstance(self.bind, str):
            try:
                object.__setattr__(self, "bind", str(ip_address(self.bind)))
            except ValueError:
                pass  # validate() names the field

    def validate(self) -> None:
        """Raise :class:`ConfigError` naming the first invalid field."""
        if not isinstance(self.transport, Transport):
            raise ConfigError("transport", f"{self.transport!r} is not one of udp, tcp")
        if not isinstance(self.payload, Payload):
            raise ConfigError("payload", f"{self.payload!r} is not one of syslog, netflow")
        if self.payload is Payload.NETFLOW:
            raise ConfigError("payload", "NetFlow is not supported yet")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise ConfigError("port", f"{self.port!r} is not a port number")
        if not 1 <= self.port <= 65535:
            raise ConfigError("port", f"{self.port} is not between 1 and 65535")
        if self.bind is not None:
            try:
                ip_address(self.bind)
            except ValueError:
                raise ConfigError("bind", f"{self.bind!r} is not an IP address") from None

    @property
    def privileged(self) -> bool:
        """Whether binding the port usually needs root or a capability."""
        return self.port < _PRIVILEGED_BELOW


@dataclass(frozen=True, slots=True, init=False)
class Subscription:
    """What one consumer wants from a listener.

    ``owner`` names the consumer in conflicts and statistics, e.g. the
    integration's domain. ``sources`` are the addresses and networks it
    accepts; nothing else reaches it, and nothing at all is decoded for a
    sender no subscription accepts.

    ``max_severity`` delivers only messages at least that severe (0 is
    emergency, 7 debug); ``None`` delivers all. A message without PRI has
    no severity and is delivered only if ``include_no_pri`` is set.

    ``timezone`` is the zone RFC 3164 timestamps are read in, which carry
    none of their own; ``None`` means the host's local time.

    ``keep_raw`` keeps the text after PRI, cut to 1 KiB, in each message.
    """

    owner: str
    sources: tuple[str, ...]
    on_batch: Callable[[Batch], object]
    max_severity: int | None = None
    include_no_pri: bool = True
    timezone: tzinfo | None = None
    keep_raw: bool = False

    def __init__(
        self,
        owner: str,
        sources: Iterable[str],
        on_batch: Callable[[Batch], object],
        *,
        max_severity: int | None = None,
        include_no_pri: bool = True,
        timezone: tzinfo | None = None,
        keep_raw: bool = False,
    ) -> None:
        if isinstance(sources, str | bytes):
            raise ConfigError("sources", "expected a list of addresses, not a single string")
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "sources", tuple(sources))
        object.__setattr__(self, "on_batch", on_batch)
        object.__setattr__(self, "max_severity", max_severity)
        object.__setattr__(self, "include_no_pri", include_no_pri)
        object.__setattr__(self, "timezone", timezone)
        object.__setattr__(self, "keep_raw", keep_raw)

    def validate(self) -> Allowlist:
        """Raise :class:`ConfigError` naming the first invalid field.

        Returns the allowlist built from ``sources``.
        """
        if not isinstance(self.owner, str) or not self.owner.strip():
            raise ConfigError("owner", "a non-empty name is required")
        allowlist = Allowlist(self.sources, field="sources")
        if not callable(self.on_batch):
            raise ConfigError("on_batch", "a callable is required")
        if inspect.iscoroutinefunction(self.on_batch) or inspect.iscoroutinefunction(
            getattr(self.on_batch, "__call__", None)  # noqa: B004 -- a class with async __call__
        ):
            raise ConfigError(
                "on_batch",
                "must be a plain function: it runs in the event loop and is never awaited",
            )
        if self.max_severity is not None and (
            isinstance(self.max_severity, bool)
            or not isinstance(self.max_severity, int)
            or not 0 <= self.max_severity <= 7
        ):
            raise ConfigError("max_severity", f"{self.max_severity!r} is not between 0 and 7")
        if self.timezone is not None and not isinstance(self.timezone, tzinfo):
            raise ConfigError("timezone", f"{self.timezone!r} is not a tzinfo")
        return allowlist

    def wants(self, severity: int | None) -> bool:
        """Whether the severity filter lets a message of ``severity`` through."""
        if severity is None:
            return self.include_no_pri
        return self.max_severity is None or severity <= self.max_severity
