"""The registry of listeners: one per event loop, one listener per port.

Every consumer in the process asks the same hub, so a port is bound once
however many integrations and devices use it. The first subscription
binds the port, the last one to close releases it.
"""

from __future__ import annotations

import asyncio
from typing import Any
from weakref import WeakKeyDictionary

from ._allowlist import Allowlist
from ._config import ListenerSpec, Subscription
from ._listener import SyslogListener, _Member
from ._transport import Transport
from .errors import ConfigError, ListenerConflictError

_HUBS: WeakKeyDictionary[asyncio.AbstractEventLoop, Hub] = WeakKeyDictionary()


def get_hub() -> Hub:
    """The hub of the running event loop. Call it from inside the loop."""
    loop = asyncio.get_running_loop()
    hub = _HUBS.get(loop)
    if hub is None:
        hub = _HUBS[loop] = Hub()
    return hub


class Hub:
    """Listeners of one event loop, keyed by transport and port.

    Get it from :func:`get_hub`; a second hub in the same process would
    find its ports taken by the first. It holds no reference to its loop,
    so a loop that ends is released with its hub.
    """

    def __init__(self) -> None:
        self._listeners: dict[tuple[Transport, int], SyslogListener] = {}
        self._locks: dict[tuple[Transport, int], asyncio.Lock] = {}

    def _lock(self, key: tuple[Transport, int]) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        return lock

    async def subscribe(self, spec: ListenerSpec, subscription: Subscription) -> SubscriptionHandle:
        """Receive what ``spec``'s port gets from ``subscription``'s senders.

        Binds the port if no one has yet. Raises :class:`ConfigError` for
        invalid settings, :class:`ListenerConflictError` if the port is
        bound with different settings, and a :class:`BindError` subclass
        if it cannot be bound.
        """
        spec.validate()
        allowlist = subscription.validate()
        key = (spec.transport, spec.port)
        async with self._lock(key):
            listener = self._listeners.get(key)
            if listener is not None and listener.spec != spec:
                raise ListenerConflictError(
                    f"{spec.transport.upper()} port {spec.port} is already used with other "
                    f"settings by {', '.join(listener.owners) or 'another subscription'}",
                    owners=listener.owners,
                )
            if listener is None:
                listener = SyslogListener(spec, loop=asyncio.get_running_loop())
                await listener.start()
                self._listeners[key] = listener
            member = listener.add(subscription, allowlist)
        return SubscriptionHandle(self, listener, member)

    async def _release(self, listener: SyslogListener, member: _Member) -> None:
        key = (listener.spec.transport, listener.spec.port)
        async with self._lock(key):
            listener.remove(member)
            if len(listener) == 0 and self._listeners.get(key) is listener:
                del self._listeners[key]
                await listener.close()

    def listeners(self) -> list[dict[str, Any]]:
        """The bound ports and who uses them, for diagnostics."""
        return [
            {
                "transport": str(listener.spec.transport),
                "port": listener.spec.port,
                "payload": str(listener.spec.payload),
                "owners": list(listener.owners),
            }
            for listener in self._listeners.values()
        ]


class SubscriptionHandle:
    """A live subscription: change it, read its statistics, close it."""

    __slots__ = ("_closed", "_hub", "_listener", "_member")

    def __init__(self, hub: Hub, listener: SyslogListener, member: _Member) -> None:
        self._hub = hub
        self._listener = listener
        self._member = member
        self._closed = False

    @property
    def subscription(self) -> Subscription:
        return self._member.subscription

    @property
    def spec(self) -> ListenerSpec:
        return self._listener.spec

    @property
    def port(self) -> int:
        return self._listener.port

    @property
    def closed(self) -> bool:
        return self._closed

    def update(self, subscription: Subscription) -> None:
        """Replace the settings of this subscription without binding again.

        The owner cannot change. Messages still in the listener's queue are
        routed by the new settings; messages already routed to this
        subscription and waiting for their batch keep the old ones.
        """
        if self._closed:
            raise ConfigError("subscription", "is closed")
        allowlist: Allowlist = subscription.validate()
        if subscription.owner != self._member.subscription.owner:
            raise ConfigError("owner", "cannot change; close and subscribe again")
        self._listener.replace(self._member, subscription, allowlist)

    def stats(self) -> dict[str, dict[str, Any]]:
        """Counters, without addresses: ``"listener"`` for the port, shared
        by every subscription on it, and ``"subscription"`` for this one."""
        return {
            "listener": self._listener.stats(),
            "subscription": self._listener.member_stats(self._member),
        }

    async def close(self, *, flush: bool = True) -> None:
        """Stop receiving. With ``flush``, deliver what is already queued first.

        Closing twice does nothing. The last subscription of a port
        releases it.
        """
        if self._closed:
            return
        self._closed = True
        if flush:
            await self._listener.drain()
        await self._hub._release(self._listener, self._member)
