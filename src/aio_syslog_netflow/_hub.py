"""The registry of listeners: one per event loop, one listener per port.

Every consumer in the process asks the same hub, so a port is bound once
however many integrations and devices use it. The first subscription
binds the port, the last one to close releases it.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from weakref import WeakKeyDictionary

from ._allowlist import Allowlist
from ._config import ListenerSpec, Payload, Subscription
from ._exporters import ExporterStats
from ._health import Health
from ._listener import Listener, _Member
from ._transport import Transport
from .errors import ConfigError, ListenerConflictError, SubscriptionClosedError

_HUBS: WeakKeyDictionary[asyncio.AbstractEventLoop, Hub] = WeakKeyDictionary()


#: Only get_hub() makes hubs; the type is public for annotations.
_TOKEN = object()


def get_hub() -> Hub:
    """The hub of the running event loop. Call it from inside the loop."""
    loop = asyncio.get_running_loop()
    hub = _HUBS.get(loop)
    if hub is None:
        hub = _HUBS[loop] = Hub(_token=_TOKEN)
    return hub


def _key(spec: ListenerSpec) -> tuple[Transport, int]:
    """The socket a spec binds: TLS is a TCP socket, so TLS and plain TCP
    on one port are one key, and the second gets a conflict, not a bind
    error."""
    transport = Transport.TCP if spec.transport is Transport.TLS else spec.transport
    return transport, spec.port


class Hub:
    """Listeners of one event loop, keyed by transport and port.

    Get it from :func:`get_hub`; a second hub in the same process would
    find its ports taken by the first. Once every subscription is closed it
    holds no reference to its loop, so a loop that ends is released with
    its hub. A subscription still open when its loop ends keeps the port
    bound until the process exits: close every handle before that.
    """

    def __init__(self, *, _token: object = None) -> None:
        if _token is not _TOKEN:
            raise TypeError("use get_hub(): a second hub would find its ports taken")
        self._listeners: dict[tuple[Transport, int], Listener] = {}
        # A lock remembers its loop once someone waited on it, so it is
        # kept only while in use.
        self._locks: dict[tuple[Transport, int], tuple[asyncio.Lock, list[int]]] = {}
        self._releasing: set[asyncio.Task[None]] = set()

    @asynccontextmanager
    async def _locked(self, key: tuple[Transport, int]) -> AsyncIterator[None]:
        entry = self._locks.get(key)
        if entry is None:
            entry = self._locks[key] = (asyncio.Lock(), [0])
        lock, users = entry
        users[0] += 1
        try:
            async with lock:
                yield
        finally:
            users[0] -= 1
            if users[0] == 0 and self._locks.get(key) is entry:
                del self._locks[key]

    async def subscribe(self, spec: ListenerSpec, subscription: Subscription) -> SubscriptionHandle:
        """Receive what ``spec``'s port gets from ``subscription``'s senders.

        Binds the port if no one has yet. Raises :class:`ConfigError` for
        invalid settings, :class:`ListenerConflictError` if the port is
        bound with different settings, and a :class:`BindError` subclass
        if it cannot be bound.
        """
        spec.validate()
        allowlist = subscription._allowlist()
        subscription._check_payload(spec.payload)
        key = _key(spec)
        async with self._locked(key):
            listener = self._listeners.get(key)
            if listener is not None and len(listener) == 0:
                # Its last subscription is leaving and the release waits
                # for this lock: close it now, so that it is not mistaken
                # for a conflict, nor kept with the leaver's settings.
                del self._listeners[key]
                await listener.close()
                listener = None
            if listener is not None and listener.spec != spec:
                raise ListenerConflictError(
                    f"{spec.transport.upper()} port {spec.port} is already used with other "
                    f"settings by {', '.join(listener.owners) or 'another subscription'}",
                    owners=listener.owners,
                )
            if listener is None:
                listener = Listener(spec, loop=asyncio.get_running_loop())
                await listener.start()
                self._listeners[key] = listener
            member = listener.add(subscription, allowlist)
        return SubscriptionHandle(self, listener, member, _token=_TOKEN)

    async def _release(self, listener: Listener, member: _Member) -> None:
        """Take ``member`` off ``listener`` now, and close the listener if
        it was the last one. A cancelled caller does not stop the release:
        it runs to the end in a task of its own."""
        listener.remove(member)
        task = asyncio.get_running_loop().create_task(self._close_if_unused(listener))
        self._releasing.add(task)
        task.add_done_callback(self._releasing.discard)
        await asyncio.shield(task)

    async def _close_if_unused(self, listener: Listener) -> None:
        key = _key(listener.spec)
        async with self._locked(key):
            if len(listener) == 0 and self._listeners.get(key) is listener:
                del self._listeners[key]
                await listener.close()

    def listeners(self) -> tuple[ListenerInfo, ...]:
        """The bound ports and who uses them, for diagnostics."""
        return tuple(
            ListenerInfo(
                transport=listener.spec.transport,
                port=listener.spec.port,
                payload=listener.spec.payload,
                owners=tuple(listener.owners),
            )
            for listener in self._listeners.values()
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ListenerInfo:
    """A bound port: how, and the owners of the subscriptions on it."""

    transport: Transport
    port: int
    payload: Payload
    owners: tuple[str, ...]


class SubscriptionHandle:
    """A live subscription: change it, read its statistics, close it."""

    __slots__ = ("_closed", "_closing", "_hub", "_listener", "_member")

    def __init__(
        self, hub: Hub, listener: Listener, member: _Member, *, _token: object = None
    ) -> None:
        if _token is not _TOKEN:
            raise TypeError("use Hub.subscribe(): a handle belongs to a subscription")
        self._hub = hub
        self._listener = listener
        self._member = member
        self._closed = False
        self._closing: asyncio.Future[None] | None = None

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
            raise SubscriptionClosedError("the subscription is closed")
        allowlist: Allowlist = subscription._allowlist()
        subscription._check_payload(self._listener.spec.payload)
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

    def last_seen(self) -> dict[str, float]:
        """When each sender was last heard from: its address mapped to the
        wall-clock time (seconds since the epoch) of its last message or
        export, filtered ones included. The first 64 senders are tracked;
        ``stats()`` counts the messages of any beyond them in
        ``senders_not_tracked``. Unlike ``stats()``, this holds addresses:
        keep it out of what users share, such as diagnostics.
        """
        return self._listener.last_seen(self._member)

    def clock_offsets(self) -> dict[str, float]:
        """How far each sender's clock seems to lag behind this host's, in
        seconds: arrival time minus the time the message carries, the least
        of a minute's messages (delay and backlogs only add to it). Negative
        means the sender's clock is ahead. Senders whose messages carry no
        time are left out. RFC 3164 times carry no time zone and are read in
        the subscription's ``timezone``, so a sender set to another zone
        shows up as whole hours. The same 64 senders as :meth:`last_seen`;
        holds addresses, so keep it out of diagnostics users share. Raises
        :class:`PayloadError` on a NetFlow port (see :meth:`exporters`).
        """
        return self._listener.clock_offsets(self._member)

    def health(self) -> Health:
        """How this subscription did over about the last five minutes.

        ``ok``, ``degraded`` (something was lost or refused, but data gets
        through) or ``failing`` (nothing gets through, every batch raised
        in the callback, or the subscription is closed), with the problems
        behind it. Cheap enough to call at every update of a consumer.
        A problem that stops drops out once the window has passed it. Losses
        before routing are the port's, shared by every subscription on it.
        """
        return self._listener.health(self._member, closed=self._closed)

    def export_templates(self) -> dict[str, Any]:
        """NetFlow v9 and IPFIX templates of the exporters this subscription
        accepts, with when each was last sent, as data JSON can hold.

        Keep it (Home Assistant: in a ``Store``) and give it to
        :meth:`import_templates` after a restart, so that flows can be read
        before every exporter has sent its templates again. Raises
        :class:`PayloadError` on a syslog port.
        """
        return self._listener.export_templates(self._member)

    def exporters(self) -> dict[str, ExporterStats]:
        """What this NetFlow port knows about each exporter this
        subscription accepts, by address: versions, flows, losses,
        sequence numbering, templates, sampling rate, delay and decode
        time (see :class:`ExporterStats`).

        It holds addresses, unlike :meth:`stats`, so keep it out of
        diagnostics users share. Up to 256 exporters are kept per port;
        the one heard from longest ago gives way. Raises
        :class:`PayloadError` on a syslog port.
        """
        return self._listener.exporters(self._member)

    def import_templates(self, state: Any) -> int:
        """Load templates that :meth:`export_templates` gave; returns how many.

        Left out: templates of exporters this subscription does not accept,
        not sent for a day, already learned anew, or past the port's bounds.
        A loaded template is replaced by the exporter's next copy. Raises
        :class:`ConfigError` if ``state`` is not such data, :class:`PayloadError`
        on a syslog port and :class:`SubscriptionClosedError` once closed.
        """
        if self._closed:
            raise SubscriptionClosedError("the subscription is closed")
        return self._listener.import_templates(self._member, state)

    async def close(self, *, flush: bool = True) -> None:
        """Stop receiving. With ``flush``, deliver what is already queued first.

        Closing again waits for the first close to finish, then does
        nothing. The last subscription of a port releases it. Cancelled
        while flushing, the subscription is closed all the same; what it
        had not received yet is counted as ``discarded_on_close``.
        """
        if self._closing is not None:
            await asyncio.shield(self._closing)
            return
        self._closed = True
        self._closing = asyncio.get_running_loop().create_future()
        try:
            if flush:
                await self._listener.drain()
        finally:
            try:
                await self._hub._release(self._listener, self._member)
            finally:
                self._closing.set_result(None)
