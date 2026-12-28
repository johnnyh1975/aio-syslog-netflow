"""One bound port, shared by every subscription on it.

A port carries syslog or NetFlow, never both; the two differ only in how
a datagram is decoded and routed (steps 2 and 4) and in what a batch
holds. NetFlow is received over UDP only.

The path of a datagram or TCP chunk, cheapest step first:

1. **Admission**: the sender is normalised and looked up in the union of
   the subscriptions' allowlists. A stranger costs one lookup and is
   never decoded.
2. **Framing**: a datagram is one syslog message or one NetFlow export;
   a TCP stream is split by :class:`TcpFramer`.
3. **Ring**: messages wait in a byte-bounded ring. UDP drops and counts
   what does not fit; TCP stops reading before it gets there.
4. **Processing**, scheduled on the event loop in portions: syslog
   messages are decoded once per sender and time zone and routed to the
   subscriptions that accept the sender and the severity; a NetFlow
   export is decoded once, its sequence number checked, and its flows
   routed to the subscriptions that accept the exporter and the version.
   A portion ends when the ring is empty or the work budget (units, one
   per message or flow, and time) is spent; the rest waits for the next
   loop turn.
5. **Delivery**: each subscription gets its messages as a batch at most
   every DELIVERY_INTERVAL, earlier when the batch is large. A slow
   callback therefore runs at most ten times a second, whatever the rate
   of messages, and its time is measured per subscription.

Every message that is not delivered is counted under the reason it was
lost. :data:`LOSS_COUNTERS` are losses before routing, when nobody can
tell whose message it was; every subscription on the port sees them in
:attr:`Batch.losses`. Losses that concern no current subscription
(``unrouted``, ``discarded_on_close``) appear only in the listener's
statistics.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import re
import socket
import ssl
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import tzinfo
from types import MappingProxyType
from typing import Any, cast
from weakref import WeakKeyDictionary

from . import parsers
from ._allowlist import Allowlist, IPAddress
from ._batch import Batch, FlowBatch
from ._bind import bind_socket, receive_buffer
from ._budget import ByteRing, WorkBudget
from ._config import DEFAULT_CONNECTIONS, ListenerSpec, Payload, Subscription
from ._exporters import ExporterStats, ExporterTable
from ._health import HEALTH_WINDOW, TEMPLATE_GRACE, Health, Sample, assess
from ._kernel import counts_drops, read_drops, read_rmem_max, socket_inode
from ._localtime import LOCAL_TIME
from ._netflow.decoder import NetflowDecoder, Refusal
from ._netflow.ipfix import TemplateDecoder
from ._netflow.sequence import Numbering
from ._syslog.framing import CutMessage, TcpFramer, strip_datagram
from ._syslog.message import Format, SyslogMessage, decode_syslog, with_fields
from ._syslog.splice import LineStart, start_of
from ._tls import (
    HANDSHAKE_TIMEOUT,
    MAX_REVOKED,
    CertificateId,
    FileStamp,
    Name,
    Revoked,
    TlsPeer,
    certificate_id,
    checks_whole_chain,
    file_stamps,
    load_context,
    peer_of,
    read_deadlines,
    read_revoked,
    trusted_certificates,
    valid_until,
)
from ._transport import Transport
from .errors import ConfigError, ParseError, PayloadError

_LOGGER = logging.getLogger("aio_syslog_netflow")

#: Bytes the ring may hold per listener.
RING_BYTES = 4 << 20
#: Datagrams read straight from the socket after each one asyncio hands
#: over, while more are waiting. Reading is cheap (no decoding): about
#: 0.1 to 0.2 ms for a burst of syslog messages or v5 exports, about
#: 1 ms for one of 64 KiB NetFlow datagrams.
READ_BURST = 64
#: TCP connections in total (unless ListenerSpec.max_connections says
#: otherwise) and per sender.
MAX_CONNECTIONS = DEFAULT_CONNECTIONS
MAX_CONNECTIONS_PER_SOURCE = 4
#: New connections per sender and second, and how many may come at once:
#: a sender that connects again at once, over and over, would otherwise
#: have the loop compute a TLS handshake for each.
CONNECT_RATE = 10.0
CONNECT_BURST = 20
#: When every slot is taken and no connection is unused, the one silent
#: longest gives its slot up to a new one, if it has been silent this
#: long: an allowlisted host cannot hold slots forever with connections
#: that once sent a message. A firewall that logs sends every few seconds.
GIVE_WAY_AFTER = 3600.0
#: The listener never closes an admitted TCP or TLS connection because it
#: is quiet: some senders (Sophos SFOS over TLS among them) do not connect
#: again once a collector closed on them. Dead peers are found by TCP
#: keepalive instead. A connection gives its slot up only when a new one
#: needs it: one that has not sent a complete message EVICT_AFTER after
#: it opened when every slot is taken, or the quietest of the same sender
#: (silent EVICT_AFTER) when that sender has used its share; a sender that
#: connects again has mostly given the old connection up.
EVICT_AFTER = 60.0
#: Messages framed from a connection's read at a time. A read holds up to
#: 256 KiB; framed whole it could be 100,000 messages and a 100 ms stall.
#: The rest stays unframed, and reading pauses, until the ring takes these.
FRAME_PORTION = 500
#: TCP keepalive: probes start after KEEPALIVE_IDLE seconds of silence and
#: repeat every KEEPALIVE_INTERVAL seconds; KEEPALIVE_COUNT unanswered ones
#: end the connection. A dead or vanished peer is found in about two
#: minutes, a live but quiet one is never disturbed (as syslog-ng does).
KEEPALIVE_IDLE = 60
KEEPALIVE_INTERVAL = 10
KEEPALIVE_COUNT = 6
#: How often idle connections and kernel drops are checked.
MAINTENANCE_INTERVAL = 30.0
#: A change of the wall clock against the monotonic clock beyond this
#: between maintenance turns is a step, not drift.
CLOCK_STEP = 5.0
#: Snapshots kept for a subscription's health: HEALTH_WINDOW and the one
#: it is measured from.
_SAMPLES = int(HEALTH_WINDOW // MAINTENANCE_INTERVAL) + 1
#: How long a closing listener waits for TCP connections to end.
CLOSE_GRACE = 2.0
#: A subscription gets at most one batch per this interval, so a slow
#: callback runs ten times a second at most however messages trickle in.
#: A batch goes out early once it holds MAX_BATCH messages or
#: MAX_BATCH_BYTES of message text. No batch holds more than MAX_BATCH
#: messages or flows: more waiting go out as several batches at once.
#: MAX_BATCH_BYTES is a threshold only; one portion of work can pass it
#: by up to the ring's size.
DELIVERY_INTERVAL = 0.1
MAX_BATCH = 1000
MAX_BATCH_BYTES = 1 << 20
#: A callback slower than this is logged (at most once a minute).
SLOW_CALLBACK = 0.020
#: The same kind of problem is logged at most this often.
LOG_INTERVAL = 60.0
#: The largest NetFlow datagram accepted: a jumbo frame. Exporters keep
#: their datagrams within the path MTU (RFC 7011, section 10.3.3), and a
#: larger one, which only a crafted sender makes, would hold the event
#: loop for longer than one turn should.
MAX_NETFLOW_DATAGRAM = 9216
#: What a decoded flow record costs in memory, about: the record, its
#: ``extra`` mapping, three address strings and two floats. Counts
#: towards MAX_BATCH_BYTES.
FLOW_RECORD_BYTES = 800
#: What each element in a flow's ``extra`` adds (v9 and IPFIX): a dict
#: slot, its name and its value.
EXTRA_FIELD_BYTES = 40

#: Senders whose admission (and routing) is remembered per listener; the
#: memory is emptied when full, so spoofed sources cannot grow it.
ADMISSION_CACHE = 4096

#: Messages lost before routing, reported in :attr:`Batch.losses`: those
#: in SENDER_LOSSES to the subscriptions that accept their sender, the
#: others to every subscription on the port.
LOSS_COUNTERS = (
    "oversize",
    "framing_errors",
    "truncated",
    "tls_on_plain_port",
    "ring_overflow",
    "kernel_drops",
    "internal_errors",
)
#: Losses whose sender is known (it was admitted): another integration's
#: faulty device on a shared port must not look like a loss of this one.
SENDER_LOSSES = frozenset(
    {
        "oversize",
        "framing_errors",
        "truncated",
        "tls_on_plain_port",
        "malformed",
        "unsupported_version",
    }
)
#: Messages lost that no current subscription was waiting for: their
#: subscription had left, or the listener closed. Listener statistics only.
UNATTRIBUTED_LOSSES = ("unrouted", "discarded_on_close")
#: The same for a NetFlow listener. What an exporter's sequence numbers
#: say is missing is per exporter, in :attr:`FlowBatch.missing` (flows)
#: and :attr:`FlowBatch.missing_exports` (exports).
NETFLOW_LOSS_COUNTERS = (
    "oversize",
    "malformed",
    "unsupported_version",
    "ring_overflow",
    "kernel_drops",
    "internal_errors",
)

_U32 = 1 << 32

_COUNTERS = (
    "rx_datagrams",
    "rx_bytes",
    "rejected_acl",
    "oversize",
    "empty",
    "framing_errors",
    "messages_cut",
    "maybe_spliced",
    "bytes_skipped",
    "truncated",
    "tls_on_plain_port",
    "ring_overflow",
    "kernel_drops",
    "discarded_on_close",
    "connections_open",
    "connections_accepted",
    "connections_rejected",
    "connections_rate_limited",
    "connections_evicted",
    "connections_gave_way",
    "connections_broken",
    "connections_ended",
    "connections_closed_acl",
    "connections_not_reading",
    "paused_reading",
    "no_pri",
    "pri_leading_zero",
    "rfc5424_invalid",
    "rfc5424_long_name",
    "not_utf8",
    "unrouted",
    "portions",
    "portions_budget_exhausted",
    "socket_errors",
    "internal_errors",
    "tls_handshakes",
    "tls_handshake_failures",
    "tls_fingerprint_rejected",
    "tls_resumed_refused",
    "tls_reloads",
    "tls_reload_failures",
    "tls_closed_for_new_client_ca",
    "tls_kept_for_new_client_ca",
    "tls_closed_revoked",
    "tls_crl_unreadable",
)

_NETFLOW_COUNTERS = (
    "rx_datagrams",
    "rx_bytes",
    "rejected_acl",
    "oversize",
    "malformed",
    "unsupported_version",
    "ring_overflow",
    "kernel_drops",
    "discarded_on_close",
    "flows",
    "flows_missing",
    "flows_recovered",
    "exports_missing",
    "exports_recovered",
    "flows_discarded_on_close",
    "out_of_order",
    "exporter_restarts",
    "sequence_outliers",
    "exporters_crowded",
    "trailing_bytes",
    "exporter_clock_off",
    "option_records",
    "templates_learned",
    "missing_template",
    "records_capped",
    "records_truncated",
    "flow_times_out_of_range",
    "templates_churned",
    "exports_unlearned",
    "unrouted",
    "portions",
    "portions_budget_exhausted",
    "socket_errors",
    "internal_errors",
)


class _Throttle:
    """Logs each kind of problem at most once per interval."""

    __slots__ = ("_clock", "_interval", "_last")

    def __init__(self, interval: float, clock: Callable[[], float]) -> None:
        self._interval = interval
        self._clock = clock
        self._last: dict[str, float] = {}

    def allow(self, kind: str) -> bool:
        now = self._clock()
        last = self._last.get(kind)
        if last is not None and now - last < self._interval:
            return False
        self._last[kind] = now
        return True


#: Senders whose last message each subscription remembers (``last_seen``).
MAX_SENDERS_SEEN = 64


def _seen(member: _Member, source: str, at: float) -> None:
    """Note that ``source`` sent to ``member`` at ``at`` (listener clock).

    The first MAX_SENDERS_SEEN senders are kept, not the latest: a sender
    that went quiet must stay to be counted as quiet. Only a sender heard
    from once makes room for a new one, the one heard longest ago
    (``senders_replaced``): addresses that each send one datagram, forged
    ones too, cannot keep a real device out for good. Messages of senders
    beyond them are counted in ``senders_not_tracked``.
    """
    member.heard_at = at
    seen = member.last_seen
    once = member.seen_once
    if source in seen:
        seen[source] = at
        once.discard(source)
    elif len(seen) < MAX_SENDERS_SEEN:
        seen[source] = at
        once.add(source)
    elif once:
        gone = min(once, key=seen.__getitem__)
        del seen[gone]
        once.discard(gone)
        member.clock.pop(gone, None)
        seen[source] = at
        once.add(source)
        member.senders_replaced += 1
    else:
        member.senders_not_tracked += 1


#: Seconds over which the least of a sender's clock samples is taken.
CLOCK_WINDOW = 60.0


def _offset_of(message: SyslogMessage) -> float | None:
    """Arrival minus the time ``message`` carries, in seconds."""
    stamp = message.timestamp
    if stamp is None:
        return None
    try:
        return message.received_at - stamp.timestamp()
    except (OverflowError, ValueError, OSError):  # pragma: no cover - parsers bound years
        return None


def _clock_sample(member: _Member, source: str, sample: float | None, now: float) -> None:
    """Note one clock sample of ``source`` (see :func:`_offset_of`).

    Delay in the network or a backlog sent after a reconnect only adds to
    it, so the least sample of a window is the best estimate of the clock
    offset; the last whole window's least is reported. Only tracked
    senders (see :func:`_seen`) are kept.
    """
    if sample is None or source not in member.last_seen:
        return
    window = member.clock.get(source)
    if window is None:
        member.clock[source] = [now, sample, None]
    elif now - window[0] >= CLOCK_WINDOW:
        member.clock[source] = [now, sample, window[1]]
    elif sample < window[1]:
        window[1] = sample


@dataclass(slots=True)
class _Pending:
    data: bytes
    address: IPAddress
    transport: Transport
    received_at: float
    peer: TlsPeer | None = None
    #: The framer cut the message to the limit.
    cut: bool = False
    #: ``str(address)``, worked out once per sender, not per message.
    source: str = ""
    #: May be text from inside another line (see :mod:`._syslog.splice`).
    spliced: bool = False


@dataclass(slots=True, eq=False)
class _Member:
    """A subscription's state inside the listener."""

    subscription: Subscription
    allowlist: Allowlist
    zone: tzinfo
    versions: frozenset[int]
    # Syslog messages or flow records, by the listener's payload.
    pending: list[Any] = field(default_factory=list)
    pending_bytes: int = 0
    # NetFlow: flows, and exports, missing per exporter since the last batch.
    missing: dict[str, int] = field(default_factory=dict)
    missing_exports: dict[str, int] = field(default_factory=dict)
    # Late exports that filled a gap reported before, in the same units.
    recovered: dict[str, int] = field(default_factory=dict)
    recovered_exports: dict[str, int] = field(default_factory=dict)
    # Data that came and could not be read, per exporter (FlowBatch.undecoded).
    undecoded: dict[str, int] = field(default_factory=dict)
    last_delivery: float = float("-inf")
    losses_seen: dict[str, int] = field(default_factory=dict)
    #: Running sums for health(), of the exporters this subscription takes
    #: only: flows or exports missing less those recovered, and data sets
    #: whose template had not come yet (those of the first TEMPLATE_GRACE
    #: seconds left out: every start has them, and they must not show once
    #: the grace is over and all is well).
    gap_total: int = 0
    missing_template_total: int = 0
    #: Templates changing back and forth, and exports of exporters whose
    #: numbering is still not learned: two exporting processes sharing an
    #: address and observation domain.
    churned_total: int = 0
    unlearned_total: int = 0
    outlier_total: int = 0
    #: SENDER_LOSSES of the senders this subscription accepts.
    sender_losses: dict[str, int] = field(default_factory=dict)
    #: Connection troubles (refused, failed handshakes) of the senders
    #: this subscription accepts: another subscription's device on a
    #: shared port is not its problem.
    sender_troubles: dict[str, int] = field(default_factory=dict)
    delivered: int = 0
    filtered: int = 0
    # Syslog with a parser: lines it could not read, repeated keys left out.
    parse_errors: int = 0
    duplicate_keys: int = 0
    parse_partial: int = 0
    batches: int = 0
    callback_errors: int = 0
    discarded: int = 0
    callback_seconds_max: float = 0.0
    callback_seconds_total: float = 0.0
    active: bool = True
    # When it joined, by the listener's clock, for silence before any message.
    joined_at: float = 0.0
    # Senders' last message or export, by the listener's clock; the first
    # MAX_SENDERS_SEEN senders, the messages of others only counted.
    last_seen: dict[str, float] = field(default_factory=dict)
    # Tracked senders heard from only once: the ones a new sender may replace.
    seen_once: set[str] = field(default_factory=set)
    senders_not_tracked: int = 0
    senders_replaced: int = 0
    # Per tracked sender: [window start (listener clock), least sample of
    # the window, least sample of the window before or None].
    clock: dict[str, list[Any]] = field(default_factory=dict)
    # Any sender's last message, tracked or not (listener clock).
    heard_at: float | None = None
    # Counters at each maintenance turn of about the last HEALTH_WINDOW.
    samples: deque[Sample] = field(default_factory=lambda: deque(maxlen=_SAMPLES))


class Listener:
    """A syslog or NetFlow listener on one transport and port."""

    def __init__(
        self,
        spec: ListenerSpec,
        *,
        loop: asyncio.AbstractEventLoop,
        ring_bytes: int = RING_BYTES,
        budget: WorkBudget | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.spec = spec
        self._netflow = spec.payload is Payload.NETFLOW
        # Words for log messages: "syslog"/"Syslog" or "NetFlow".
        self._kind = "NetFlow" if self._netflow else "syslog"
        self._title = "NetFlow" if self._netflow else "Syslog"
        self._unit = "export" if self._netflow else "message"
        self._loss_names = NETFLOW_LOSS_COUNTERS if self._netflow else LOSS_COUNTERS
        self._decoder = NetflowDecoder() if self._netflow else None
        # Wall clock minus listener clock at the last maintenance turn,
        # to notice the wall clock being set (template ages are wall time).
        self._wall_offset: float | None = None
        self._exporters = ExporterTable()
        self.max_datagram = MAX_NETFLOW_DATAGRAM if self._netflow else spec.message_limit
        self._loop = loop
        self._clock = clock
        self._wall = wall_clock
        self._ring: ByteRing[_Pending] = ByteRing(ring_bytes)
        self._budget = budget or WorkBudget(clock=clock)
        self._members: list[_Member] = []
        self._allowlist: Allowlist | None = None
        self._counters: dict[str, int] = dict.fromkeys(
            _NETFLOW_COUNTERS if self._netflow else _COUNTERS, 0
        )
        self._rcvbuf: int | None = None
        self._rmem_max: int | None = None
        self._kernel_inode: int | None = None
        self._kernel_base = 0
        self._scheduled = False
        self._closed = False
        self._throttle = _Throttle(LOG_INTERVAL, clock)
        self._udp: asyncio.DatagramTransport | None = None
        self._udp_protocol: _UdpProtocol | None = None
        self._server: asyncio.Server | None = None
        self._connections: set[_TcpConnection] = set()
        # Per sender: tokens left and when they were counted (CONNECT_RATE).
        self._connect_tokens: dict[IPAddress, tuple[float, float]] = {}
        # Connections holding framed messages the ring had no room for,
        # in arrival order; drained before reading resumes.
        self._backlogged: list[_TcpConnection] = []
        self._admitted: dict[str, tuple[IPAddress, str] | None] = {}
        # The text of each admitted address (str() of an IPv6Address costs
        # microseconds), and routes by it: a str hashes in C, an
        # IPAddress in Python.
        self._texts: dict[IPAddress, str] = {}
        self._routes: dict[str, list[_Member]] = {}
        self._paused = False
        self._maintenance: asyncio.TimerHandle | None = None
        self._delivery_timer: asyncio.TimerHandle | None = None
        self._delivery_at = 0.0
        self._maintenance_task: asyncio.Task[None] | None = None
        # TLS ports: the context new connections get, and what its files
        # looked like when it was made.
        self.tls_context: ssl.SSLContext | None = None
        self._tls_stamps: tuple[FileStamp | None, ...] = ()
        # Connections in their handshake when the client CA or the CRL
        # changed: checked at the next maintenance, once their chain is read.
        self._trust_pending: set[_TcpConnection] = set()
        # Until when the revocation lists are current, by issuer.
        self._tls_deadlines: dict[Name, float] | None = {}
        # What the full TLS 1.2 handshake of each sender certificate (by
        # fingerprint) showed, for a sender that resumes the session. By
        # context, as OpenSSL keeps the sessions: both go together.
        self._verified: WeakKeyDictionary[ssl.SSLContext, dict[str, _Verified]] = (
            WeakKeyDictionary()
        )
        #: The client CA's certificates and what the CRL revokes (None:
        #: the list could not be read, so every open connection goes).
        self._trust: tuple[frozenset[bytes], Revoked | None] = (frozenset(), frozenset())
        self._tls_task: asyncio.Task[bool] | None = None
        self._handshakes: set[asyncio.Task[None]] = set()
        self._high_water = ring_bytes // 2
        self._low_water = ring_bytes // 4
        self._started_at = clock()

    # --- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        """Bind the port and start receiving. Raises a ``BindError`` subclass.

        Cancelled or failed half-way, it releases what it bound: a
        consumer whose setup is cancelled must not leave the port taken.
        """
        if self.spec.transport is Transport.UDP:
            sock = bind_socket(socket.SOCK_DGRAM, self.spec.port, self.spec.bind)
            try:
                self._rcvbuf = receive_buffer(sock)
                self._kernel_inode = socket_inode(sock) if counts_drops() else None
                # A fresh socket starts at zero, but read it so a reused
                # inode number can never count someone else's drops.
                self._kernel_base = (await self._read_kernel_drops() or 0) % _U32
                if self._kernel_inode is not None:
                    self._rmem_max = await self._loop.run_in_executor(None, read_rmem_max)
            except BaseException:
                sock.close()
                raise
            # Closes the transport itself if cancelled while connecting.
            transport, protocol = await self._loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self, sock), sock=sock
            )
            self._udp = transport
            self._udp_protocol = protocol
        else:
            if self.spec.tls is not None:
                # Before binding: a certificate that cannot be loaded is a
                # ConfigError and leaves the port alone.
                settings = self.spec.tls
                self._tls_stamps = await self._loop.run_in_executor(None, file_stamps, settings)
                self.tls_context = await self._loop.run_in_executor(None, load_context, settings)
                self._tls_deadlines = await self._loop.run_in_executor(
                    None, read_deadlines, settings.crl
                )
            sock = bind_socket(socket.SOCK_STREAM, self.spec.port, self.spec.bind)
            try:
                # Without start_serving this does not suspend, so the server
                # object is ours before anything can be cancelled.
                self._server = await self._loop.create_server(
                    lambda: _TcpConnection(self),
                    sock=sock,
                    backlog=min(self.max_connections, 128),
                    start_serving=False,
                )
            except BaseException:
                sock.close()
                raise
            try:
                await self._server.start_serving()
            except BaseException:
                self._server.close()
                raise
        self._schedule_maintenance()
        _LOGGER.info(
            "Listening for %s on %s port %s",
            self._kind,
            self.spec.transport.upper(),
            self.spec.port,
        )

    async def close(self) -> None:
        """Stop receiving and release the port."""
        if self._closed:
            return
        self._closed = True
        if self._maintenance is not None:
            self._maintenance.cancel()
        if self._maintenance_task is not None:
            self._maintenance_task.cancel()
        if self._tls_task is not None:
            self._tls_task.cancel()
        if self._delivery_timer is not None:
            self._delivery_timer.cancel()
        if self._udp is not None and self._udp_protocol is not None:
            self._udp.close()
            # The socket is closed one loop turn later; the port is free
            # only once it is.
            await self._udp_protocol.lost
        if self._server is not None:
            try:
                await self._stop_accepting(self._server)
            finally:  # cancelled too: the port must not stay taken
                self._server.close()
                for connection in list(self._connections):
                    connection.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), CLOSE_GRACE)
            except TimeoutError:
                for connection in list(self._connections):
                    connection.abort()
        discarded = self._ring.clear()
        for connection in self._backlogged:
            discarded += connection.discard()
        self._backlogged.clear()
        self._counters["discarded_on_close"] += discarded
        # The transport points back here through its protocol, the server
        # through its protocol factory: without these references a closed
        # listener is freed at once instead of at the next full garbage
        # collection, which a busy process runs rarely.
        self._udp = None
        self._udp_protocol = None
        self._server = None
        _LOGGER.info(
            "Stopped listening for %s on %s port %s",
            self._kind,
            self.spec.transport.upper(),
            self.spec.port,
        )

    async def _stop_accepting(self, server: asyncio.Server) -> None:
        """Take no new connection, and let asyncio finish the ones it has
        accepted: it hands each to the server one loop turn later, and an
        already closed server fails there (an ``AssertionError`` in
        ``Server._attach``, and the socket stays open until it is freed)."""
        for sock in server.sockets:
            # Loops without readers (Windows) take the connection as before.
            with contextlib.suppress(NotImplementedError):
                self._loop.remove_reader(sock.fileno())
        await asyncio.sleep(0)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def port(self) -> int:
        return self.spec.port

    # --- membership ----------------------------------------------------------

    def add(self, subscription: Subscription, allowlist: Allowlist) -> _Member:
        member = _Member(
            subscription=subscription,
            allowlist=allowlist,
            zone=subscription.timezone or LOCAL_TIME,
            versions=subscription._versions,
            losses_seen={
                name: 0 if name in SENDER_LOSSES else self._loss(name) for name in self._loss_names
            },
            joined_at=self._clock(),
        )
        member.samples.append(self._sample(member))
        self._members.append(member)
        self._rebuild_allowlist()
        return member

    def replace(self, member: _Member, subscription: Subscription, allowlist: Allowlist) -> None:
        member.subscription = subscription
        member.allowlist = allowlist
        member.zone = subscription.timezone or LOCAL_TIME
        member.versions = subscription._versions
        # Senders the new list refuses can no longer be heard from: they
        # must not count as quiet.
        for source in [s for s in member.last_seen if allowlist.accepts(s) is None]:
            del member.last_seen[source]
            member.seen_once.discard(source)
            member.clock.pop(source, None)
        self._rebuild_allowlist()

    def remove(self, member: _Member) -> None:
        member.active = False
        member.discarded += len(member.pending)
        # The ring holds datagrams; a NetFlow subscription's batch, flows.
        key = "flows_discarded_on_close" if self._netflow else "discarded_on_close"
        self._counters[key] += len(member.pending)
        member.pending.clear()
        if member in self._members:
            self._members.remove(member)
        self._rebuild_allowlist()
        allowlist = self._allowlist
        if allowlist is not None:
            # Admitted for this subscription alone and not routed yet:
            # discarded with it, not later miscounted as unrouted. (The
            # last subscription's leaving closes the listener, which
            # counts the whole ring.)
            dropped = self._ring.discard_if(lambda item: item.address not in allowlist)
            self._counters["discarded_on_close"] += dropped
            if not self._netflow:
                member.discarded += dropped

    @property
    def owners(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(m.subscription.owner for m in self._members))

    def __len__(self) -> int:
        return len(self._members)

    def _rebuild_allowlist(self) -> None:
        self._allowlist = (
            Allowlist.union(m.allowlist for m in self._members) if self._members else None
        )
        self._admitted.clear()
        self._texts.clear()
        self._routes.clear()
        if self._allowlist is not None:
            # Connections of senders no subscription wants any more are
            # closed now, not at their next message: a quiet one would
            # hold its slot. (Without subscriptions the listener closes.)
            for connection in list(self._connections):
                if connection.source is not None and self.admit(str(connection.source)) is None:
                    self._counters["connections_closed_acl"] += 1
                    connection.close()

    # --- admission -----------------------------------------------------------

    def admit(self, host: str) -> IPAddress | None:
        """The normalised sender if some subscription accepts it, else ``None``.

        Remembered per host string until the subscriptions change, so a
        known sender, and a stranger seen before, cost one dict lookup.
        """
        sender = self.admit_sender(host)
        return None if sender is None else sender[0]

    def admit_sender(self, host: str) -> tuple[IPAddress, str] | None:
        """:meth:`admit`, with the normalised sender's text."""
        try:
            return self._admitted[host]
        except KeyError:
            pass
        if self._allowlist is None:
            return None
        address = self._allowlist.accepts(host)
        if len(self._admitted) >= ADMISSION_CACHE:
            self._admitted.clear()
        sender = None if address is None else (address, self.text_of(address))
        self._admitted[host] = sender
        return sender

    def text_of(self, address: IPAddress) -> str:
        """``str(address)``, remembered for admitted senders."""
        text = self._texts.get(address)
        if text is None:
            text = str(address)
            if len(self._texts) >= ADMISSION_CACHE:
                self._texts.clear()
            self._texts[address] = text
        return text

    def count(self, name: str, amount: int = 1) -> None:
        self._counters[name] += amount

    def _count_trouble(self, name: str, source: IPAddress) -> None:
        """A connection trouble of ``source``'s, for the port and for the
        subscriptions that accept ``source``."""
        self._counters[name] += 1
        for member in self._accepting(source, self.text_of(source)):
            member.sender_troubles[name] = member.sender_troubles.get(name, 0) + 1

    def count_loss(self, name: str, source: IPAddress | None, amount: int = 1) -> None:
        """A loss of ``source``'s: counted for the port and for the
        subscriptions that accept ``source``, and delivered soon even if
        no message follows it."""
        self._counters[name] += amount
        if source is not None:
            for member in self._accepting(source, self.text_of(source)):
                member.sender_losses[name] = member.sender_losses.get(name, 0) + amount
        self._schedule()

    def offer(
        self,
        data: bytes,
        address: IPAddress,
        transport: Transport,
        peer: TlsPeer | None = None,
        source: str | None = None,
        *,
        received_at: float | None = None,
        spliced: bool = False,
    ) -> bool:
        """Queue one framed message; ``False`` if the ring has no room for it.
        ``source`` is ``str(address)`` if the caller knows it, and
        ``received_at`` when the message came, if that was not just now."""
        if not data and not self._netflow:  # an empty export is malformed
            self._counters["empty"] += 1
            return True
        if source is None:
            source = self.text_of(address)
        if received_at is None:
            received_at = self._wall()
        item = _Pending(
            data,
            address,
            transport,
            received_at,
            peer,
            type(data) is CutMessage,
            source,
            spliced,
        )
        # Owned by the text: one sender, one text, and a str hashes in C.
        if not self._ring.push(item, len(data), source):
            return False
        self._schedule()
        return True

    def prepare(self, datagram: bytes) -> bytes:
        """What of a datagram is queued: a syslog message without the
        trailing line end and NUL some senders add; a NetFlow export whole."""
        return datagram if self._netflow else strip_datagram(datagram)

    def enqueue(
        self, data: bytes, address: IPAddress, transport: Transport, source: str | None = None
    ) -> None:
        """Queue one datagram's message, or drop and count it if there is no room."""
        if self.offer(data, address, transport, None, source):
            return
        self._counters["ring_overflow"] += 1
        if self._throttle.allow("ring_overflow"):
            _LOGGER.warning(
                "%s on port %s is arriving faster than it can be processed; %ss are being dropped",
                self._title,
                self.spec.port,
                self._unit,
            )

    def _schedule(self) -> None:
        if not self._scheduled and not self._closed:
            self._scheduled = True
            self._loop.call_soon(self._process)

    # --- processing ----------------------------------------------------------

    def _process(self) -> None:
        self._scheduled = False
        if self._closed:
            return
        budget = self._budget
        budget.start()
        self._counters["portions"] += 1
        try:
            while self._ring and not budget.exhausted:
                budget.spend(self._route_safely(self._ring.pop()))
            self._deliver()
        finally:
            # Whatever went wrong above, the listener keeps going: work
            # left is scheduled again and TCP never stays paused.
            if self._ring:
                self._counters["portions_budget_exhausted"] += 1
                self._schedule()
            self._drain_backlogs()
            if self._backlogged:
                self._schedule()  # framing goes on, a portion per turn
            if self._paused and not self._backlogged and self._ring.used_bytes <= self._low_water:
                self._resume_tcp()

    def flush(self) -> None:
        """Process and deliver everything queued, ignoring the budget.

        Synchronous, for tests that drive a listener step by step; the
        hub closes with :meth:`drain`, which keeps to the budget.
        """
        while not self._closed:
            self._release_held()
            self._drain_backlogs()
            if not (self._ring or self._backlogged or any(c.held for c in self._connections)):
                break
            while self._ring:
                self._route_safely(self._ring.pop())
        self._deliver(force=True)

    async def drain(self) -> None:
        """Process and deliver what is queued now, one budgeted portion per
        loop turn, so that a full ring does not block the loop on close.

        Only messages received before the call count: while other
        subscriptions keep the port busy, new messages would otherwise
        keep a closing subscription waiting for ever.
        """
        if self._kernel_inode is not None:
            await self.update_kernel_drops()
        self._release_held()
        # Connections that still frame what they had read hold back its last
        # line when they are done.
        framing = list(self._backlogged)
        owed = len(self._ring) + sum(c.held for c in self._backlogged)
        while not self._closed and (self._ring or self._backlogged or framing):
            if owed <= 0:
                if not self._backlogged and not framing:
                    break
                # A connection still frames what it had read. Every
                # connection pauses while one is backlogged, so this ends.
                owed = len(self._ring) + sum(c.held for c in self._backlogged)
            self._drain_backlogs()
            for connection in [c for c in framing if c not in self._backlogged]:
                framing.remove(connection)
                connection.release()
                owed = max(owed, len(self._ring))
            budget = self._budget
            budget.start()
            while self._ring and owed > 0 and not budget.exhausted:
                budget.spend(self._route_safely(self._ring.pop()))
                owed -= 1
            await asyncio.sleep(0)
        self._deliver(force=True)

    def _release_held(self) -> None:
        """Queue the lines that connections hold back to see what follows."""
        for connection in list(self._connections):
            connection.release()

    def backlogged(self, connection: _TcpConnection) -> None:
        """``connection`` holds messages the ring had no room for."""
        if connection not in self._backlogged:
            self._backlogged.append(connection)
        self._pause_tcp()
        # A portion may have framed nothing (only empty or bad frames):
        # the next portion is framed in the next turn all the same.
        self._schedule()

    def _drain_backlogs(self) -> None:
        for connection in list(self._backlogged):
            if connection.drain():
                self._backlogged.remove(connection)

    def _route_safely(self, item: _Pending) -> int:
        """Route one message or export; a bug loses it, counted, not the rest.

        Returns the work it took in budget units: one per message or flow.
        """
        try:
            if self._netflow:
                return self._route_netflow(item)
            self._route(item)
        except Exception:
            self._counters["internal_errors"] += 1
            if self._throttle.allow("internal_errors"):
                _LOGGER.exception(
                    "%s %s on port %s could not be routed", self._title, self._unit, self.spec.port
                )
        return 1

    def _accepting(self, address: IPAddress, text: str) -> list[_Member]:
        targets = self._routes.get(text)
        if targets is None:
            targets = [m for m in self._members if address in m.allowlist]
            if len(self._routes) >= ADMISSION_CACHE:
                self._routes.clear()
            self._routes[text] = targets
        return targets

    def _targets(self, item: _Pending) -> list[_Member]:
        targets = self._accepting(item.address, item.source)
        if not targets:
            # The subscription that accepted it left, or changed its sources.
            self._counters["unrouted"] += 1
        return targets

    def _route_netflow(self, item: _Pending) -> int:
        # Decoded even if nobody takes it any more (rare: a subscription
        # left after admission), so that its sequence number is not
        # later mistaken for lost flows.
        exporter = item.source
        decoder = cast(NetflowDecoder, self._decoder)
        # Before each export, not only at each maintenance turn: what is
        # stamped after a step must not be moved by it.
        self._note_clock_step(decoder)
        began = time.perf_counter()
        export = decoder.decode(item.data, exporter=exporter, received_at=item.received_at)
        if isinstance(export, Refusal):
            # The exporter is known: only the subscriptions that take it
            # lost the datagram, as for oversize ones.
            self.count_loss(str(export), item.address)
            self._exporters.refused(exporter, item.received_at)
            return 1
        self._exporters.observe(exporter, export, item.received_at, time.perf_counter() - began)
        flows = export.records
        counters = self._counters
        counters["flows"] += len(flows)
        # An exporter numbers flows or exports; the two are never added.
        by_exports = export.numbering is Numbering.EXPORTS
        unit = "exports" if by_exports else "flows"
        counters[f"{unit}_missing"] += export.missing
        counters[f"{unit}_recovered"] += export.recovered
        counters["out_of_order"] += export.out_of_order
        counters["exporter_restarts"] += export.restarted
        counters["sequence_outliers"] += export.outlier
        counters["exporters_crowded"] += export.crowded
        counters["trailing_bytes"] += bool(export.trailing_bytes)
        counters["exporter_clock_off"] += export.clock_off
        counters["option_records"] += export.options
        counters["templates_learned"] += export.templates_learned
        counters["missing_template"] += export.missing_template
        counters["records_capped"] += export.capped
        counters["records_truncated"] += export.records_truncated
        counters["templates_churned"] += export.templates_churned
        counters["exports_unlearned"] += export.unlearned
        counters["flow_times_out_of_range"] += export.times_out_of_range
        # A v9 or IPFIX record may carry long text and octet arrays (as hex,
        # twice their size): charged by the datagram it came from, too.
        cost = len(flows) * FLOW_RECORD_BYTES
        if export.version != 5:  # noqa: PLR2004 -- the version
            cost += EXTRA_FIELD_BYTES * sum(len(flow._extra) for flow in flows)
        if export.version != 5 and flows:  # noqa: PLR2004 -- the version
            cost = max(cost, 4 * len(item.data))
        now = self._clock()
        for member in self._targets(item):
            _seen(member, exporter, now)
            if export.version not in member.versions:
                member.filtered += len(flows)
                continue
            member.pending.extend(flows)
            member.pending_bytes += cost
            member.gap_total += export.missing - export.recovered
            if now - self._started_at > TEMPLATE_GRACE:
                member.missing_template_total += export.missing_template
            unread = export.missing_template + export.capped + export.records_truncated
            if unread:
                member.undecoded[exporter] = member.undecoded.get(exporter, 0) + unread
            member.churned_total += export.templates_churned
            member.unlearned_total += export.unlearned
            member.outlier_total += export.outlier + export.crowded
            if export.missing:
                missing = member.missing_exports if by_exports else member.missing
                missing[exporter] = missing.get(exporter, 0) + export.missing
            if export.recovered:
                recovered = member.recovered_exports if by_exports else member.recovered
                recovered[exporter] = recovered.get(exporter, 0) + export.recovered
        # An export of no flows still cost a decode and a sequence check;
        # options records, templates and data sets (a lookup each, even
        # when empty) cost a decode like flows.
        return max(1, len(flows) + export.options + export.templates_seen + export.data_sets)

    def _route(self, item: _Pending) -> None:
        targets = self._targets(item)
        if not targets:
            return
        if len(targets) == 1:
            self._route_one(item, targets[0])
            return
        # Decoded once per distinct set of options, and read by each
        # parser once on top of that.
        decoded: dict[tuple[object, ...], SyslogMessage] = {}
        parsed: dict[tuple[object, ...], _Decoded] = {}
        # Clock samples by message, worked out once for all subscriptions.
        samples: dict[int, float | None] = {}
        counted = False
        now = self._clock()
        for member in targets:
            subscription = member.subscription
            key = (
                id(member.zone),
                subscription.keep_raw,
                subscription.legacy_encoding,
                subscription.strip_control,
            )
            message = decoded.get(key)
            if message is None:
                message, problems = decode_syslog(
                    item.data,
                    source=item.source,
                    transport=item.transport,
                    received_at=item.received_at,
                    zone=member.zone,
                    keep_raw=subscription.keep_raw,
                    legacy_encoding=subscription.legacy_encoding,
                    strip_control=subscription.strip_control,
                    tls_peer=item.peer,
                    maybe_spliced=item.spliced,
                )
                decoded[key] = message
                if not counted:
                    counted = True
                    for problem in problems:
                        self._counters[str(problem)] += 1
            parser_key = (*key, id(subscription.parser))
            entry = parsed.get(parser_key)
            if entry is None:
                entry = _parse(message, subscription.parser, member.zone, cut=item.cut)
                parsed[parser_key] = entry
            message, failed, duplicates, partial = entry
            _seen(member, message.source, now)
            if message.timestamp is not None:
                if id(message) not in samples:
                    samples[id(message)] = _offset_of(message)
                _clock_sample(member, message.source, samples[id(message)], now)
            member.parse_errors += failed
            member.duplicate_keys += duplicates
            member.parse_partial += partial
            if subscription._wants(message.severity):
                member.pending.append(message)
                member.pending_bytes += len(item.data)
            else:
                member.filtered += 1

    def _route_one(self, item: _Pending, member: _Member) -> None:
        """:meth:`_route` for a sender only one subscription takes, the
        usual case: no tables of what was decoded for whom."""
        subscription = member.subscription
        message, problems = decode_syslog(
            item.data,
            source=item.source,
            transport=item.transport,
            received_at=item.received_at,
            zone=member.zone,
            keep_raw=subscription.keep_raw,
            legacy_encoding=subscription.legacy_encoding,
            strip_control=subscription.strip_control,
            tls_peer=item.peer,
            maybe_spliced=item.spliced,
        )
        for problem in problems:
            self._counters[str(problem)] += 1
        parser = subscription.parser
        if parser is not None:
            message, failed, duplicates, partial = _parse(
                message, parser, member.zone, cut=item.cut
            )
            member.parse_errors += failed
            member.duplicate_keys += duplicates
            member.parse_partial += partial
        now = self._clock()
        source = message.source
        _seen(member, source, now)
        if message.timestamp is not None:
            _clock_sample(member, source, _offset_of(message), now)
        if subscription._wants(message.severity):
            member.pending.append(message)
            member.pending_bytes += len(item.data)
        else:
            member.filtered += 1

    def _deliver(self, *, force: bool = False) -> None:
        now = self._clock()
        due_next: float | None = None
        for member in list(self._members):
            # Missing flows alone are news too: an export of no flows can
            # reveal a gap.
            if (
                not (
                    member.pending
                    or member.missing
                    or member.missing_exports
                    or member.recovered
                    or member.recovered_exports
                    or member.undecoded
                    # Losses are news even when nothing else came: every
                    # message may have been lost, or filtered.
                    or self._new_losses(member)
                )
                or not member.active
            ):
                continue
            due = member.last_delivery + DELIVERY_INTERVAL
            if not (
                force
                or now >= due
                or len(member.pending) >= MAX_BATCH
                or member.pending_bytes >= MAX_BATCH_BYTES
            ):
                due_next = due if due_next is None else min(due_next, due)
                continue
            pending = member.pending
            member.pending = []
            member.pending_bytes = 0
            member.last_delivery = now
            # One portion of work can route more than MAX_BATCH messages
            # (an export carries up to 30 flows): split, so that no batch
            # holds more. Losses and gaps go with the first.
            for start in range(0, max(len(pending), 1), MAX_BATCH):
                if member not in self._members:
                    # A callback closed its own subscription: the rest
                    # is discarded as remove() discards what waits.
                    rest = len(pending) - start
                    member.discarded += rest
                    key = "flows_discarded_on_close" if self._netflow else "discarded_on_close"
                    self._counters[key] += rest
                    break
                messages = tuple(pending[start : start + MAX_BATCH])
                batch: Batch | FlowBatch
                if self._netflow:
                    batch = FlowBatch(
                        messages,
                        self._losses_since(member),
                        MappingProxyType(member.missing),
                        MappingProxyType(member.missing_exports),
                        MappingProxyType(member.recovered),
                        MappingProxyType(member.recovered_exports),
                        MappingProxyType(member.undecoded),
                    )
                    member.missing, member.missing_exports = {}, {}
                    member.recovered, member.recovered_exports = {}, {}
                    member.undecoded = {}
                else:
                    batch = Batch(messages, self._losses_since(member))
                self._call(member, batch)

        if due_next is not None and not self._closed:
            at = self._loop.time() + max(0.0, due_next - self._clock())
            if self._delivery_timer is not None and at < self._delivery_at:
                # A batch became due before the one the timer waits for.
                self._delivery_timer.cancel()
                self._delivery_timer = None
            if self._delivery_timer is None:
                self._delivery_at = at
                self._delivery_timer = self._loop.call_at(at, self._delivery_due)

    def _call(self, member: _Member, batch: Batch | FlowBatch) -> None:
        subscription = member.subscription
        callback = cast(
            Callable[[Batch | FlowBatch], object],
            subscription.on_flows if self._netflow else subscription.on_batch,
        )
        started = self._clock()
        try:
            result = callback(batch)
            if inspect.iscoroutine(result):
                # validate() refuses coroutine functions; an object
                # whose __call__ hides one is caught here.
                result.close()
                raise TypeError("the callback returned a coroutine; it must be synchronous")
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException:  # a consumer's bug must not stop the listener;
            # a CancelledError from a synchronous callback is its own bug too
            member.callback_errors += 1
            if self._throttle.allow(f"callback:{member.subscription.owner}"):
                _LOGGER.exception(
                    "%s callback of %s failed", self._title, member.subscription.owner
                )
        elapsed = self._clock() - started
        member.batches += 1
        member.delivered += len(batch)
        member.callback_seconds_total += elapsed
        member.callback_seconds_max = max(member.callback_seconds_max, elapsed)
        if elapsed >= SLOW_CALLBACK and self._throttle.allow(f"slow:{member.subscription.owner}"):
            _LOGGER.warning(
                "%s callback of %s took %.0f ms; callbacks should only count and buffer",
                self._title,
                member.subscription.owner,
                elapsed * 1000,
            )

    def _delivery_due(self) -> None:
        self._delivery_timer = None
        self._deliver()

    def _loss(self, name: str) -> int:
        return self._counters[name]

    def _member_loss(self, member: _Member, name: str) -> int:
        if name in SENDER_LOSSES:
            return member.sender_losses.get(name, 0)
        return self._counters[name]

    def _new_losses(self, member: _Member) -> bool:
        seen = member.losses_seen
        return any(
            self._member_loss(member, name) != seen.get(name, 0) for name in self._loss_names
        )

    def _losses_since(self, member: _Member) -> Mapping[str, int]:
        losses: dict[str, int] = {}
        for name in self._loss_names:
            now = self._member_loss(member, name)
            if now != member.losses_seen.get(name, 0):
                losses[name] = now - member.losses_seen.get(name, 0)
                member.losses_seen[name] = now
        return MappingProxyType(losses)

    # --- TCP back-pressure and connections -----------------------------------

    @property
    def ring_used(self) -> int:
        return self._ring.used_bytes

    @property
    def high_water(self) -> int:
        return self._high_water

    def pause_tcp(self) -> None:
        self._pause_tcp()

    def _pause_tcp(self) -> None:
        if self._paused:
            return
        self._paused = True
        self._counters["paused_reading"] += 1
        for connection in self._connections:
            connection.pause()

    def _resume_tcp(self) -> None:
        self._paused = False
        for connection in self._connections:
            connection.resume()

    @property
    def max_connections(self) -> int:
        """The most TCP or TLS connections this listener keeps open."""
        spec = self.spec.max_connections
        return MAX_CONNECTIONS if spec is None else spec

    def connection_opened(self, connection: _TcpConnection, source: IPAddress) -> bool:
        """Whether ``connection`` from ``source`` may stay open.

        A connection that only holds a slot gives it up to the new one (see
        EVICT_AFTER); one that has delivered is never pushed out by a stranger.
        """
        now = self._clock()
        if not self._connect_allowed(source, now):
            self._counters["connections_rate_limited"] += 1
            if self._throttle.allow("connections_rate_limited"):
                _LOGGER.warning(
                    "Syslog %s port %s refused connections from %s: more than %s per second",
                    self.spec.transport.upper(),
                    self.spec.port,
                    source,
                    CONNECT_RATE,
                )
            return False
        limit = self.max_connections
        per_source = min(MAX_CONNECTIONS_PER_SOURCE, limit)
        # Who would make room is decided first, and only pushed out if the
        # new connection is then taken: a refused one costs nobody a slot.
        victims: list[_TcpConnection] = []
        refused = False
        own = [c for c in self._connections if c.source == source]
        if len(own) >= per_source:
            quiet = min(own, key=lambda c: c.last_activity)
            if now - quiet.last_activity >= EVICT_AFTER:
                victims.append(quiet)
            else:
                refused = True
        if not refused and len(self._connections) - len(victims) >= limit:
            others = [c for c in self._connections if c not in victims]
            unused = [c for c in others if c.messages == 0 and now - c.opened_at >= EVICT_AFTER]
            silent = [c for c in others if now - c.last_activity >= GIVE_WAY_AFTER]
            if unused:
                victims.append(min(unused, key=lambda c: c.opened_at))
            elif silent:
                victims.append(min(silent, key=lambda c: c.last_activity))
                self._counters["connections_gave_way"] += 1
            else:
                refused = True
        if refused:
            self._count_trouble("connections_rejected", source)
            if self._throttle.allow("connections_rejected"):
                _LOGGER.warning(
                    "Syslog %s port %s refused a connection: limit of %s in total, %s per sender",
                    self.spec.transport.upper(),
                    self.spec.port,
                    limit,
                    per_source,
                )
            return False
        for victim in victims:
            self._evict(victim)
        self._connections.add(connection)
        self._counters["connections_accepted"] += 1
        self._counters["connections_open"] = len(self._connections)
        if self._paused:
            connection.pause()
        return True

    def _connect_allowed(self, source: IPAddress, now: float) -> bool:
        tokens, then = self._connect_tokens.get(source, (float(CONNECT_BURST), now))
        tokens = min(float(CONNECT_BURST), tokens + (now - then) * CONNECT_RATE)
        if tokens < 1.0:
            self._connect_tokens[source] = (tokens, now)
            return False
        if len(self._connect_tokens) >= ADMISSION_CACHE and source not in self._connect_tokens:
            self._connect_tokens.clear()  # bounded; admitted senders only
        self._connect_tokens[source] = (tokens - 1.0, now)
        return True

    def _evict(self, connection: _TcpConnection) -> None:
        self._connections.discard(connection)
        connection.abort()
        self._counters["connections_evicted"] += 1
        self._counters["connections_open"] = len(self._connections)

    def connection_closed(self, connection: _TcpConnection) -> None:
        self._connections.discard(connection)
        self._counters["connections_open"] = len(self._connections)

    # --- maintenance ---------------------------------------------------------

    def _schedule_maintenance(self) -> None:
        if not self._closed:
            self._maintenance = self._loop.call_later(MAINTENANCE_INTERVAL, self._maintain)

    def _advance_clock(self, seconds: float) -> None:
        """Move this listener's monotonic clock ``seconds`` ahead (tests,
        through :func:`aio_syslog_netflow.testing.advance_clock`)."""
        clock = self._clock

        def advanced() -> float:
            return clock() + seconds

        self._clock = advanced

    def _maintain(self) -> None:
        # The next turn is scheduled whatever happens: a bug in one step
        # must not end health samples, idle checks and reloads for good.
        try:
            for member in self._members:
                member.samples.append(self._sample(member))
            if self._kernel_inode is not None and (
                self._maintenance_task is None or self._maintenance_task.done()
            ):
                self._maintenance_task = self._loop.create_task(self.update_kernel_drops())
            if self._trust_pending:
                self._check_pending_trust()
            if self.spec.tls is not None and (self._tls_task is None or self._tls_task.done()):
                self._tls_task = self._loop.create_task(self.reload_tls())
            if self._decoder is not None:
                self._note_clock_step(self._decoder)
                self._decoder.templates.expire(self._wall())
        except Exception:
            self._counters["internal_errors"] += 1
            if self._throttle.allow("internal_errors"):
                _LOGGER.exception("Maintenance of the listener on port %s failed", self.spec.port)
        finally:
            self._schedule_maintenance()

    def _note_clock_step(self, decoder: NetflowDecoder) -> None:
        offset = self._wall() - self._clock()
        if self._wall_offset is None:
            self._wall_offset = offset
        elif abs(offset - self._wall_offset) > CLOCK_STEP:
            # The wall clock was set (NTP's first sync on a board without
            # a real-time clock): templates did not age.
            decoder.templates.shift(offset - self._wall_offset)
            self._wall_offset = offset

    async def reload_tls(self, *, fresh: bool = False) -> bool:
        """Load the certificate again if its files changed; ``True`` if it was.
        With ``fresh``, unchanged files too: a new context holds none of
        the sessions that senders could resume.

        New connections get the new context; open ones keep theirs. A
        renewal that cannot be loaded (a half-written file, a key that no
        longer fits) is counted and logged, and the old context stays.
        """
        settings = self.spec.tls
        if settings is None:
            return False
        stamps = await self._loop.run_in_executor(None, file_stamps, settings)
        changed = stamps != self._tls_stamps
        if not changed and not fresh:
            return False
        try:
            context = await self._loop.run_in_executor(None, load_context, settings)
        except ConfigError as error:
            self._counters["tls_reload_failures"] += 1
            if self._throttle.allow("tls_reload_failures"):
                _LOGGER.warning(
                    "Syslog on TLS port %s keeps its certificate%s: the changed files cannot be "
                    "loaded (%s)",
                    self.spec.port,
                    ", client CA and revocation list" if settings._trust_files() else "",
                    error,
                )
            return False
        if not changed:
            if not self._closed:
                self.tls_context = context
            return False
        deadlines = await self._loop.run_in_executor(None, read_deadlines, settings.crl)
        revoked: Revoked | None = frozenset()
        if settings.crl is not None:
            revoked = await self._loop.run_in_executor(None, read_revoked, settings.crl)
        anchors = await self._loop.run_in_executor(None, trusted_certificates, context, settings)
        if self._closed:
            return False
        # Taken only once loaded, so a failed attempt is tried again at the
        # next maintenance, when the renewal may be complete.
        trust = len(settings._trust_files())
        new_trust = trust > 0 and stamps[-trust:] != self._tls_stamps[-trust:]
        self._tls_stamps = stamps
        self.tls_context = context
        self._tls_deadlines = deadlines
        self._counters["tls_reloads"] += 1
        _LOGGER.info("Syslog on TLS port %s loaded its renewed certificate", self.spec.port)
        if new_trust and revoked is None:
            # ssl loaded the list, so new connections are checked; for the
            # open ones no list says which are revoked: they all go.
            self._counters["tls_crl_unreadable"] += 1
            if self._throttle.allow("tls_crl_unreadable"):
                _LOGGER.warning(
                    "Syslog on TLS port %s closes its open connections: its revocation list "
                    "cannot be read for them (more than %s entries, or not PEM)",
                    self.spec.port,
                    f"{MAX_REVOKED:,}",
                )
        if new_trust:
            # Open connections were let in by the old client CA. Those whose
            # verified chain holds a certificate the new CA file still has
            # stay: closing them could silence a sender that does not
            # connect again. The others reconnect under the new trust.
            self._trust = (anchors, revoked)
            self._trust_pending = {c for c in self._connections if c.context is not context}
            self._check_pending_trust()
        return True

    def _check_trust(self, connection: _TcpConnection) -> None:
        """Keep ``connection`` only if the current client CA still holds a
        certificate of its chain and the current CRL does not revoke it."""
        anchors, revoked = self._trust
        context = self.tls_context
        if anchors.isdisjoint(connection.chain()):
            connection.close()
            self._counters["tls_closed_for_new_client_ca"] += 1
        elif revoked is None or (revoked and connection.chain_ids() & revoked):
            # ssl checks the list only in the handshake: without
            # this, a revoked sender would keep sending.
            connection.close()
            self._counters["tls_closed_revoked"] += 1
            if self._throttle.allow("tls_closed_revoked"):
                _LOGGER.warning(
                    "Syslog on TLS port %s closed the connection of %s: its certificate is revoked",
                    self.spec.port,
                    connection.source,
                )
        else:
            connection.context = context
            self._counters["tls_kept_for_new_client_ca"] += 1

    def _check_pending_trust(self) -> None:
        """Check the connections the old trust let in. One in its handshake
        has no chain to read yet: it is checked at the next maintenance."""
        for connection in list(self._trust_pending):
            if connection not in self._connections:
                self._trust_pending.discard(connection)  # closed meanwhile
            elif not connection.handshaking:
                self._trust_pending.discard(connection)
                self._check_trust(connection)

    def handshake_started(self, task: asyncio.Task[None]) -> None:
        self._handshakes.add(task)
        task.add_done_callback(self._handshakes.discard)

    def tls_on_plain_port(self, source: IPAddress | None) -> None:
        """A sender speaks TLS to a plain TCP port: nothing it sends can be
        read, so the connection is closed (it would only bring binary
        "messages")."""
        self.count_loss("tls_on_plain_port", source)
        if self._throttle.allow("tls_on_plain_port"):
            _LOGGER.warning(
                "%s speaks TLS to plain TCP port %s: turn TLS off on the sender, or "
                "listen with Transport.TLS",
                source,
                self.spec.port,
            )

    def fingerprint_rejected(self, source: IPAddress, peer: TlsPeer | None) -> None:
        """A sender's certificate is valid but not one of the pinned ones."""
        self._count_trouble("tls_fingerprint_rejected", source)
        if self._throttle.allow("tls_fingerprint_rejected"):
            _LOGGER.warning(
                "%s on TLS port %s presented a certificate that is not pinned (SHA-256 %s); "
                "add it to tls.client_fingerprints if it is yours",
                source,
                self.spec.port,
                "none" if peer is None else peer.fingerprint,
            )

    def remember_chain(
        self, context: ssl.SSLContext, connection: _TcpConnection, fingerprint: str
    ) -> None:
        """Keep what a full TLS 1.2 handshake checked: OpenSSL checks
        nothing of it again when the sender resumes the session."""
        chain = connection.chain()
        verified = self._verified.setdefault(context, {})
        verified.pop(fingerprint, None)
        if len(verified) >= MAX_VERIFIED:
            del verified[next(iter(verified))]  # the oldest
        until = valid_until(chain, self._tls_deadlines, whole=checks_whole_chain(context))
        verified[fingerprint] = _Verified(chain, until)

    def resumed_chain(self, context: ssl.SSLContext, fingerprint: str) -> tuple[bytes, ...] | None:
        """The chain checked when the resumed session began; None if a full
        handshake would not pass any more, or that cannot be told."""
        verified = self._verified.get(context, {}).get(fingerprint)
        if verified is None or self._wall() >= verified.until:
            return None
        return verified.chain

    def resumed_refused(self, source: IPAddress) -> None:
        """A sender goes on with a TLS 1.2 session that is no longer good."""
        self._count_trouble("tls_resumed_refused", source)
        if self._tls_task is None or self._tls_task.done():
            self._tls_task = self._loop.create_task(self.reload_tls(fresh=True))
        if self._throttle.allow("tls_resumed_refused"):
            _LOGGER.warning(
                "%s resumed a TLS session on port %s and was refused: its certificate, one of "
                "its chain or the revocation list has expired since the session began, or more "
                "than %s certificates use the port",
                source,
                self.spec.port,
                MAX_VERIFIED,
            )

    def not_reading(self, source: IPAddress | None) -> None:
        """A sender makes TLS answer it and never reads the answers."""
        self._counters["connections_not_reading"] += 1
        if self._throttle.allow("connections_not_reading"):
            _LOGGER.warning(
                "Closed the connection of %s on port %s: it asks for TLS answers and does not "
                "read them",
                source,
                self.spec.port,
            )

    def handshake_failed(self, source: IPAddress, error: BaseException) -> None:
        self._count_trouble("tls_handshake_failures", source)
        if self._throttle.allow("tls_handshake_failures"):
            if isinstance(error, TimeoutError | ConnectionAbortedError):
                reason = "timed out"
            else:  # a reset has no text of its own
                reason = str(error) or type(error).__name__
            _LOGGER.warning(
                "TLS handshake with %s on port %s failed: %s", source, self.spec.port, reason
            )

    async def _read_kernel_drops(self) -> int | None:
        inode = self._kernel_inode
        if inode is None:
            return None
        return await self._loop.run_in_executor(None, read_drops, inode)

    async def update_kernel_drops(self) -> None:
        """Read the kernel's drop count for the UDP socket (Linux)."""
        drops = await self._read_kernel_drops()
        if drops is not None and not self._closed:
            # The kernel's count is 32 bits (printed signed): it wraps.
            # Added up by differences, so the counter never goes down; a
            # count that fell (it should not) is taken as the new base.
            drops %= _U32
            step = (drops - self._kernel_base) % _U32
            self._kernel_base = drops
            if 0 < step < _U32 // 2:
                self._counters["kernel_drops"] += step
                self._schedule()  # delivered even if no message follows

    # --- statistics ----------------------------------------------------------

    def stats(self) -> dict[str, Any]:
        stats: dict[str, Any] = dict(self._counters)
        stats["ring_bytes"] = self._ring.used_bytes
        stats["ring_senders"] = self._ring.owners
        stats["ring_fair_share_refusals"] = self._ring.fair_refusals
        stats["rcvbuf_effective"] = self._rcvbuf
        stats["rmem_max"] = self._rmem_max
        if self._kernel_inode is None:
            stats["kernel_drops"] = None
        if self._decoder is not None:
            stats["exporters"] = len(self._decoder.tracker)
            stats["exporters_evicted"] = self._decoder.tracker.evicted
            stats["exporters_learning"] = self._decoder.tracker.learning
            store = self._decoder.templates.store
            stats["templates"] = len(store)
            stats["templates_evicted"] = store.evicted
            stats["templates_rejected"] = store.rejected
            stats["templates_redefined"] = store.redefined
            stats["templates_held_back"] = store.held_back
            stats["templates_refused"] = store.refused
            stats["templates_conflicted"] = store.conflicted
            stats["templates_expired"] = store.expired
            stats["option_contexts_evicted"] = self._decoder.templates.contexts_evicted
            stats["option_contexts_expired"] = self._decoder.templates.contexts_expired
            stats["options_held_back"] = self._decoder.templates.options_held_back
            stats["options_conflicted"] = self._decoder.templates.options_conflicted
            stats["options_churned"] = self._decoder.templates.options_churned
            stats["options_scoped"] = self._decoder.templates.options_scoped
        return stats

    # --- NetFlow templates ---------------------------------------------------

    def _templates(self) -> TemplateDecoder:
        if self._decoder is None:
            raise PayloadError("templates exist on NetFlow ports only")
        return self._decoder.templates

    def export_templates(self, member: _Member) -> dict[str, Any]:
        return self._templates().export_state(_accepted_by(member), self._wall())

    def exporters(self, member: _Member) -> dict[str, ExporterStats]:
        if not self._netflow:
            raise PayloadError("exporters exist on NetFlow ports only")
        templates: dict[str, int] = {}
        for exporter, _domain, _tid in self._templates().store.templates:
            templates[exporter] = templates.get(exporter, 0) + 1
        return self._exporters.snapshot(_accepted_by(member), templates)

    def import_templates(self, member: _Member, state: object) -> int:
        templates = self._templates()
        try:
            return templates.import_state(state, _accepted_by(member), self._wall())
        except ValueError as error:
            raise ConfigError("templates", str(error)) from None

    # --- health --------------------------------------------------------------

    def _sample(self, member: _Member) -> Sample:
        counters = self._counters
        get = counters.get
        troubles = member.sender_troubles
        # NetFlow gaps and missing templates of this subscription's own
        # exporters: another subscription's exporter is not its problem.
        missing = member.gap_total if self._netflow else 0
        return Sample(
            at=self._clock(),
            losses=sum(self._member_loss(member, name) for name in self._loss_names),
            delivered=member.delivered,
            filtered=member.filtered,
            batches=member.batches,
            callback_errors=member.callback_errors,
            paused_reading=get("paused_reading", 0),
            # Of this subscription's own senders; pausing stops every
            # connection, so paused_reading is the port's.
            connections_rejected=troubles.get("connections_rejected", 0),
            # A pinned port refusing a certificate is a failed handshake to the sender.
            tls_handshake_failures=troubles.get("tls_handshake_failures", 0)
            + troubles.get("tls_fingerprint_rejected", 0)
            + troubles.get("tls_resumed_refused", 0),
            tls_reload_failures=get("tls_reload_failures", 0),
            missing=missing,
            missing_template=member.missing_template_total,
            templates_churned=member.churned_total,
            exports_unlearned=member.unlearned_total,
            sequence_outliers=member.outlier_total,
        )

    def health(self, member: _Member, *, closed: bool) -> Health:
        now = self._sample(member)
        then = member.samples[0]
        return assess(
            now,
            then,
            closed=closed or self._closed,
            started_at=self._started_at,
            window=now.at - then.at,
            silence=self._silence(member, now.at),
        )

    def _silence(self, member: _Member, now: float) -> tuple[bool, int]:
        """Whether nothing came for ``silent_after``, and how many senders
        that sent before have been quiet that long."""
        after = member.subscription.silent_after
        if after is None:
            return False, 0
        if member.heard_at is None:
            return now - member.joined_at >= after, 0
        quiet = sum(1 for at in member.last_seen.values() if now - at >= after)
        return now - member.heard_at >= after, quiet

    def last_seen(self, member: _Member) -> dict[str, float]:
        """Each tracked sender's last message or export, wall clock."""
        offset = self._wall() - self._clock()
        return {source: at + offset for source, at in member.last_seen.items()}

    def clock_offsets(self, member: _Member) -> dict[str, float]:
        """Each tracked sender's clock offset estimate, in seconds."""
        if self._netflow:
            raise PayloadError("clock offsets are for syslog ports")
        return {
            source: round(window[1] if window[2] is None else window[2], 3)
            for source, window in member.clock.items()
        }

    def member_stats(self, member: _Member) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "delivered": member.delivered,
            "filtered": member.filtered,
            "pending": len(member.pending),
            "batches": member.batches,
            "callback_errors": member.callback_errors,
            "discarded_on_close": member.discarded,
            "callback_ms_max": round(member.callback_seconds_max * 1000, 3),
            "callback_ms_total": round(member.callback_seconds_total * 1000, 3),
        }
        stats["senders_tracked"] = len(member.last_seen)
        stats["senders_not_tracked"] = member.senders_not_tracked
        stats["senders_replaced"] = member.senders_replaced
        if member.subscription.parser is not None:
            stats["parse_errors"] = member.parse_errors
            stats["parse_partial"] = member.parse_partial
            stats["duplicate_keys"] = member.duplicate_keys
        return stats


#: A decoded message, whether its parser failed (0 or 1), repeated keys,
#: whether it read only part of the line (0 or 1).
_Decoded = tuple[SyslogMessage, int, int, int]


def _parse(
    message: SyslogMessage, parser: parsers.Parser | None, zone: tzinfo, *, cut: bool = False
) -> _Decoded:
    """``message`` with what ``parser`` reads from it. A line the parser
    cannot read, or one with a syslog header where the device sends none,
    is delivered as it is and counted. A message the framer ``cut`` to
    the limit has its fields marked partial: its last value, or more,
    is missing."""
    if parser is None:
        return message, 0, 0, 0
    if message.format is not Format.NONE and not parser._header:  # noqa: SLF001
        return message, 1, 0, 0
    try:
        parsed = parser._parse(_text(message, parser), zone)  # noqa: SLF001 -- our own parsers
    except ParseError:
        return message, 1, 0, 0
    return (
        with_fields(
            message,
            parsed.fields,
            parser.name,
            parsed.timestamp or message.timestamp,
            # Without a syslog header, the device names itself.
            message.hostname or _device_name(parsed.fields),
            parsed.partial or cut,
            parsed.repeated,
        ),
        0,
        parsed.duplicates,
        int(parsed.partial or cut),
    )


def _text(message: SyslogMessage, parser: parsers.Parser) -> str:
    """What the parser reads: the text, for some with the program's name."""
    if message.app_name is None or not parser._whole:  # noqa: SLF001
        return message.msg
    procid = "" if message.procid is None else f"[{message.procid}]"
    return f"{message.app_name}{procid}: {message.msg}"


#: What a host name may be: printable ASCII without spaces, as in RFC 5424.
_HOST_NAME = re.compile(r"[!-~]{1,255}", re.ASCII)


def _device_name(fields: Mapping[str, str]) -> str | None:
    """The line's ``device_name`` if it can be a host name."""
    name = fields.get("device_name")
    return name if name and _HOST_NAME.fullmatch(name) else None


#: Bytes read beyond the largest datagram: room for a trailing CR LF (or
#: NUL) after a syslog message of the largest size, plus one to tell a
#: datagram that was cut.
_READ_SLACK = 3


class _UdpProtocol(asyncio.DatagramProtocol):
    """Takes the datagram asyncio read, then reads on while more are waiting.

    asyncio reads one datagram per loop turn. Under load the socket buffer
    fills faster than that, so each wake-up also drains up to
    ``READ_BURST`` further datagrams straight from the non-blocking socket.
    """

    __slots__ = ("_listener", "_sock", "lost")

    def __init__(self, listener: Listener, sock: socket.socket) -> None:
        self._listener = listener
        self._sock = sock
        self.lost: asyncio.Future[None] = listener._loop.create_future()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.lost.done():
            self.lost.set_result(None)

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self._take(data, addr)
        recvfrom = self._sock.recvfrom
        size = self._listener.max_datagram + _READ_SLACK
        for _ in range(READ_BURST):
            try:
                data, addr = recvfrom(size)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                # As asyncio does: an ICMP error from an earlier send
                # surfaces here; the next read goes on.
                self._listener.count("socket_errors")
                return
            self._take(data, addr)

    def _take(self, data: bytes, addr: tuple[Any, ...]) -> None:
        listener = self._listener
        listener.count("rx_datagrams")
        listener.count("rx_bytes", len(data))
        sender = listener.admit_sender(addr[0])
        if sender is None:
            listener.count("rejected_acl")
            return
        source, text = sender
        # A syslog message of the largest size still fits with the CR LF or
        # NUL some senders append; a read that filled the slack was cut.
        prepared = listener.prepare(data)
        limit = listener.max_datagram
        if len(data) >= limit + _READ_SLACK or len(prepared) > limit:
            listener.count_loss("oversize", source)
            return
        listener.enqueue(prepared, source, Transport.UDP, text)

    def error_received(self, exc: Exception) -> None:
        self._listener.count("socket_errors")


#: A TLS record carrying a handshake (a ClientHello) starts with these.
_TLS_HANDSHAKE = b"\x16\x03"

#: Keepalive options by name; TCP_KEEPALIVE is macOS's name for the idle time.
_KEEPALIVE = (
    ("TCP_KEEPIDLE", KEEPALIVE_IDLE),
    ("TCP_KEEPALIVE", KEEPALIVE_IDLE),
    ("TCP_KEEPINTVL", KEEPALIVE_INTERVAL),
    ("TCP_KEEPCNT", KEEPALIVE_COUNT),
)


def _keep_alive(sock: socket.socket) -> None:
    """Turn keepalive on with short timings; each option is tried on its
    own, so a system that refuses one still gets the others."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:  # pragma: no cover - a socket that refuses keeps working
        return
    # Systems wait two hours by default before the first probe.
    for name, value in _KEEPALIVE:
        option = getattr(socket, name, None)
        if option is None:
            continue
        try:
            sock.setsockopt(socket.IPPROTO_TCP, option, value)
        except OSError:
            continue


#: Seconds the last line of a Sophos firewall is held to see how the next
#: one starts. The rest of a split line leaves the firewall in the same
#: write; it comes apart from it only if TCP cuts the write into segments,
#: and Linux delays the acknowledgement the second one may wait for by at
#: most 40 ms (TCP_DELACK_MIN).
SPLICE_HOLD = 0.1
#: The same once the next line has begun: a lost segment is sent again
#: after 200 ms (TCP_RTO_MIN) or more. Also how long a stream that begins
#: inside a line does not tell how its sender's lines start.
SPLICE_HOLD_BEGUN = 1.0
#: Most bytes of TLS answers that may wait for a sender to read them. The
#: listener itself never writes; TLS 1.3 answers a KeyUpdate (some 30 bytes).
UNREAD_ANSWERS = 65_536
#: Most sender certificates whose checked chain is remembered, for TLS 1.2
#: senders that resume a session; the oldest goes first.
MAX_VERIFIED = 256


@dataclass(frozen=True, slots=True)
class _Verified:
    """What the full handshake of a session checked, and until when a
    sender would pass it again."""

    chain: tuple[bytes, ...]
    until: float


class _TcpConnection(asyncio.Protocol):
    """One TCP or TLS connection; frames its stream and feeds the listener.

    On a TLS port the sender is checked against the allowlist and the
    connection limits first, and only then does the handshake start:
    a sender no subscription wants costs no TLS work.
    """

    def __init__(self, listener: Listener) -> None:
        self._listener = listener
        self._kind = listener.spec.transport
        self._transport: asyncio.Transport | None = None
        # The TLS context the connection was let in with.
        self.context: ssl.SSLContext | None = None
        # While the TLS handshake runs, the transport underneath belongs to
        # asyncio's TLS layer: pausing it would stall the handshake. Data
        # that came with the handshake's last flight can reach
        # data_received before the handshake task resumes; it is taken like
        # any other, and a pause asked for meanwhile is applied once the
        # task has the upgraded transport.
        self._handshaking = False
        self._framer = TcpFramer(listener.spec.message_limit)
        # Framed messages, whether each may be spliced, and when it came.
        self._backlog: deque[tuple[bytes, bool, float]] = deque()
        # How the lines of the firewall on this connection start, once a
        # message has told; None before, and if it is no Sophos firewall
        # that frames by line ends.
        self._start: LineStart | None = None
        self._start_known = False
        # The stream began inside a line: until then its rest, which may
        # hold a stranger's lines, tells nothing. The first message after
        # that tells.
        self._unsure_until: float | None = None
        # The last such line, until the next one shows whether it was whole.
        self._last: tuple[bytes, bool, float] | None = None
        self._last_at = 0.0
        self._hold_timer: asyncio.TimerHandle | None = None
        self.source: IPAddress | None = None
        self.source_text: str | None = None
        self.last_activity = 0.0
        self.opened_at = 0.0
        #: When the last complete message came (the opening, before one).
        self.last_message = 0.0
        self.messages = 0
        self._ended = False
        self._cut = 0
        self._resyncs = 0
        self._skipped = 0
        self._first = True
        self._first_bytes = b""
        self._reading = True
        # This side closed or aborted the connection; the reason is
        # counted where that happened.
        self._closed_here = False
        # The stream ended because this side closed it: a last line
        # without its line feed is then cut off, not the sender's last.
        self._cut_off = False
        # With mutual TLS, data that comes before the handshake task has
        # read the sender's certificate (and checked a pin) is held, and
        # taken only once it has: it is the sender's, and may be refused.
        self._held: list[bytes] | None = None
        # The stream ended while its data was held.
        self._held_end = False
        # The sender's verified chain if it resumed a session: ssl has none.
        self._resumed: tuple[bytes, ...] | None = None
        #: The sender's verified certificate, once the handshake is done.
        self.peer: TlsPeer | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)  # noqa: S101 -- asyncio's contract
        self._transport = transport
        self.last_activity = self.opened_at = self.last_message = self._listener._clock()
        peer = transport.get_extra_info("peername")
        source = self._listener.admit(peer[0]) if peer else None
        if source is None:
            self._listener.count("rejected_acl")
            self._closed_here = True
            transport.abort()
            return
        self.source = source
        self.source_text = self._listener.text_of(source)
        if not self._listener.connection_opened(self, source):
            self._closed_here = True
            transport.abort()
            return
        sock = transport.get_extra_info("socket")
        if sock is not None:
            _keep_alive(sock)
        context = self._listener.tls_context
        self.context = context
        if context is not None:
            # Nothing is read in clear; start_tls takes the stream over.
            transport.pause_reading()
            self._handshaking = True
            if self._listener.spec.tls is not None and self._listener.spec.tls.client_ca:
                self._held = []
            task = self._listener._loop.create_task(self._handshake(transport, context, source))
            self._listener.handshake_started(task)

    async def _handshake(
        self, transport: asyncio.Transport, context: ssl.SSLContext, source: IPAddress
    ) -> None:
        listener = self._listener
        try:
            upgraded = await listener._loop.start_tls(
                transport,
                self,
                context,
                server_side=True,
                ssl_handshake_timeout=HANDSHAKE_TIMEOUT,
            )
        except asyncio.CancelledError:
            self._handshaking = False
            self._closed_here = True
            transport.abort()
            listener.connection_closed(self)
            raise
        except Exception as error:  # noqa: BLE001 -- any failure ends this connection only
            # asyncio does not report the end of a connection whose
            # handshake failed to this protocol in every case (a timeout
            # does not), so the slot is given back here.
            self._handshaking = False
            self._closed_here = True
            transport.abort()
            if not listener.closed:
                listener.handshake_failed(source, error)
            listener.connection_closed(self)
            return
        self._handshaking = False
        if upgraded is None:
            # The connection was closed while the handshake ran (the
            # listener closing, or the sender giving up): nothing to upgrade.
            self._closed_here = True
            transport.abort()
            listener.connection_closed(self)
            return
        listener.count("tls_handshakes")
        self._transport = upgraded
        upgraded.set_write_buffer_limits(high=UNREAD_ANSWERS)
        session = upgraded.get_extra_info("ssl_object")
        self.peer = peer_of(session)
        if self.peer is not None and session.session_reused:
            self._resumed = listener.resumed_chain(context, self.peer.fingerprint)
            if self._resumed is None:
                # The new context the listener loads does not know the
                # session: a sender with a renewed certificate makes a full
                # handshake next.
                self._held = None
                listener.resumed_refused(source)
                self._closed_here = True
                upgraded.abort()
                return
        elif self.peer is not None and session.version() == "TLSv1.2":
            listener.remember_chain(context, self, self.peer.fingerprint)
        pins = listener.spec.tls.client_fingerprints if listener.spec.tls is not None else ()
        if pins and (self.peer is None or self.peer.fingerprint not in pins):
            self._held = None
            listener.fingerprint_rejected(source, self.peer)
            self._closed_here = True
            upgraded.abort()
            return
        held, self._held = self._held, None
        for data in held or ():
            if self._closed_here:  # the sender is no longer wanted
                break
            self._receive(data)
        if self._held_end:
            # A sender that sends and closes at once: all of it came with
            # the last flight of the handshake.
            self._take_partial()
        if not self._reading:
            # The listener paused reading while the handshake ran.
            upgraded.pause_reading()

    def data_received(self, data: bytes) -> None:
        self._listener.count("rx_bytes", len(data))
        if self._held is not None:
            self._held.append(data)
            return
        self._receive(data)

    def _receive(self, data: bytes) -> None:
        listener = self._listener
        self.last_activity = listener._clock()
        if self.source is None or listener.admit(self.source_text or str(self.source)) is None:
            # The subscriptions that accepted this sender are gone.
            listener.count("connections_closed_acl")
            self.close()
            return
        if self._first:
            if self.context is None:
                data = self._first_bytes + data
                if len(data) < len(_TLS_HANDSHAKE) and _TLS_HANDSHAKE.startswith(data):
                    # A ClientHello's first byte alone: wait for the next.
                    self._first_bytes = data
                    return
                self._first_bytes = b""
                if data.startswith(_TLS_HANDSHAKE):
                    listener.tls_on_plain_port(self.source)
                    self.close()
                    return
            self._first = False
        self._frame(data)
        if not self.drain():
            # The rest waits here, at most one read's worth, mostly still
            # unframed; reading stops until the listener has made room.
            listener.backlogged(self)
        elif listener.ring_used >= listener.high_water:
            listener.pause_tcp()

    def _frame(self, data: bytes) -> None:
        """Frame at most FRAME_PORTION messages of what came, and ``data``."""
        framed = self._framer.feed(data, FRAME_PORTION)
        if framed:
            self.messages += len(framed)
            self.last_message = self._listener._clock()
        self._take(framed, self._framer.breaks)
        self._count_framing()

    def _take(self, framed: list[bytes], breaks: Sequence[int] = ()) -> None:
        """Put framed messages in the backlog. On the connection of a
        Sophos firewall that frames by line ends, those that may be text
        from inside another line are marked (see :mod:`._syslog.splice`).
        A line's own end is judged by how the next one starts, so the last
        one is held until that has come, or :data:`SPLICE_HOLD` is over. A
        bad frame (``breaks``: after how many of the messages) is text that
        does not start as a line of the firewall either."""
        now = self._listener._wall()
        if not self._start_known and not self._learn_start(framed, breaks, now):
            return
        start = self._start
        if start is None:
            self._backlog.extend([(data, False, now) for data in framed])
            return
        last = self._last
        if last is not None and 0 in breaks:
            last = (last[0], True, last[2])
        for number, data in enumerate(framed, 1):
            foreign = not start.match(data)
            if last is not None:
                self._pass_on(last[0], last[1] or foreign, last[2])
            last = (data, foreign or number in breaks, now)
        self._last = last
        if framed:
            self._last_at = self._listener._loop.time()
        if last is not None and self._hold_timer is None:
            self._hold_timer = self._listener._loop.call_later(SPLICE_HOLD, self._hold_over)

    def _learn_start(self, framed: list[bytes], breaks: Sequence[int], now: float) -> bool:
        """See from the first message how this sender's lines start; False
        while that cannot be told, and the messages went to the backlog.

        A message without PRI, or one behind a bad frame, may be the rest
        of a line that began on an earlier connection, and what follows a
        stranger's. The first message after :data:`SPLICE_HOLD_BEGUN` tells
        then: the line the stream began in has long ended."""
        clock = self._listener._loop.time()
        if self._unsure_until is None and (
            0 in breaks or (framed and not framed[0].startswith(b"<"))
        ):
            self._unsure_until = clock + SPLICE_HOLD_BEGUN
        if self._unsure_until is not None and clock < self._unsure_until:
            for data in framed:
                # Whatever a parser could read a field from.
                self._pass_on(data, b"=" in data, now)
            return False
        if framed:
            self._start_known = True
            if self._framer.first_by_line or self._unsure_until is not None:
                self._start = start_of(framed[0])
        return True

    def _pass_on(self, data: bytes, spliced: bool, at: float) -> None:  # noqa: FBT001
        self._backlog.append((data, spliced, at))
        if not spliced:
            return
        listener = self._listener
        listener.count("maybe_spliced")
        if listener._throttle.allow("maybe_spliced"):
            _LOGGER.warning(
                "Syslog from %s on port %s: a line does not start as the lines of this "
                "firewall do. It may be text that someone put into a user name or the "
                "like; it and the line before it are marked maybe_spliced",
                self.source,
                listener.spec.port,
            )

    def _hold_over(self) -> None:
        """No line has followed the held one for :data:`SPLICE_HOLD` seconds."""
        self._hold_timer = None
        if self._last is None:
            return
        loop = self._listener._loop
        waited = loop.time() - self._last_at
        # What follows may have come, unread or unframed, or be on its way.
        unread = not self._reading or self._framer.more or bool(self._backlog)
        begun = self._framer.buffered > 0 and waited < SPLICE_HOLD_BEGUN
        if unread or begun or waited < SPLICE_HOLD:
            left = SPLICE_HOLD - waited
            self._hold_timer = loop.call_later(left if left > 0 else SPLICE_HOLD, self._hold_over)
            return
        self.release()

    def release(self) -> None:
        """Pass on the held line; what the next one is, is told by what
        has come of it so far."""
        if self._last is None:
            return
        self._settle(self._framer.begun())
        if not self.drain():
            self._listener.backlogged(self)

    def _settle(self, rest: bytes | None) -> None:
        """Move the held line to the backlog. ``rest`` is what came after it."""
        last, self._last = self._last, None
        if self._hold_timer is not None:
            self._hold_timer.cancel()
            self._hold_timer = None
        if last is not None and self._start is not None:
            foreign = rest is not None and not self._start.begins(rest)
            self._pass_on(last[0], last[1] or foreign, last[2])

    def _count_framing(self) -> None:
        """Count what the framer cut or skipped since the last call. The
        connection stays open: a bad frame costs that frame only."""
        framer = self._framer
        listener = self._listener
        if framer.skipped != self._skipped:
            listener.count("bytes_skipped", framer.skipped - self._skipped)
            self._skipped = framer.skipped
        if framer.cut != self._cut:
            listener.count("messages_cut", framer.cut - self._cut)
            self._cut = framer.cut
            if listener._throttle.allow("messages_cut"):
                _LOGGER.warning(
                    "Syslog from %s on port %s: a message longer than %s bytes was cut",
                    self.source,
                    listener.spec.port,
                    framer.max_message,
                )
        if framer.resyncs != self._resyncs:
            listener.count_loss("framing_errors", self.source, framer.resyncs - self._resyncs)
            self._resyncs = framer.resyncs
            if listener._throttle.allow("framing_errors"):
                _LOGGER.warning(
                    "Syslog from %s on port %s: a bad frame was skipped up to the next "
                    "line end or frame",
                    self.source,
                    listener.spec.port,
                )

    def drain(self) -> bool:
        """Move held messages into the ring, framing one more portion of
        what is still buffered; ``True`` once nothing is left."""
        source = self.source
        framed_more = False
        while source is not None:
            while self._backlog:
                data, spliced, at = self._backlog[0]
                if not self._listener.offer(
                    data,
                    source,
                    self._kind,
                    self.peer,
                    self.source_text,
                    received_at=at,
                    spliced=spliced,
                ):
                    return False
                self._backlog.popleft()
            if self._framer.more:
                if framed_more:
                    return False  # one portion per turn; the rest next turn
                self._frame(b"")
                framed_more = True
            elif self._ended:
                self._finish()  # the stream's last line, if any
            else:
                break
        return not self._backlog

    def pause_writing(self) -> None:
        """More than :data:`UNREAD_ANSWERS` wait for the sender to read
        them: left alone, it could fill the memory with them."""
        if not self._closed_here:
            self._listener.not_reading(self.source)
            self.abort()

    def eof_received(self) -> bool | None:
        self._take_partial()
        return None  # close the connection

    def connection_lost(self, exc: Exception | None) -> None:
        # A connection this side closed was counted where it was closed;
        # on TLS its shutdown may still end in an error (a sender that
        # never answers close_notify), which is not a second reason.
        if self.source is not None and not self._closed_here:
            if exc is not None:
                # Reset by the peer, or keepalive found it gone.
                self._listener.count("connections_broken")
            elif not self._listener.closed:
                # The sender closed it, as a sender that is done does.
                self._listener.count("connections_ended")
        self._take_partial()
        if self._listener.closed:
            # Aborted after the listener cleared its queues.
            self._listener.count("discarded_on_close", self.discard())
        self._listener.connection_closed(self)

    def _take_partial(self) -> None:
        """At the end of the stream, a last line without its line feed still
        counts as a message (as rsyslog does); an unfinished counted frame
        is counted as truncated. Where this side closed the connection, the
        stream did not end there: such a line is cut off, and counted as
        truncated too. What was read but not framed yet is framed first, a
        portion per turn."""
        if self.source is None or self._ended:
            return
        if self._held is not None:
            self._held_end = True
            return
        self._ended = True
        self._cut_off = self._closed_here
        if self._listener.closed:
            self._finish()
        elif not self.drain():
            self._listener.backlogged(self)

    def _finish(self) -> None:
        """Take the stream's last line, once everything before it is framed."""
        if self._framer.more:
            if not self._listener.closed:
                return  # drain() calls again once the rest is framed
            self._listener.count("discarded_on_close", len(self._framer.feed(b"")))
        self._ended = False
        partial, truncated = self._framer.finish()
        self._count_framing()
        if partial and self._listener.closed:
            self._listener.count("discarded_on_close")
        elif partial and self._cut_off:
            truncated = True
        # The rest of an octet-counted frame that did not come (b"?") is no
        # line of a Sophos firewall that frames by line ends.
        rest = partial or (b"?" if truncated and not self._cut_off else None)
        started = self._start
        self._settle(rest)
        if partial and not self._listener.closed and not self._cut_off:
            foreign = started is not None and not started.begins(partial)
            self._pass_on(partial, foreign, self._listener._wall())
        if truncated:
            self._listener.count_loss("truncated", self.source)

    @property
    def held(self) -> int:
        """Messages framed and waiting for room in the ring (more may wait
        unframed, see :meth:`drain`)."""
        return len(self._backlog) + (self._last is not None)

    def discard(self) -> int:
        """Drop held messages, framed or not; returns how many."""
        count = self.held
        self._backlog.clear()
        self._last = None
        if self._framer.more:
            count += len(self._framer.feed(b""))
        return count

    def pause(self) -> None:
        if self._reading and self._transport is not None and not self._transport.is_closing():
            self._reading = False
            if not self._handshaking:
                self._transport.pause_reading()

    def resume(self) -> None:
        if not self._reading and self._transport is not None and not self._transport.is_closing():
            self._reading = True
            if not self._handshaking:
                self._transport.resume_reading()

    def close(self) -> None:
        self._closed_here = True
        if self._transport is not None:
            self._transport.close()

    @property
    def handshaking(self) -> bool:
        """Whether the TLS handshake, or the reading of the sender's
        certificate after it, is still under way."""
        return self._handshaking or self._held is not None

    def chain(self) -> tuple[bytes, ...]:
        """The DER certificates of the sender's verified chain, its own
        first (empty without one)."""
        if self._resumed is not None:
            return self._resumed
        tls = self._transport.get_extra_info("ssl_object") if self._transport else None
        chain = tls.get_verified_chain() if tls is not None else None
        return tuple(bytes(der) for der in chain or ())

    def chain_ids(self) -> set[CertificateId]:
        """(issuer, serial number) of every certificate of the sender's
        verified chain, its own first: a revoked intermediate CA revokes
        the connection too."""
        ids = set()
        for der in self.chain():
            try:
                ids.add(certificate_id(der))
            except (ValueError, IndexError):  # pragma: no cover - ssl verified it
                continue
        own = self.certificate_id()
        if own is not None:
            ids.add(own)
        return ids

    def certificate_id(self) -> CertificateId | None:
        """(issuer, serial number) of the sender's certificate, if any."""
        tls = self._transport.get_extra_info("ssl_object") if self._transport else None
        der = tls.getpeercert(binary_form=True) if tls is not None else None
        if not der:
            return None
        try:
            return certificate_id(der)
        except (ValueError, IndexError):  # pragma: no cover - ssl verified it
            return None

    def abort(self) -> None:
        self._closed_here = True
        if self._transport is not None:
            self._transport.abort()


def _accepted_by(member: _Member) -> Callable[[str], str | None]:
    """The exporter's address as the listener writes it, if the member
    accepts it."""

    def accepts(exporter: str) -> str | None:
        address = member.allowlist.accepts(exporter)
        return None if address is None else str(address)

    return accepts
