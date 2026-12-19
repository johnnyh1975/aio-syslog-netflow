"""Details of the listener that a summary test would not notice: exact log
messages, counters that keep adding up, boundaries and timer arithmetic.

Written to close gaps the mutation test of M1 found. Most tests drive the
listener with a clock of their own, so "due" and "slow" are exact.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener
from aio_syslog_netflow._allowlist import IPAddress
from aio_syslog_netflow._budget import ENTRY_OVERHEAD, WorkBudget
from aio_syslog_netflow._listener import Listener, _Member, _TcpConnection, _Throttle
from aio_syslog_netflow._syslog.framing import MAX_MESSAGE

from .conftest import send_udp
from .test_hub_udp import Collector, until

LOGGER = "aio_syslog_netflow"
UDP = asnf.Transport.UDP


class Clock:
    """A clock that moves only when told to."""

    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def spec(transport: asnf.Transport, port: int, **options: object) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(transport, port, **options)  # type: ignore[arg-type]


def subscription(
    on_batch: Callable[[asnf.Batch], object],
    owner: str = "test",
    sources: tuple[str, ...] = ("127.0.0.1",),
    **options: object,
) -> asnf.Subscription:
    return asnf.Subscription(owner, sources, on_batch, timezone=UTC, **options)  # type: ignore[arg-type]


async def started(
    listener_spec: asnf.ListenerSpec, *subscriptions: asnf.Subscription, **options: object
) -> tuple[Listener, list[_Member]]:
    listener = Listener(listener_spec, loop=asyncio.get_running_loop(), **options)  # type: ignore[arg-type]
    await listener.start()
    members = [listener.add(s, s._allowlist()) for s in subscriptions]
    return listener, members


def sender(listener: Listener, host: str = "127.0.0.1") -> IPAddress:
    source = listener.admit(host)
    assert source is not None
    return source


def only_connection(listener: Listener) -> _TcpConnection:
    (connection,) = listener._connections
    return connection


async def connect(
    port: int, source: str = "127.0.0.1"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection("127.0.0.1", port, local_addr=(source, 0))


# --- logging -------------------------------------------------------------------


async def test_start_and_stop_are_logged_with_transport_and_port(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    listener, _ = await started(spec(UDP, udp_port))
    await listener.close()
    assert caplog.messages == [
        f"Listening for syslog on UDP port {udp_port}",
        f"Stopped listening for syslog on UDP port {udp_port}",
    ]


async def test_a_listener_that_never_started_closes_cleanly(udp_port: int) -> None:
    listener = Listener(spec(UDP, udp_port), loop=asyncio.get_running_loop())
    assert listener.admit("127.0.0.1") is None
    await listener.close()
    assert listener.closed


async def test_a_full_ring_is_logged_once_with_the_port(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    listener, _ = await started(spec(UDP, udp_port), subscription(Collector()), ring_bytes=1200)
    try:
        for _ in range(5):
            listener.enqueue(b"<14>" + b"x" * 96, sender(listener), UDP)
        assert listener.stats()["ring_overflow"] == 3
        assert caplog.messages == [
            f"Syslog on port {udp_port} is arriving faster than it can be processed; "
            "messages are being dropped"
        ]
    finally:
        await listener.close()


async def test_routing_errors_are_counted_each_time_and_logged_once(
    udp_port: int, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    listener, _ = await started(spec(UDP, udp_port), subscription(Collector()))
    try:

        def broken(item: object) -> None:
            raise RuntimeError("bug")

        monkeypatch.setattr(listener, "_route", broken)
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.enqueue(b"<14>two", sender(listener), UDP)
        listener.flush()
        assert listener.stats()["internal_errors"] == 2
        assert caplog.messages == [f"Syslog message on port {udp_port} could not be routed"]
    finally:
        await listener.close()


async def test_a_failing_callback_is_logged_with_its_owner(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    def fails(batch: asnf.Batch) -> None:
        raise RuntimeError("consumer bug")

    listener, (member,) = await started(spec(UDP, udp_port), subscription(fails, owner="alpha"))
    try:
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.flush()
        assert member.callback_errors == 1
        assert caplog.messages == ["Syslog callback of alpha failed"]
    finally:
        await listener.close()


async def test_a_callback_returning_a_coroutine_is_logged_as_such(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    async def later(batch: asnf.Batch) -> None:
        """Never awaited."""

    def hides_a_coroutine(batch: asnf.Batch) -> object:
        return later(batch)

    listener, _ = await started(spec(UDP, udp_port), subscription(hides_a_coroutine))
    try:
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.flush()
        (record,) = caplog.records
        assert record.exc_info is not None
        assert (
            str(record.exc_info[1]) == "the callback returned a coroutine; it must be synchronous"
        )
    finally:
        await listener.close()


async def test_refused_connections_are_logged_with_the_limits(
    tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port), subscription(Collector()))
    writers = []
    try:
        for _ in range(_listener.MAX_CONNECTIONS_PER_SOURCE + 1):
            writers.append((await connect(tcp_port))[1])
        await until(lambda: listener.stats()["connections_rejected"] == 1)
        assert caplog.messages == [
            f"Syslog TCP port {tcp_port} refused a connection: limit of "
            f"{_listener.MAX_CONNECTIONS} in total, {_listener.MAX_CONNECTIONS_PER_SOURCE} "
            "per sender"
        ]
    finally:
        for writer in writers:
            writer.close()
        await listener.close()


def test_the_throttle_allows_again_after_exactly_one_interval() -> None:
    clock = Clock(0.0)
    throttle = _Throttle(60.0, clock)
    assert throttle.allow("kind")
    clock.now = 59.999
    assert not throttle.allow("kind")
    assert throttle.allow("other kind")
    clock.now = 60.0
    assert throttle.allow("kind")


# --- slow callbacks ------------------------------------------------------------


def taking(clock: Clock, seconds: float, into: Collector | None = None) -> Callable[..., None]:
    """A callback that takes ``seconds`` on ``clock``."""

    def callback(batch: asnf.Batch) -> None:
        clock.now += seconds
        if into is not None:
            into(batch)

    return callback


async def test_slow_callbacks_are_logged_per_owner(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock(0.0)
    listener, _ = await started(
        spec(UDP, udp_port),
        subscription(taking(clock, 1.0), owner="alpha"),
        subscription(taking(clock, 1.0), owner="beta"),
        clock=clock,
    )
    try:
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.flush()
        assert caplog.messages == [
            f"Syslog callback of {owner} took 1000 ms; callbacks should only count and buffer"
            for owner in ("alpha", "beta")
        ]
    finally:
        await listener.close()


async def test_a_callback_at_the_threshold_is_slow(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock(0.0)
    listener, _ = await started(
        spec(UDP, udp_port), subscription(taking(clock, _listener.SLOW_CALLBACK)), clock=clock
    )
    try:
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.flush()
        assert caplog.messages == [
            "Syslog callback of test took 20 ms; callbacks should only count and buffer"
        ]
    finally:
        await listener.close()


async def test_a_fast_callback_is_not_logged(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock()
    listener, _ = await started(spec(UDP, udp_port), subscription(Collector()), clock=clock)
    try:
        listener.enqueue(b"<14>one", sender(listener), UDP)
        listener.flush()
        assert caplog.messages == []
    finally:
        await listener.close()


async def test_callback_time_is_measured_per_batch(udp_port: int) -> None:
    clock = Clock(100.0)
    durations = [0.0123456, 0.001]

    def callback(batch: asnf.Batch) -> None:
        clock.now += durations.pop(0)

    listener, (member,) = await started(spec(UDP, udp_port), subscription(callback), clock=clock)
    try:
        for text in (b"<14>one", b"<14>two"):
            listener.enqueue(text, sender(listener), UDP)
            listener.flush()
        stats = listener.member_stats(member)
        assert (stats["callback_ms_max"], stats["callback_ms_total"]) == (12.346, 13.346)
    finally:
        await listener.close()


# --- counters that keep adding up -----------------------------------------------


async def test_counters_add_up_over_several_events(udp_port: int) -> None:
    got = Collector()
    listener, (member,) = await started(spec(UDP, udp_port), subscription(got))
    try:
        source = sender(listener)
        for data in (b"", b"", b"no pri one", b"no pri two"):
            listener.enqueue(data, source, UDP)
        listener.flush()
        listener.remove(member)
        listener.enqueue(b"<14>nobody", source, UDP)
        listener.enqueue(b"<14>nobody either", source, UDP)
        listener.flush()
        stats = listener.stats()
        assert (stats["empty"], stats["no_pri"], stats["unrouted"]) == (2, 2, 2)
    finally:
        await listener.close()


async def test_problems_are_counted_once_however_often_a_message_is_decoded(
    udp_port: int,
) -> None:
    plain, raw = Collector(), Collector()
    listener, _ = await started(
        spec(UDP, udp_port),
        subscription(plain, owner="plain"),
        subscription(raw, owner="raw", keep_raw=True),
    )
    try:
        listener.enqueue(b"no pri", sender(listener), UDP)
        listener.flush()
        assert listener.stats()["no_pri"] == 1
        assert (plain.messages[0].raw, raw.messages[0].raw) == (None, "no pri")
    finally:
        await listener.close()


async def test_a_subscription_with_nothing_routed_gets_no_batch(udp_port: int) -> None:
    everything, emergencies = Collector(), Collector()
    listener, _ = await started(
        spec(UDP, udp_port),
        subscription(everything, owner="everything"),
        subscription(emergencies, owner="emergencies", max_severity=0),
    )
    try:
        listener.enqueue(b"<14>informational", sender(listener), UDP)
        listener.flush()
        assert (len(everything.batches), emergencies.batches) == (1, [])
    finally:
        await listener.close()


async def test_removed_subscriptions_add_to_discarded_on_close(udp_port: int) -> None:
    clock = Clock()
    first, second = Collector(), Collector()
    listener, members = await started(
        spec(UDP, udp_port),
        subscription(first, owner="first"),
        subscription(second, owner="second"),
        clock=clock,
    )
    try:
        source = sender(listener)
        listener.enqueue(b"<14>delivered", source, UDP)
        listener.flush()
        listener.enqueue(b"<14>waiting", source, UDP)
        listener._process()  # routed; the next batch is not due yet
        for member in members:
            assert len(member.pending) == 1
            listener.remove(member)
        assert listener.stats()["discarded_on_close"] == 2
        assert [m.discarded for m in members] == [1, 1]
    finally:
        await listener.close()


async def test_losses_are_reported_as_differences_and_only_from_joining(
    udp_port: int,
) -> None:
    early, late = Collector(), Collector()
    listener, _ = await started(
        spec(UDP, udp_port), subscription(early, owner="early"), ring_bytes=1200
    )
    try:
        source = sender(listener)
        message = b"<14>" + b"x" * 96  # two fit into the ring
        for _ in range(5):
            listener.enqueue(message, source, UDP)
        listener.flush()
        late_subscription = subscription(late, owner="late")
        listener.add(late_subscription, late_subscription._allowlist())
        for _ in range(4):
            listener.enqueue(message, source, UDP)
        listener.flush()
        assert [dict(b.losses) for b in early.batches] == [
            {"ring_overflow": 3},
            {"ring_overflow": 2},
        ]
        assert [dict(b.losses) for b in late.batches] == [{"ring_overflow": 2}]
    finally:
        await listener.close()


async def test_ring_bytes_in_the_statistics(udp_port: int) -> None:
    listener, _ = await started(spec(UDP, udp_port), subscription(Collector()))
    try:
        listener._scheduled = True  # hold processing
        listener.enqueue(b"<14>x", sender(listener), UDP)
        assert listener.stats()["ring_bytes"] == 5 + ENTRY_OVERHEAD == listener.ring_used
    finally:
        listener._scheduled = False
        await listener.close()


# --- delivery timing -------------------------------------------------------------


async def test_pending_bytes_and_a_batch_due_exactly_now(udp_port: int) -> None:
    clock = Clock()
    got = Collector()
    listener, (member,) = await started(spec(UDP, udp_port), subscription(got), clock=clock)
    loop = asyncio.get_running_loop()
    try:
        source = sender(listener)
        listener.enqueue(b"<14>first", source, UDP)
        listener.flush()
        listener.enqueue(b"<14>two", source, UDP)
        listener.enqueue(b"<14>three", source, UDP)
        listener._process()
        assert (len(member.pending), member.pending_bytes) == (2, 7 + 9)
        # Waiting for the interval, not longer and not in the past.
        assert 0 < listener._delivery_at - loop.time() <= _listener.DELIVERY_INTERVAL
        clock.now += _listener.DELIVERY_INTERVAL
        listener._deliver()
        assert [len(b.messages) for b in got.batches] == [1, 2]
        assert (member.pending_bytes, member.batches, member.delivered) == (0, 2, 3)
    finally:
        await listener.close()


async def test_a_large_batch_goes_out_early(udp_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_listener, "MAX_BATCH_BYTES", 10)
    clock = Clock()
    got = Collector()
    listener, _ = await started(spec(UDP, udp_port), subscription(got), clock=clock)
    try:
        source = sender(listener)
        listener.enqueue(b"<14>first", source, UDP)
        listener.flush()
        listener.enqueue(b"<14>a", source, UDP)
        listener.enqueue(b"<14>b", source, UDP)  # ten bytes in all
        listener._process()
        assert [len(b.messages) for b in got.batches] == [1, 2]
    finally:
        await listener.close()


async def _two_with_deliveries_at(
    port: int, clock: Clock, first_at: float, second_at: float
) -> tuple[Listener, Collector, Collector]:
    """Subscriptions for 127.0.0.1 and 127.0.0.2, each with one batch
    delivered at the given time."""
    first, second = Collector(), Collector()
    listener, _ = await started(
        spec(UDP, port),
        subscription(first, owner="first", sources=("127.0.0.1",)),
        subscription(second, owner="second", sources=("127.0.0.2",)),
        clock=clock,
    )
    for host, at in sorted((("127.0.0.1", first_at), ("127.0.0.2", second_at)), key=lambda x: x[1]):
        clock.now = at
        listener.enqueue(b"<14>earlier", sender(listener, host), UDP)
        listener.flush()
    return listener, first, second


async def test_the_timer_waits_for_the_earliest_due_batch(udp_port: int) -> None:
    clock = Clock()
    listener, _, _ = await _two_with_deliveries_at(udp_port, clock, 100.0, 100.05)
    loop = asyncio.get_running_loop()
    try:
        clock.now = 100.06
        for host in ("127.0.0.1", "127.0.0.2"):
            listener.enqueue(b"<14>later", sender(listener, host), UDP)
        listener._process()
        # The first is due at 100.1, the second at 100.15.
        assert 0 < listener._delivery_at - loop.time() < 0.06
    finally:
        await listener.close()


async def test_a_batch_due_sooner_moves_the_timer_forward(udp_port: int) -> None:
    clock = Clock()
    listener, _, _ = await _two_with_deliveries_at(udp_port, clock, 100.05, 100.0)
    loop = asyncio.get_running_loop()
    try:
        clock.now = 100.06
        listener.enqueue(b"<14>later", sender(listener, "127.0.0.1"), UDP)
        listener._process()
        assert listener._delivery_at - loop.time() > 0.06  # due at 100.15
        listener.enqueue(b"<14>later", sender(listener, "127.0.0.2"), UDP)
        listener._process()
        assert 0 < listener._delivery_at - loop.time() < 0.06  # due at 100.1
    finally:
        await listener.close()


async def test_a_due_batch_goes_out_while_the_one_before_it_waits(udp_port: int) -> None:
    clock = Clock()
    listener, first, second = await _two_with_deliveries_at(udp_port, clock, 100.05, 100.0)
    try:
        clock.now = 100.12
        for host in ("127.0.0.1", "127.0.0.2"):
            listener.enqueue(b"<14>later", sender(listener, host), UDP)
        listener._process()
        assert (len(first.batches), len(second.batches)) == (1, 2)
    finally:
        await listener.close()


async def test_drain_delivers_only_what_was_queued_and_does_not_wait(tcp_port: int) -> None:
    clock = Clock()
    got = Collector()
    listener, _ = await started(
        spec(asnf.Transport.TCP, tcp_port),
        subscription(got),
        clock=clock,
        budget=WorkBudget(max_units=2, max_seconds=1.0),
    )
    try:
        listener._scheduled = True  # only flush() and drain() process
        source = sender(listener)
        listener.enqueue(b"<14>m0", source, UDP)
        listener.flush()  # the next batch would be due only in 0.1 s
        for i in (1, 2, 3):
            listener.enqueue(b"<14>m%d" % i, source, UDP)

        def more() -> None:
            for i in range(4, 9):
                listener.enqueue(b"<14>m%d" % i, source, UDP)

        asyncio.get_running_loop().call_soon(more)
        await listener.drain()
        assert [[m.msg for m in b.messages] for b in got.batches] == [["m0"], ["m1", "m2", "m3"]]
    finally:
        listener._scheduled = False
        await listener.close()


# --- kernel drops ------------------------------------------------------------------


async def test_kernel_drops_count_from_the_start_and_are_refreshed(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    table = {"drops": 7}
    monkeypatch.setattr(_listener, "read_drops", lambda inode: table["drops"])
    monkeypatch.setattr(_listener, "MAINTENANCE_INTERVAL", 0.01)
    listener, _ = await started(spec(UDP, udp_port), subscription(Collector()))
    try:
        listener._maintenance.cancel()  # type: ignore[union-attr]
        table["drops"] = 12
        await listener.drain()
        assert listener.stats()["kernel_drops"] == 5
        # A count that fell is a new base: the counter never goes down.
        table["drops"] = 7
        await listener.update_kernel_drops()
        assert listener.stats()["kernel_drops"] == 5
        table["drops"] = 9
        listener._schedule_maintenance()
        await until(lambda: listener.stats()["kernel_drops"] == 7)
        # The kernel's 32-bit count wraps (printed signed): still counted on.
        table["drops"] = 2**31 - 1
        await listener.update_kernel_drops()
        table["drops"] = -(2**31) + 3
        await listener.update_kernel_drops()
        assert listener.stats()["kernel_drops"] == 7 + (2**31 - 1 - 9) + 4
    finally:
        await listener.close()


# --- UDP -------------------------------------------------------------------------------


async def test_received_bytes_and_a_datagram_of_the_largest_size(udp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(UDP, udp_port), subscription(got))
    try:
        largest = b"<14>" + b"x" * (MAX_MESSAGE - 4)
        send_udp(udp_port, b"<14>short", largest)
        await until(lambda: len(got.messages) == 2)
        stats = listener.stats()
        assert (stats["rx_bytes"], stats["oversize"]) == (9 + MAX_MESSAGE, 0)
    finally:
        await listener.close()


# --- TCP -------------------------------------------------------------------------------


async def test_a_tcp_listener_binds_the_address_it_was_given(tcp_port: int) -> None:
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port, bind="127.0.0.1"))
    try:
        assert listener._server is not None
        assert [s.getsockname()[0] for s in listener._server.sockets] == ["127.0.0.1"]
    finally:
        await listener.close()


async def test_accepted_connections_use_keepalive(tcp_port: int) -> None:
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port), subscription(Collector()))
    _, writer = await connect(tcp_port)
    try:
        await until(lambda: len(listener._connections) == 1)
        transport = only_connection(listener)._transport
        assert transport is not None
        sock = transport.get_extra_info("socket")
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
        expected = {
            "TCP_KEEPIDLE": _listener.KEEPALIVE_IDLE,
            "TCP_KEEPALIVE": _listener.KEEPALIVE_IDLE,
            "TCP_KEEPINTVL": _listener.KEEPALIVE_INTERVAL,
            "TCP_KEEPCNT": _listener.KEEPALIVE_COUNT,
        }
        found = {n: v for n, v in expected.items() if hasattr(socket, n)}
        assert found  # every supported system has at least one of them
        for name, value in found.items():
            assert sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, name)) == value
        # A dead peer is found within about two minutes.
        dead_after = _listener.KEEPALIVE_IDLE + _listener.KEEPALIVE_INTERVAL * (
            _listener.KEEPALIVE_COUNT
        )
        assert dead_after <= 120
    finally:
        writer.close()
        await listener.close()


def test_a_refused_keepalive_option_leaves_the_others_set() -> None:
    class Sock:
        def __init__(self) -> None:
            self.set: list[int] = []

        def setsockopt(self, level: int, option: int, value: int) -> None:
            if option == getattr(socket, "TCP_KEEPINTVL", None):
                raise OSError("refused")
            self.set.append(option)

    sock = Sock()
    _listener._keep_alive(sock)  # type: ignore[arg-type]
    assert socket.SO_KEEPALIVE in sock.set
    assert getattr(socket, "TCP_KEEPCNT", socket.SO_KEEPALIVE) in sock.set


async def test_received_bytes_and_idle_time_on_tcp(tcp_port: int) -> None:
    clock = Clock()
    got = Collector()
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port), subscription(got), clock=clock)
    _, writer = await connect(tcp_port)
    try:
        await until(lambda: len(listener._connections) == 1)
        clock.now = 200.0
        line = b"<14>a line over TCP\n"
        writer.write(line)
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert listener.stats()["rx_bytes"] == len(line)
        assert only_connection(listener).last_activity == 200.0
        clock.now = 200.0 + 86400.0
        listener._maintain()
        assert len(listener._connections) == 1
        assert "connections_idle_closed" not in listener.stats()
    finally:
        writer.close()
        await listener.close()


async def test_pausing_again_after_resuming_counts_and_stops_reading(tcp_port: int) -> None:
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port), subscription(Collector()))
    _, writer = await connect(tcp_port)
    try:
        await until(lambda: len(listener._connections) == 1)
        transport = only_connection(listener)._transport
        assert transport is not None
        listener.pause_tcp()
        listener._resume_tcp()
        assert transport.is_reading()
        listener.pause_tcp()
        assert not transport.is_reading()
        assert listener.stats()["paused_reading"] == 2
    finally:
        writer.close()
        await listener.close()


async def test_reading_pauses_exactly_at_the_high_water_mark(tcp_port: int) -> None:
    message = b"<14>x"
    listener, _ = await started(
        spec(asnf.Transport.TCP, tcp_port),
        subscription(Collector()),
        ring_bytes=2 * (len(message) + ENTRY_OVERHEAD),
    )
    _, writer = await connect(tcp_port)
    try:
        listener._scheduled = True  # hold processing
        writer.write(message + b"\n")
        await writer.drain()
        await until(lambda: listener.ring_used == listener.high_water)
        assert listener.stats()["paused_reading"] == 1
    finally:
        listener._scheduled = False
        writer.close()
        await listener.close()


async def test_a_last_line_that_fits_does_not_pause_reading(tcp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(asnf.Transport.TCP, tcp_port), subscription(got))
    _, writer = await connect(tcp_port)
    try:
        writer.write(b"<14>last line")
        writer.write_eof()
        await until(lambda: len(got.messages) == 1)
        assert listener.stats()["paused_reading"] == 0
    finally:
        writer.close()
        await listener.close()


async def test_a_sender_dropped_mid_connection_is_closed_at_once(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(spec(asnf.Transport.TCP, tcp_port), subscription(got))
    reader, writer = await connect(tcp_port)
    try:
        await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
        handle.update(subscription(got, sources=("127.0.0.2",)))
        # Closed without waiting for the sender's next message.
        assert await asyncio.wait_for(reader.read(), 5) == b""
        stats = handle.stats()["listener"]
        assert (stats["connections_closed_acl"], stats["rejected_acl"]) == (1, 0)
        await until(lambda: handle.stats()["listener"]["connections_open"] == 0)
        assert handle.stats()["listener"]["connections_ended"] == 0
        assert got.messages == []
    finally:
        writer.close()
        await handle.close()


async def test_closing_with_held_tcp_messages_counts_them(tcp_port: int) -> None:
    message = b"<14>x"
    listener, _ = await started(
        spec(asnf.Transport.TCP, tcp_port),
        subscription(Collector()),
        ring_bytes=2 * (len(message) + ENTRY_OVERHEAD),
    )
    _, writer = await connect(tcp_port)
    try:
        listener._scheduled = True  # hold processing: two fit, three are held
        writer.write((message + b"\n") * 5)
        await writer.drain()
        await until(lambda: len(listener._backlogged) == 1)
        await listener.close()
        assert listener.stats()["discarded_on_close"] == 5
        await until(lambda: listener.stats()["connections_open"] == 0)
    finally:
        writer.close()
        await listener.close()
