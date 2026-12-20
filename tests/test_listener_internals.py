"""Budget, losses and kernel drops of the listener, and its helpers."""

from __future__ import annotations

import asyncio
import socket
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._budget import WorkBudget
from aio_syslog_netflow._kernel import parse_drops, read_drops, read_rmem_max, socket_inode
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._localtime import LOCAL_TIME, LocalTime

from .test_hub_udp import Collector, until
from .test_hub_udp import sub as hub_sub

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="/proc/net/udp is Linux")


def udp(port: int) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.UDP, port)


def sub(collector: Collector, sources: tuple[str, ...] = ("127.0.0.1",)) -> asnf.Subscription:
    return asnf.Subscription("test", sources, collector, timezone=UTC)


async def _listener(port: int, collector: Collector, **options: object) -> Listener:
    listener = Listener(udp(port), loop=asyncio.get_running_loop(), **options)  # type: ignore[arg-type]
    await listener.start()
    subscription = sub(collector)
    listener.add(subscription, subscription._allowlist())
    return listener


async def test_a_small_budget_splits_the_work_into_portions(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got, budget=WorkBudget(max_units=10, max_seconds=1.0))
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        for i in range(35):
            listener.enqueue(b"<14>m%d" % i, source, asnf.Transport.UDP)
        await until(lambda: len(got.messages) == 35)
        stats = listener.stats()
        assert stats["portions"] == 4
        assert stats["portions_budget_exhausted"] == 3
        # Batches are gathered across portions, so their split depends on
        # timing; their sum and order do not.
        assert [m.msg for m in got.messages] == [f"m{i}" for i in range(35)]
    finally:
        await listener.close()


async def test_a_full_ring_drops_and_counts(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got, ring_bytes=1200)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        for _ in range(20):
            listener.enqueue(b"<14>" + b"x" * 96, source, asnf.Transport.UDP)
        # 100 bytes plus the per-entry overhead: two fit into 1200; a third
        # would cut into the reserve.
        await until(lambda: len(got.messages) == 2)
        assert listener.stats()["ring_overflow"] == 18
        assert dict(got.batches[0].losses) == {"ring_overflow": 18}
    finally:
        await listener.close()


async def test_messages_for_a_subscription_that_left_are_unrouted(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.enqueue(b"<14>orphan", source, asnf.Transport.UDP)
        listener.remove(listener._members[0])
        listener.flush()
        assert listener.stats()["unrouted"] == 1
        assert listener.admit("127.0.0.1") is None
    finally:
        await listener.close()


@linux_only
async def test_kernel_drops_complete_the_loss_invariant(udp_port: int) -> None:
    """sent = delivered + every loss counter, kernel drops included."""
    got = Collector()
    listener = await _listener(udp_port, got)
    try:
        # More than the largest buffer the kernel grants (8 MiB, about
        # 3,600 of these datagrams), so it has to drop some.
        sent = 12000
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            # The loop is blocked while sending, so the socket buffer fills
            # and the kernel has to drop.
            for i in range(sent):
                sender.sendto(b"<14>" + b"%06d" % i + b"x" * 900, ("127.0.0.1", udp_port))
        # Everything sent is either read by now or counted by the kernel.
        for _ in range(200):
            await listener.update_kernel_drops()
            stats = listener.stats()
            if stats["rx_datagrams"] + stats["kernel_drops"] == sent:
                break
            await asyncio.sleep(0.01)
        # Then everything read is delivered, after the delivery interval.
        await until(lambda: not listener._ring and not any(m.pending for m in listener._members))
        stats = listener.stats()
        delivered = len(got.messages)
        losses = sum(stats[name] for name in ("ring_overflow", "oversize", "kernel_drops"))
        assert stats["kernel_drops"] > 0, "the buffer should have overflowed"
        assert delivered + losses == sent
    finally:
        await listener.close()


def test_parse_drops_reads_the_drops_column() -> None:
    table = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        "   uid  timeout inode ref pointer drops\n"
        "  1: 0100007F:14B4 00000000:0000 07 00000000:00000000 00:00000000 00000000"
        "  1000        0 4242 2 0000000000000000 17\n"
        "  2: short line\n"
    )
    assert parse_drops(table, 4242) == 17
    assert parse_drops(table, 9999) is None
    assert parse_drops(table.replace(" 17\n", " x\n"), 4242) is None


def test_read_drops_skips_missing_tables(tmp_path: Path) -> None:
    table = tmp_path / "udp"
    table.write_text("header\n 1: a b c d e f g h 77 i j 5\n", encoding="ascii")
    assert read_drops(77, (tmp_path / "missing", table)) == 5
    assert read_drops(78, (table,)) is None


@linux_only
def test_a_fresh_socket_has_no_drops() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        assert read_drops(socket_inode(sock)) == 0


async def test_kernel_drops_are_none_for_tcp(tcp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.TCP, tcp_port), sub(Collector())
    )
    try:
        assert handle.stats()["listener"]["kernel_drops"] is None
        assert handle.stats()["listener"]["rcvbuf_effective"] is None
        assert handle.stats()["listener"]["rmem_max"] is None
    finally:
        await handle.close()


def test_read_rmem_max_reads_the_limit_or_says_unknown(tmp_path: Path) -> None:
    limit = tmp_path / "rmem_max"
    limit.write_text("4194304\n", encoding="ascii")
    assert read_rmem_max(limit) == 4194304  # noqa: PLR2004
    limit.write_text("junk", encoding="ascii")
    assert read_rmem_max(limit) is None
    assert read_rmem_max(tmp_path / "missing") is None


@linux_only
async def test_udp_ports_ask_for_a_large_buffer_and_report_the_limit(udp_port: int) -> None:
    """The buffer asked for is 4 MiB: where rmem_max allows it the kernel
    grants twice that, else what rmem_max allows; both are reported."""
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port), sub(Collector())
    )
    try:
        stats = handle.stats()["listener"]
        rmem_max = read_rmem_max()
        assert stats["rmem_max"] == rmem_max
        if rmem_max is not None:
            assert stats["rcvbuf_effective"] == 2 * min(4 << 20, rmem_max)
    finally:
        await handle.close()


# --- local time --------------------------------------------------------------


@pytest.fixture
def berlin(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    yield
    monkeypatch.delenv("TZ")
    time.tzset()


@pytest.mark.usefixtures("berlin")
def test_local_time_follows_daylight_saving() -> None:
    winter = datetime(2026, 1, 15, 12, tzinfo=LOCAL_TIME)
    summer = datetime(2026, 7, 15, 12, tzinfo=LOCAL_TIME)
    assert winter.utcoffset() == timedelta(hours=1)
    assert summer.utcoffset() == timedelta(hours=2)
    assert (winter.dst(), summer.dst()) == (timedelta(0), timedelta(hours=1))
    assert (winter.tzname(), summer.tzname()) == ("CET", "CEST")
    assert summer.astimezone(UTC) == datetime(2026, 7, 15, 10, tzinfo=UTC)


@pytest.mark.usefixtures("berlin")
def test_local_time_without_a_date() -> None:
    zone = LocalTime()
    assert zone.utcoffset(None) == timedelta(hours=1)
    assert zone.dst(None) == timedelta(0)
    assert zone.tzname(None) == "CET"
    assert repr(zone) == "LocalTime()"


@pytest.mark.usefixtures("berlin")
async def test_subscription_without_zone_reads_bsd_time_as_local(udp_port: int) -> None:
    from .conftest import send_udp

    got = Collector()
    subscription = asnf.Subscription("test", ["127.0.0.1"], got)
    handle = await asnf.get_hub().subscribe(udp(udp_port), subscription)
    try:
        now = datetime.now(UTC).astimezone(LOCAL_TIME)
        stamp = now.strftime("%b %d %H:%M:%S").encode()
        send_udp(udp_port, b"<14>" + stamp + b" host app: x")
        await until(lambda: len(got.messages) == 1)
        timestamp = got.messages[0].timestamp
        assert timestamp is not None
        assert abs(timestamp - now) < timedelta(seconds=2)
    finally:
        await handle.close()


async def test_batches_are_gathered_but_go_out_early_when_large(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aio_syslog_netflow import _listener as module

    monkeypatch.setattr(module, "DELIVERY_INTERVAL", 60.0)
    monkeypatch.setattr(module, "MAX_BATCH", 8)
    monkeypatch.setattr(module, "MAX_BATCH_BYTES", 1000)
    got = Collector()
    listener = await _listener(udp_port, got)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None

        def send(*messages: bytes) -> None:
            for message in messages:
                listener.enqueue(message, source, asnf.Transport.UDP)

        send(b"<14>first")
        await until(lambda: len(got.batches) == 1)  # the first batch is never held
        send(*[b"<14>small"] * 5)
        await asyncio.sleep(0.05)
        assert len(got.batches) == 1  # held: the interval has not passed
        send(*[b"<14>small"] * 3)
        await until(lambda: len(got.batches) == 2)  # 8 messages: out early
        assert len(got.batches[1]) == 8
        send(b"<14>" + b"x" * 1200)
        await until(lambda: len(got.batches) == 3)  # 1000 bytes: out early
        send(b"<14>held")
        await asyncio.sleep(0.05)
        assert len(got.batches) == 3
        listener.flush()
        assert [m.msg for m in got.batches[3].messages] == ["held"]
    finally:
        await listener.close()


async def test_each_time_zone_gets_its_own_decoding(udp_port: int) -> None:
    from zoneinfo import ZoneInfo

    from .conftest import send_udp

    in_utc, in_berlin = Collector(), Collector()
    hub = asnf.get_hub()
    a = await hub.subscribe(
        udp(udp_port), asnf.Subscription("a", ["127.0.0.1"], in_utc, timezone=UTC)
    )
    b = await hub.subscribe(
        udp(udp_port),
        asnf.Subscription("b", ["127.0.0.1"], in_berlin, timezone=ZoneInfo("Europe/Berlin")),
    )
    try:
        now = datetime.now(UTC)
        send_udp(udp_port, b"<14>" + now.strftime("%b %d %H:%M:%S").encode() + b" host app: x")
        await until(lambda: len(in_utc.messages) == len(in_berlin.messages) == 1)
        utc_stamp, berlin_stamp = in_utc.messages[0].timestamp, in_berlin.messages[0].timestamp
        assert utc_stamp is not None
        assert berlin_stamp is not None
        assert utc_stamp.utcoffset() == timedelta(0)
        assert berlin_stamp.utcoffset() in (timedelta(hours=1), timedelta(hours=2))
        assert utc_stamp - berlin_stamp == berlin_stamp.utcoffset()
    finally:
        await a.close()
        await b.close()


async def test_update_can_change_the_time_zone(udp_port: int) -> None:
    from zoneinfo import ZoneInfo

    from .conftest import send_udp

    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    try:
        handle.update(
            asnf.Subscription("test", ["127.0.0.1"], got, timezone=ZoneInfo("Asia/Tokyo"))
        )
        send_udp(udp_port, b"<14>Dec 10 08:00:00 host app: x")
        await until(lambda: len(got.messages) == 1)
        stamp = got.messages[0].timestamp
        assert stamp is not None
        assert stamp.utcoffset() == timedelta(hours=9)
    finally:
        await handle.close()


@pytest.mark.parametrize("exception", [asyncio.CancelledError, RuntimeError])
async def test_any_exception_from_a_callback_is_counted_and_the_listener_goes_on(
    udp_port: int, exception: type[BaseException]
) -> None:
    from .conftest import send_udp

    calls: list[int] = []

    def failing(batch: asnf.Batch) -> None:
        calls.append(len(batch))
        raise exception

    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(failing))  # type: ignore[arg-type]
    try:
        send_udp(udp_port, b"<14>one")
        await until(lambda: len(calls) == 1)
        send_udp(udp_port, b"<14>two")
        await until(lambda: len(calls) == 2)
        assert handle.stats()["subscription"]["callback_errors"] == 2
    finally:
        await handle.close()


async def test_a_bug_while_routing_loses_one_message_counted(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = Collector()
    listener = await _listener(udp_port, got)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        real_route = listener._route
        failures = [1]

        def route_once_broken(item: object) -> None:
            if failures:
                failures.pop()
                raise RuntimeError("bug")
            real_route(item)  # type: ignore[arg-type]

        monkeypatch.setattr(listener, "_route", route_once_broken)
        listener.enqueue(b"<14>lost to the bug", source, asnf.Transport.UDP)
        listener.enqueue(b"<14>still delivered", source, asnf.Transport.UDP)
        listener.flush()
        assert [m.msg for m in got.messages] == ["still delivered"]
        # The lost message is counted, and every subscription is told.
        assert listener.stats()["internal_errors"] == 1
        assert dict(got.batches[0].losses) == {"internal_errors": 1}
    finally:
        await listener.close()


async def test_a_callback_may_update_and_close_its_own_subscription(udp_port: int) -> None:
    from .conftest import send_udp

    seen: list[str] = []
    handles: list[asnf.SubscriptionHandle] = []

    def callback(batch: asnf.Batch) -> None:
        seen.extend(m.msg for m in batch.messages)
        handles[0].update(asnf.Subscription("test", ["127.0.0.2"], callback, timezone=UTC))
        asyncio.get_running_loop().create_task(handles[0].close())

    handles.append(await asnf.get_hub().subscribe(udp(udp_port), sub(callback)))  # type: ignore[arg-type]
    send_udp(udp_port, b"<14>only")
    await until(lambda: handles[0].closed and asnf.get_hub().listeners() == ())
    assert seen == ["only"]


async def test_cancelled_subscribe_does_not_keep_the_port(udp_port: int, tcp_port: int) -> None:
    hub = asnf.get_hub()
    for spec in (udp(udp_port), asnf.ListenerSpec(asnf.Transport.TCP, tcp_port)):
        for turns in range(4):
            task = asyncio.get_running_loop().create_task(hub.subscribe(spec, sub(Collector())))
            for _ in range(turns):
                await asyncio.sleep(0)
            task.cancel()
            try:
                handle = await task
            except asyncio.CancelledError:
                pass
            else:
                await handle.close()
            await asyncio.sleep(0.01)
            # The port is free again: subscribing works.
            handle = await hub.subscribe(spec, sub(Collector()))
            await handle.close()


async def test_close_without_flush_counts_what_it_discards(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got)
    source = listener.admit("127.0.0.1")
    assert source is not None
    listener.enqueue(b"<14>a", source, asnf.Transport.UDP)
    listener.enqueue(b"<14>b", source, asnf.Transport.UDP)
    await listener.close()
    assert listener.stats()["discarded_on_close"] == 2


def test_hubs_of_finished_loops_are_released(udp_port: int) -> None:
    import gc
    import weakref

    hubs: list[weakref.ref[asnf.Hub]] = []

    async def use() -> None:
        # Contended, so that the port's lock has been waited on.
        hub = asnf.get_hub()
        hubs.append(weakref.ref(hub))
        handles = await asyncio.gather(
            *(hub.subscribe(udp(udp_port), hub_sub(Collector(), owner=f"o{i}")) for i in range(3))
        )
        for handle in handles:
            await handle.close()

    for _ in range(3):
        asyncio.run(use())
    gc.collect()
    assert [ref() for ref in hubs] == [None, None, None]


@pytest.mark.usefixtures("berlin")
def test_local_time_converts_the_hour_the_clocks_go_back() -> None:

    instant = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)  # 02:30 CET, after the change
    local = instant.astimezone(LOCAL_TIME)
    assert (local.hour, local.minute) == (2, 30)
    earlier = datetime(2026, 10, 25, 0, 30, tzinfo=UTC)  # 02:30 CEST, before it
    assert earlier.astimezone(LOCAL_TIME).hour == 2
    assert UTC == UTC


@pytest.mark.usefixtures("berlin")
def test_bsd_timestamps_in_local_time_keep_their_instant(monkeypatch: pytest.MonkeyPatch) -> None:
    from aio_syslog_netflow._syslog.rfc3164 import parse_rfc3164

    parsed = parse_rfc3164(
        "Dec 10 08:00:00 host app: x",
        received=datetime(2026, 12, 10, 7, tzinfo=UTC),
        zone=LOCAL_TIME,
    )
    assert parsed is not None
    instant = parsed.timestamp.astimezone(UTC)
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    assert parsed.timestamp.astimezone(UTC) == instant == datetime(2026, 12, 10, 7, tzinfo=UTC)


async def test_a_flooding_sender_cannot_take_the_ring_from_a_quiet_one(udp_port: int) -> None:
    got = Collector()
    listener = Listener(udp(udp_port), loop=asyncio.get_running_loop(), ring_bytes=4000)
    await listener.start()
    try:
        subscription = sub(got, ("127.0.0.1", "127.0.0.2"))
        listener.add(subscription, subscription._allowlist())
        flood = listener.admit("127.0.0.1")
        quiet = listener.admit("127.0.0.2")
        assert flood is not None
        assert quiet is not None
        # Nothing is processed in between: no await until all are queued.
        for _ in range(40):
            listener.enqueue(b"<14>" + b"f" * 96, flood, asnf.Transport.UDP)
        for _ in range(2):
            listener.enqueue(b"<14>" + b"q" * 96, quiet, asnf.Transport.UDP)
        stats = listener.stats()
        assert stats["ring_senders"] == 2
        assert stats["ring_fair_share_refusals"] >= 1
        await until(lambda: sum(m.msg.startswith("q") for m in got.messages) == 2)
    finally:
        await listener.close()


async def test_kernel_drops_are_unknown_where_the_system_has_no_tables(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # macOS and others: drops cannot be read, so they are None, never 0.
    from aio_syslog_netflow import _listener  # noqa: PLC0415

    monkeypatch.setattr(_listener, "counts_drops", lambda: False)
    listener = await _listener_with(udp_port)
    try:
        assert listener.stats()["kernel_drops"] is None
        await listener.update_kernel_drops()
        assert listener.stats()["kernel_drops"] is None
    finally:
        await listener.close()


def test_counts_drops_looks_for_the_tables(tmp_path: Path) -> None:
    from aio_syslog_netflow._kernel import counts_drops  # noqa: PLC0415

    table = tmp_path / "udp"
    assert not counts_drops((table,))
    table.write_text("")
    assert counts_drops((tmp_path / "missing", table))


async def _listener_with(port: int) -> Listener:
    return await _listener(port, Collector())
