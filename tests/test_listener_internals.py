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
from aio_syslog_netflow._kernel import parse_drops, read_drops, socket_inode
from aio_syslog_netflow._listener import SyslogListener
from aio_syslog_netflow._localtime import LOCAL_TIME, LocalTime

from .test_hub_udp import Collector, until

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="/proc/net/udp is Linux")


def udp(port: int) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.UDP, port)


def sub(collector: Collector, sources: tuple[str, ...] = ("127.0.0.1",)) -> asnf.Subscription:
    return asnf.Subscription("test", sources, collector, timezone=UTC)


async def _listener(port: int, collector: Collector, **options: object) -> SyslogListener:
    listener = SyslogListener(udp(port), loop=asyncio.get_running_loop(), **options)  # type: ignore[arg-type]
    await listener.start()
    subscription = sub(collector)
    listener.add(subscription, subscription.validate())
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
        # The first portion's messages go out at once; the rest are
        # gathered until the delivery interval has passed.
        assert [len(b) for b in got.batches] == [10, 25]
    finally:
        await listener.close()


async def test_a_full_ring_drops_and_counts(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got, ring_bytes=1000)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        for _ in range(20):
            listener.enqueue(b"<14>" + b"x" * 96, source, asnf.Transport.UDP)
        # 100 bytes plus the per-entry overhead: two fit into 1000.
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
        sent = 4000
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
        assert handle.stats()["kernel_drops"] is None
        assert handle.stats()["rcvbuf_effective"] is None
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
