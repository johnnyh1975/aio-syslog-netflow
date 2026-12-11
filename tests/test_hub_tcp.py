"""The TCP listener on real sockets: framing, limits, back-pressure, idle."""

from __future__ import annotations

import asyncio
import gc
import socket
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener
from aio_syslog_netflow._listener import Listener

from .test_hub_udp import Collector, flat, until


def tcp(port: int) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.TCP, port)


def sub(collector: Collector, sources: tuple[str, ...] = ("127.0.0.1",)) -> asnf.Subscription:
    return asnf.Subscription("test", sources, collector, timezone=UTC)


async def connect(
    port: int, source: str = "127.0.0.1"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection("127.0.0.1", port, local_addr=(source, 0))


async def closed_by_peer(reader: asyncio.StreamReader) -> bool:
    try:
        return await asyncio.wait_for(reader.read(), 2.0) == b""
    except ConnectionResetError:
        return True


async def test_both_framings_on_one_connection(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"<14>line one\n9 <14>count<14>line two\r\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 3)
        assert [m.msg for m in got.messages] == ["line one", "count", "line two"]
        assert got.messages[0].transport is asnf.Transport.TCP
        assert handle.stats()["listener"]["connections_open"] == 1
        writer.close()
        await until(lambda: handle.stats()["listener"]["connections_open"] == 0)
    finally:
        await handle.close()


async def test_a_framing_error_closes_the_connection_after_the_good_messages(
    tcp_port: int,
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        writer.write(b"<14>good\n123456 bad")
        await writer.drain()
        assert await closed_by_peer(reader)
        await until(lambda: len(got.messages) == 1)
        assert handle.stats()["listener"]["framing_errors"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_stranger_is_disconnected_before_anything_is_read(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port, source="127.0.0.9")
        writer.write(b"<14>from a stranger\n")
        assert await closed_by_peer(reader)
        stats = flat(handle)
        # Counted once, as a stranger; connections_rejected is the limit only.
        assert (stats["rejected_acl"], stats["connections_rejected"]) == (1, 0)
        assert stats["connections_accepted"] == 0
        assert got.messages == []
        writer.close()
    finally:
        await handle.close()


async def test_connections_per_sender_are_limited(tcp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    writers = []
    try:
        for _ in range(_listener.MAX_CONNECTIONS_PER_SOURCE):
            writers.append((await connect(tcp_port))[1])
        await until(
            lambda: (
                handle.stats()["listener"]["connections_open"]
                == _listener.MAX_CONNECTIONS_PER_SOURCE
            )
        )
        reader, writer = await connect(tcp_port)
        writers.append(writer)
        assert await closed_by_peer(reader)
        stats = handle.stats()["listener"]
        assert (stats["connections_rejected"], stats["connections_accepted"]) == (
            1,
            _listener.MAX_CONNECTIONS_PER_SOURCE,
        )
        # Another sender still gets in.
        handle.update(sub(Collector(), ("127.0.0.1", "127.0.0.2")))
        writers.append((await connect(tcp_port, source="127.0.0.2"))[1])
        await until(
            lambda: (
                handle.stats()["listener"]["connections_open"]
                == _listener.MAX_CONNECTIONS_PER_SOURCE + 1
            )
        )
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_connections_in_total_are_limited(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS", 2)
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector(), ("127.0.0.0/8",)))
    writers = []
    try:
        for source in ("127.0.0.1", "127.0.0.2"):
            writers.append((await connect(tcp_port, source))[1])
        await until(lambda: handle.stats()["listener"]["connections_open"] == 2)
        reader, writer = await connect(tcp_port, "127.0.0.3")
        writers.append(writer)
        assert await closed_by_peer(reader)
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_back_pressure_pauses_reading_and_loses_nothing(tcp_port: int) -> None:
    """A tiny ring: the sender is slowed down, never dropped."""
    got = Collector()
    hub = asnf.get_hub()
    handle = await hub.subscribe(tcp(tcp_port), sub(got))
    listener: Listener = handle._listener
    # Shrink the running listener's ring to make the pause certain.
    listener._ring.max_bytes = 8 * 1024
    listener._high_water = 4 * 1024
    listener._low_water = 2 * 1024
    total = 3000
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"".join(b"<14>message %d\n" % i for i in range(total)))
        await writer.drain()
        await until(lambda: len(got.messages) == total, seconds=10)
        stats = flat(handle)
        assert stats["paused_reading"] >= 1
        assert stats["ring_overflow"] == 0
        assert [m.msg for m in got.messages] == [f"message {i}" for i in range(total)]
        writer.close()
    finally:
        await handle.close()


async def test_idle_connections_are_closed(tcp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    try:
        reader, writer = await connect(tcp_port)
        await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
        listener: Listener = handle._listener
        assert listener.close_idle_connections() == 0
        later = listener._clock() + _listener.IDLE_TIMEOUT + 1
        assert listener.close_idle_connections(now=later) == 1
        assert await closed_by_peer(reader)
        assert handle.stats()["listener"]["connections_idle_closed"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_connection_of_a_sender_removed_by_update_is_closed(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
        handle.update(sub(got, ("127.0.0.2",)))
        writer.write(b"<14>after removal\n")
        assert await closed_by_peer(reader)
        assert got.messages == []
        writer.close()
    finally:
        await handle.close()


async def test_closing_the_listener_ends_open_connections(tcp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    reader, writer = await connect(tcp_port)
    await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
    await handle.close()
    assert await closed_by_peer(reader)
    writer.close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", tcp_port))


async def test_udp_and_tcp_on_the_same_port_number_are_separate(
    tcp_port: int,
) -> None:
    hub = asnf.get_hub()
    a = await hub.subscribe(tcp(tcp_port), sub(Collector()))
    try:
        b = await hub.subscribe(asnf.ListenerSpec(asnf.Transport.UDP, tcp_port), sub(Collector()))
        assert len(hub.listeners()) == 2
        await b.close()
    finally:
        await a.close()


async def test_reading_pauses_at_the_high_water_mark(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    listener: Listener = handle._listener
    listener._high_water = 1
    listener._low_water = 0
    try:
        _, first = await connect(tcp_port)
        first.write(b"<14>one\n")
        await until(lambda: handle.stats()["listener"]["paused_reading"] == 1)
        # A connection that opens while reading is paused starts paused.
        _, second = await connect(tcp_port)
        await until(lambda: handle.stats()["listener"]["connections_open"] == 2)
        await until(lambda: len(got.messages) == 1)
        first.close()
        second.close()
    finally:
        await handle.close()


async def test_connections_that_do_not_close_in_time_are_aborted(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "CLOSE_GRACE", 0)
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    reader, writer = await connect(tcp_port)
    await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
    await handle.close()
    assert await closed_by_peer(reader)
    writer.close()


async def test_handle_properties_and_maintenance(tcp_port: int) -> None:
    subscription = sub(Collector())
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), subscription)
    listener: Listener = handle._listener
    try:
        assert handle.subscription is subscription
        assert handle.spec == tcp(tcp_port)
        assert handle.port == tcp_port == listener.port
        assert listener.closed is False
        listener._maintain()  # idle check; no kernel drops for TCP
        await listener.update_kernel_drops()
        assert handle.stats()["listener"]["kernel_drops"] is None
    finally:
        await handle.close()
    assert _is_closed(listener)
    await listener.close()  # twice does nothing
    assert listener.port == tcp_port


def _is_closed(listener: Listener) -> bool:
    return listener.closed


async def test_a_last_line_without_line_feed_is_delivered_at_end_of_stream(
    tcp_port: int,
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"<14>first\n<14>last without newline")
        await writer.drain()
        writer.close()
        await until(lambda: len(got.messages) == 2)
        assert [m.msg for m in got.messages] == ["first", "last without newline"]
        _, writer = await connect(tcp_port)
        writer.write(b"20 <14>cut short")
        await writer.drain()
        writer.close()
        await until(lambda: handle.stats()["listener"]["truncated"] == 1)
    finally:
        await handle.close()


async def test_a_connection_opened_while_paused_reads_nothing_until_resumed(
    tcp_port: int,
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    listener: Listener = handle._listener
    try:
        listener.pause_tcp()
        _, writer = await connect(tcp_port)
        await until(lambda: handle.stats()["listener"]["connections_open"] == 1)
        writer.write(b"<14>waiting\n")
        await writer.drain()
        await asyncio.sleep(0.1)
        assert got.messages == []
        listener._resume_tcp()
        await until(lambda: len(got.messages) == 1)
        writer.close()
    finally:
        await handle.close()


async def test_close_with_flush_delivers_held_tcp_messages(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    listener: Listener = handle._listener
    listener._ring.max_bytes = 4096
    listener._high_water = 2048
    listener._low_water = 1024
    # Hold processing, so that the ring fills and the rest waits in the
    # connection's backlog, as it does when the loop is busy.
    listener._scheduled = True
    total = 500
    _, writer = await connect(tcp_port)
    writer.write(b"".join(b"<14>m%d\n" % i for i in range(total)))
    await writer.drain()
    await until(lambda: bool(listener._backlogged))
    assert not got.messages
    await handle.close(flush=True)
    writer.close()
    assert len(got.messages) == total
    assert listener.stats()["discarded_on_close"] == 0


async def test_a_large_read_is_framed_a_portion_at_a_time(tcp_port: int) -> None:
    """256 KiB of tiny lines in one read: framed whole they would hold the
    loop for about 100 ms; a portion at a time, each turn stays short."""
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    loop = asyncio.get_running_loop()
    late = [0.0]
    running = True

    async def ticker() -> None:
        while running:
            before = loop.time()
            await asyncio.sleep(0.001)
            late[0] = max(late[0], loop.time() - before - 0.001)

    total = 120_000
    # A full collection of the test process's heap is a stall of its own,
    # measured elsewhere (docs/performance.md); kept out of this one.
    gc.disable()
    task = asyncio.create_task(ticker())
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"a\n" * total)
        await writer.drain()
        # Counted from the batches: listing 120,000 messages on every poll
        # would be the longest stall in the test.
        await until(lambda: sum(len(b) for b in got.batches) == total, seconds=30)
        assert flat(handle)["ring_overflow"] == 0
        assert late[0] < 0.04
        writer.close()
    finally:
        running = False
        await task
        gc.enable()
        await handle.close()


async def test_a_connection_ends_with_its_last_line_after_a_large_read(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "FRAME_PORTION", 7)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"".join(b"<14>m%d\n" % i for i in range(100)) + b"<14>last")
        await writer.drain()
        writer.close()
        await until(lambda: len(got.messages) == 101)
        assert [m.msg for m in got.messages] == [*(f"m{i}" for i in range(100)), "last"]
    finally:
        await handle.close()


async def test_a_framing_error_after_a_large_read_is_counted_once(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "FRAME_PORTION", 3)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        writer.write(b"<14>a\n" * 10 + b"99999 <14>too long")
        await writer.drain()
        assert await closed_by_peer(reader)
        await until(lambda: len(got.messages) == 10)
        assert flat(handle)["framing_errors"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_connection_without_a_message_is_closed_soon(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        silent_reader, silent = await connect(tcp_port)
        _, talking = await connect(tcp_port)
        talking.write(b"<14>hello\n")
        await talking.drain()
        await until(lambda: len(got.messages) == 1)
        listener: Listener = handle._listener
        later = listener._clock() + _listener.FIRST_MESSAGE_TIMEOUT + 1
        assert listener.close_idle_connections(now=later) == 1
        assert await closed_by_peer(silent_reader)
        assert handle.stats()["listener"]["connections_open"] == 1
        silent.close()
        talking.close()
    finally:
        await handle.close()


async def test_a_silent_connection_gives_its_slot_to_a_new_one(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(_listener, "FIRST_MESSAGE_TIMEOUT", 0.0)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got, ("127.0.0.0/8",)))
    writers = []
    try:
        for source in ("127.0.0.1", "127.0.0.2"):
            writers.append((await connect(tcp_port, source))[1])
        await until(lambda: handle.stats()["listener"]["connections_open"] == 2)
        _, writer = await connect(tcp_port, "127.0.0.3")
        writers.append(writer)
        writer.write(b"<14>let in\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        stats = flat(handle)
        assert (stats["connections_evicted"], stats["connections_rejected"]) == (1, 0)
    finally:
        for writer in writers:
            writer.close()
        await handle.close()
