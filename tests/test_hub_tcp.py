"""The TCP listener on real sockets: framing, limits, back-pressure, idle."""

from __future__ import annotations

import asyncio
import gc
import logging
import socket
import struct
import sys
import time
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._syslog.framing import MAX_MESSAGE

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


async def test_a_bad_frame_is_skipped_and_the_connection_stays_open(
    tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        with caplog.at_level(logging.WARNING, logger="aio_syslog_netflow"):
            writer.write(b"<14>good\n123456 bad\n<14>after\n")
            await writer.drain()
            await until(lambda: len(got.messages) == 2)
        assert [m.msg for m in got.messages] == ["good", "after"]
        stats = flat(handle)
        assert (stats["framing_errors"], stats["connections_open"]) == (1, 1)
        assert "a bad frame was skipped" in caplog.text
        writer.close()
    finally:
        await handle.close()


async def test_a_long_message_is_cut_and_the_connection_stays_open(
    tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    limit = MAX_MESSAGE
    try:
        _, writer = await connect(tcp_port)
        _, framed = await connect(tcp_port)
        long = b"<14>" + b"x" * (limit + 100)
        with caplog.at_level(logging.WARNING, logger="aio_syslog_netflow"):
            writer.write(long + b"\n")
            await writer.drain()
            await until(lambda: len(got.messages) == 1)
            # Octet counting on a connection of its own: on one that framed
            # lines, so long a frame is a line that began with digits.
            framed.write(str(len(long)).encode() + b" " + long + b"<14>after\n")
            await framed.drain()
            await until(lambda: len(got.messages) == 3)
        assert [len(m.msg) for m in got.messages[:2]] == [limit - 4, limit - 4]
        assert got.messages[2].msg == "after"
        stats = flat(handle)
        assert (stats["messages_cut"], stats["framing_errors"], stats["connections_open"]) == (
            2,
            0,
            2,
        )
        assert f"a message longer than {limit} bytes was cut" in caplog.text
        writer.close()
        framed.close()
    finally:
        await handle.close()


async def test_tls_on_a_plain_port_is_named_and_closed(
    tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        with caplog.at_level(logging.WARNING, logger="aio_syslog_netflow"):
            writer.write(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40)
            await writer.drain()
            assert await closed_by_peer(reader)
        assert got.messages == []
        stats = flat(handle)
        assert stats["tls_on_plain_port"] == 1
        assert "speaks TLS to plain TCP port" in caplog.text
        writer.close()
    finally:
        await handle.close()


async def test_tls_on_a_plain_port_is_found_when_its_first_byte_comes_alone(
    tcp_port: int,
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        writer.write(b"\x16")
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.write(b"\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40)
        await writer.drain()
        assert await closed_by_peer(reader)
        assert got.messages == []
        assert flat(handle)["tls_on_plain_port"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_first_read_of_one_byte_that_is_no_tls_is_framed(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"<")
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.write(b"14>whole\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert got.messages[0].msg == "whole"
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


async def test_a_quiet_connection_is_never_closed_by_maintenance(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, quiet = await connect(tcp_port)
        _, silent = await connect(tcp_port)
        quiet.write(b"<14>hello\n")
        await quiet.drain()
        await until(lambda: len(got.messages) == 1)
        listener: Listener = handle._listener
        start = listener._clock()
        # A day later, without a word from either: both stay open.
        listener._clock = lambda: start + 86400.0
        listener._maintain()
        await asyncio.sleep(0.05)
        assert handle.stats()["listener"]["connections_open"] == 2
        quiet.write(b"<14>still here\n")
        await quiet.drain()
        await until(lambda: len(got.messages) == 2)
        quiet.close()
        silent.close()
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


@pytest.mark.parametrize("turns", range(4))
async def test_a_connection_that_comes_while_the_listener_closes_leaves_no_error(
    tcp_port: int, turns: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """asyncio hands an accepted connection to its server a loop turn
    later, and fails there if the server has been closed meanwhile."""
    errors: list[str] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda found: errors.append(repr(found.exc_value)))
    loop = asyncio.get_running_loop()
    loop.set_debug(True)  # else asyncio says nothing of it
    loop.set_exception_handler(lambda _, context: errors.append(str(context)))
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    with socket.create_connection(("127.0.0.1", tcp_port)):
        for _ in range(turns):
            await asyncio.sleep(0)
        await handle.close()
    await asyncio.sleep(0.01)
    gc.collect()
    assert errors == []


async def test_a_close_that_is_cancelled_releases_the_port(tcp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
    listener = handle._listener
    closing = asyncio.create_task(listener.close())
    await asyncio.sleep(0)
    closing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await closing
    with socket.create_server(("127.0.0.1", tcp_port)):
        pass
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


async def test_a_bad_frame_after_a_large_read_is_counted_once(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "FRAME_PORTION", 3)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        reader, writer = await connect(tcp_port)
        writer.write(b"<14>a\n" * 10 + b"999999 <14>bad length\n<14>b\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 11)
        assert flat(handle)["framing_errors"] == 1
        assert flat(handle)["bytes_skipped"] == len(b"999999 <14>bad length\n")
        writer.close()
    finally:
        await handle.close()


async def test_a_silent_connection_gives_its_slot_to_a_new_one(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(_listener, "EVICT_AFTER", 0.0)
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


async def test_a_connection_that_delivered_keeps_its_slot_against_a_stranger(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(_listener, "EVICT_AFTER", 0.0)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got, ("127.0.0.0/8",)))
    writers = []
    try:
        for source in ("127.0.0.1", "127.0.0.2"):
            _, writer = await connect(tcp_port, source)
            writers.append(writer)
            writer.write(b"<14>delivered\n")
            await writer.drain()
        await until(lambda: len(got.messages) == 2)
        reader, writer = await connect(tcp_port, "127.0.0.3")
        writers.append(writer)
        assert await closed_by_peer(reader)
        stats = flat(handle)
        assert (stats["connections_evicted"], stats["connections_rejected"]) == (0, 1)
        assert stats["connections_open"] == 2
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_a_connection_silent_for_long_gives_way_when_all_are_taken(
    tcp_port: int,
) -> None:
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.TCP, tcp_port, max_connections=2)
    handle = await asnf.get_hub().subscribe(spec, sub(got, ("127.0.0.0/8",)))
    writers = []
    readers = []
    try:
        for source in ("127.0.0.1", "127.0.0.2"):
            reader, writer = await connect(tcp_port, source)
            readers.append(reader)
            writers.append(writer)
            writer.write(b"<14>delivered\n")
            await writer.drain()
        await until(lambda: len(got.messages) == 2)
        listener: Listener = handle._listener
        start = listener._clock()
        # Not silent long enough yet: a third sender is refused.
        reader, writer = await connect(tcp_port, "127.0.0.3")
        writers.append(writer)
        assert await closed_by_peer(reader)
        listener._clock = lambda: start + _listener.GIVE_WAY_AFTER - 1
        writers[1].write(b"<14>still here\n")
        await writers[1].drain()
        await until(lambda: len(got.messages) == 3)
        listener._clock = lambda: start + _listener.GIVE_WAY_AFTER + 1
        _, writer = await connect(tcp_port, "127.0.0.3")
        writers.append(writer)
        writer.write(b"<14>newcomer\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 4)
        # The one silent longest went; the one that talked recently stayed.
        assert await closed_by_peer(readers[0])
        assert not readers[1].at_eof()
        stats = flat(handle)
        assert (stats["connections_gave_way"], stats["connections_evicted"]) == (1, 1)
        assert stats["connections_open"] == 2
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_a_half_line_of_a_connection_we_close_is_truncated_not_delivered(
    tcp_port: int,
) -> None:
    """The sender's end of stream makes its last line a message; a close
    of ours cuts the stream off, and what was half sent is a loss."""
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.TCP, tcp_port, max_connections=1)
    handle = await asnf.get_hub().subscribe(spec, sub(got, ("127.0.0.0/8",)))
    writers = []
    try:
        reader, writer = await connect(tcp_port, "127.0.0.1")
        writers.append(writer)
        writer.write(b"<14>whole\n<14>half of a li")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        listener: Listener = handle._listener
        clock = listener._clock
        # Time runs on, but the first sender has been silent for long.
        listener._clock = lambda: clock() + _listener.GIVE_WAY_AFTER + 1
        _, writer = await connect(tcp_port, "127.0.0.2")
        writers.append(writer)
        writer.write(b"<14>newcomer\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)  # noqa: PLR2004
        assert await closed_by_peer(reader)
        await until(lambda: flat(handle)["truncated"] == 1)
        assert [m.msg for m in got.messages] == ["whole", "newcomer"]
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_max_connections_sets_the_limit_and_the_share(tcp_port: int) -> None:
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.TCP, tcp_port, max_connections=1)
    handle = await asnf.get_hub().subscribe(spec, sub(got))
    try:
        _, first = await connect(tcp_port)
        first.write(b"<14>a\n")
        await first.drain()
        await until(lambda: len(got.messages) == 1)
        reader, second = await connect(tcp_port)
        assert await closed_by_peer(reader)
        assert flat(handle)["connections_rejected"] == 1
        assert handle._listener.max_connections == 1
        for writer in (first, second):
            writer.close()
    finally:
        await handle.close()


async def test_a_refused_connection_pushes_nobody_out(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(_listener, "MAX_CONNECTIONS_PER_SOURCE", 1)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got, ("127.0.0.0/8",)))
    writers = []
    try:
        silent_reader, silent = await connect(tcp_port, "127.0.0.2")
        _, talker = await connect(tcp_port, "127.0.0.1")
        writers += [silent, talker]
        await until(lambda: handle.stats()["listener"]["connections_open"] == 2)
        listener: Listener = handle._listener
        start = listener._clock()
        listener._clock = lambda: start + _listener.EVICT_AFTER + 1
        talker.write(b"<14>just now\n")
        await talker.drain()
        await until(lambda: len(got.messages) == 1)
        # The silent one could make room, but the sender's own share is
        # full with a connection that just talked: refused, nobody evicted.
        reader, writer = await connect(tcp_port, "127.0.0.1")
        writers.append(writer)
        assert await closed_by_peer(reader)
        stats = flat(handle)
        assert (stats["connections_evicted"], stats["connections_rejected"]) == (0, 1)
        assert stats["connections_open"] == 2
        assert not silent_reader.at_eof()
    finally:
        for writer in writers:
            writer.close()
        await handle.close()


async def test_a_sender_at_its_share_replaces_its_quietest_connection(
    tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    old = []
    try:
        for _ in range(_listener.MAX_CONNECTIONS_PER_SOURCE):
            old.append(await connect(tcp_port))
        await until(
            lambda: (
                handle.stats()["listener"]["connections_open"]
                == _listener.MAX_CONNECTIONS_PER_SOURCE
            )
        )
        old[1][1].write(b"<14>talked last\n")
        await old[1][1].drain()
        await until(lambda: len(got.messages) == 1)
        # Before EVICT_AFTER, the sender's fifth connection is refused.
        reader, writer = await connect(tcp_port)
        assert await closed_by_peer(reader)
        writer.close()
        listener: Listener = handle._listener
        start = listener._clock()
        listener._clock = lambda: start + _listener.EVICT_AFTER + 1
        reader, writer = await connect(tcp_port)
        writer.write(b"<14>reconnected\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        # One of the connections that never talked went, not the one that did.
        assert await closed_by_peer(old[0][0]) or await closed_by_peer(old[2][0])
        stats = flat(handle)
        assert stats["connections_evicted"] == 1
        assert stats["connections_open"] == _listener.MAX_CONNECTIONS_PER_SOURCE
        writer.close()
    finally:
        for _, w in old:
            w.close()
        await handle.close()


async def test_a_connection_reset_by_the_sender_is_counted_as_broken(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"<14>before the reset\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()
        await until(lambda: handle.stats()["listener"]["connections_open"] == 0)
        assert flat(handle)["connections_broken"] == 1
    finally:
        await handle.close()


async def test_the_message_limit_is_set_per_listener(tcp_port: int) -> None:
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.TCP, tcp_port, max_message=65536)
    handle = await asnf.get_hub().subscribe(spec, sub(got))
    try:
        _, writer = await connect(tcp_port)
        long = b"<14>" + b"x" * 60000
        huge = b"<14>" + b"y" * 70000
        writer.write(long + b"\n" + huge + b"\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        assert [len(m.msg) for m in got.messages] == [60000, 65536 - 4]
        assert flat(handle)["messages_cut"] == 1
        # Another limit on the same port is another setting.
        with pytest.raises(asnf.ListenerConflictError):
            await asnf.get_hub().subscribe(tcp(tcp_port), sub(Collector()))
        writer.close()
    finally:
        await handle.close()


class _Timed(Collector):
    """A collector that notes when each batch came."""

    def __init__(self) -> None:
        super().__init__()
        self.times: list[float] = []

    def __call__(self, batch: asnf.Batch) -> None:
        self.times.append(time.monotonic())
        super().__call__(batch)


#: Lines the stream sends at most: without a pause a sender outruns a
#: receiver under coverage by far, and the test would wait for the rest.
_STREAM_LINES = 100_000

#: The stream lasts at least this long, cap or not. Loopback socket
#: buffers can take all _STREAM_LINES at once, so a fast sender could
#: finish before the receiver's first batch is due, and the test would
#: measure nothing.
_STREAM_MIN_SECONDS = 0.6


def _stream(port: int, seconds: float, done: list[float]) -> int:
    """Send lines without pause for ``seconds``, stopping early after
    _STREAM_LINES but not before _STREAM_MIN_SECONDS; note when the last
    went out."""
    sent = 0
    with socket.create_connection(("127.0.0.1", port)) as sock:
        start = time.monotonic()
        end = start + seconds
        least = start + _STREAM_MIN_SECONDS
        while (now := time.monotonic()) < end and (sent < _STREAM_LINES or now < least):
            # No pause: the sender is held back by TCP alone.
            sock.sendall(b"".join(b"<14>line %d\n" % (sent + i) for i in range(50)))
            sent += 50
        done.append(time.monotonic())
    return sent


async def test_batches_come_while_a_stream_still_runs(tcp_port: int) -> None:
    # A sender that never pauses must not hold delivery back until it stops.
    got = _Timed()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    try:
        done: list[float] = []
        started = time.monotonic()
        sent = await asyncio.to_thread(_stream, tcp_port, 1.5, done)
        await until(lambda: len(got.messages) == sent, 30.0)
        during = [at for at in got.times if at < done[0]]
        # Batches come at most ten times a second, also during the stream.
        # A fast runner may reach the line cap early; the stream still
        # lasts _STREAM_MIN_SECONDS, and gets one batch per 0.3 s of it.
        assert len(during) >= min(3, max(1, int((done[0] - started) / 0.3)))
        assert during[0] - started < 0.5
        assert [m.msg for m in got.messages] == [f"line {i}" for i in range(sent)]
    finally:
        await handle.close()


async def test_refused_connections_count_only_for_their_senders_subscription(
    tcp_port: int,
) -> None:
    a, b = Collector(), Collector()
    hub = asnf.get_hub()
    handle_a = await hub.subscribe(tcp(tcp_port), sub(a, ("127.0.0.2",)))
    handle_b = await hub.subscribe(tcp(tcp_port), asnf.Subscription("b", ["127.0.0.1"], b))
    sockets: list[socket.socket] = []
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"<14>hello from b\n")
        await writer.drain()
        await until(lambda: len(b.messages) == 1)
        loop = asyncio.get_running_loop()
        for _ in range(_listener.MAX_CONNECTIONS_PER_SOURCE + 2):
            s = socket.socket()
            s.bind(("127.0.0.2", 0))
            s.setblocking(False)
            await loop.sock_connect(s, ("127.0.0.1", tcp_port))
            sockets.append(s)
        await until(lambda: flat(handle_a)["connections_rejected"] >= 1)
        assert handle_b.health().status is asnf.HealthStatus.OK
        assert asnf.HealthProblem.CONNECTIONS_REJECTED in handle_a.health().problems
        writer.close()
    finally:
        for s in sockets:
            s.close()
        await handle_a.close()
        await handle_b.close()
