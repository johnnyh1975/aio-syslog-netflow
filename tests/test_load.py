"""Floods on real sockets: the bounds hold and the event loop stays responsive.

The architecture promises that memory is bounded in bytes and that the
event loop is never blocked for long, whatever senders do. These tests
measure both instead of assuming them. The thresholds are generous,
because CI runners are noisy; they catch a missing bound (seconds,
megabytes), not a few milliseconds.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
import tracemalloc
from collections.abc import Callable
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._budget import ByteRing
from aio_syslog_netflow._listener import SyslogListener, _Pending

from .test_hub_udp import Collector, flat, until

#: Longest the loop may be unresponsive during a flood.
MAX_LATENESS = 0.25


class LatencyProbe:
    """Measures how late the event loop runs a 1 ms timer."""

    def __init__(self) -> None:
        self.worst = 0.0
        self._task: asyncio.Task[None] | None = None

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            start = loop.time()
            await asyncio.sleep(0.001)
            self.worst = max(self.worst, loop.time() - start - 0.001)

    def __enter__(self) -> LatencyProbe:
        self._task = asyncio.get_running_loop().create_task(self._run())
        return self

    def __exit__(self, *exc: object) -> None:
        assert self._task is not None
        self._task.cancel()


def flood_udp(port: int, count: int, size: int) -> threading.Thread:
    """Send ``count`` datagrams from a thread, so the loop keeps running."""

    def send() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            payload = b"<14>" + b"x" * (size - 4)
            for _ in range(count):
                sock.sendto(payload, ("127.0.0.1", port))

    thread = threading.Thread(target=send)
    thread.start()
    return thread


async def _settled(handle: asnf.SubscriptionHandle, sent: int) -> dict[str, object]:
    listener: SyslogListener = handle._listener
    for _ in range(300):
        await listener.update_kernel_drops()
        stats = flat(handle)
        if stats["rx_datagrams"] + stats["kernel_drops"] == sent and not listener._ring:
            break
        await asyncio.sleep(0.01)
    await until(lambda: not listener._ring and not any(m.pending for m in listener._members))
    return flat(handle)


def _sub(callback: Callable[[asnf.Batch], object]) -> asnf.Subscription:
    return asnf.Subscription("load", ["127.0.0.1"], callback, timezone=UTC)


async def test_udp_flood_keeps_the_loop_responsive_and_loses_nothing_uncounted(
    udp_port: int,
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port), _sub(got)
    )
    sent = 30_000
    try:
        with LatencyProbe() as probe:
            thread = flood_udp(udp_port, sent, 300)
            await asyncio.to_thread(thread.join)
            stats = await _settled(handle, sent)
        losses = sum(stats[name] for name in ("ring_overflow", "oversize", "kernel_drops"))  # type: ignore[misc]
        assert len(got.messages) + losses == sent
        assert probe.worst < MAX_LATENESS, f"loop blocked for {probe.worst * 1000:.0f} ms"
    finally:
        await handle.close()


async def test_a_slow_callback_slows_delivery_not_the_loop(udp_port: int) -> None:
    def slow(batch: asnf.Batch) -> None:
        time.sleep(0.02)

    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port), _sub(slow)
    )
    sent = 1_000
    try:
        with LatencyProbe() as probe:
            thread = flood_udp(udp_port, sent, 200)
            await asyncio.to_thread(thread.join)
            stats = await _settled(handle, sent)
        assert stats["callback_ms_max"] >= 20  # type: ignore[operator]
        # One callback per portion: the loop waits for it once, not per message.
        assert probe.worst < MAX_LATENESS, f"loop blocked for {probe.worst * 1000:.0f} ms"
    finally:
        await handle.close()


async def test_tcp_flood_from_several_connections_is_delivered_completely(
    tcp_port: int,
) -> None:
    got = Collector()
    sources = ("127.0.0.1", "127.0.0.2", "127.0.0.3")
    subscription = asnf.Subscription("load", sources, got, timezone=UTC)
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.TCP, tcp_port), subscription
    )
    per_connection = 20_000
    try:
        with LatencyProbe() as probe:
            writers = []
            for source in sources:
                _, writer = await asyncio.open_connection(
                    "127.0.0.1", tcp_port, local_addr=(source, 0)
                )
                writer.write(
                    b"".join(b"<14>%s %d\n" % (source.encode(), i) for i in range(per_connection))
                )
                writers.append(writer)
            for writer in writers:
                await writer.drain()
            await until(lambda: len(got.messages) == per_connection * len(sources), seconds=30)
        for writer in writers:
            writer.close()
        assert handle.stats()["listener"]["ring_overflow"] == 0
        # Order is kept per connection.
        for source in sources:
            mine = [m.msg for m in got.messages if m.source == source]
            assert mine == [f"{source} {i}" for i in range(per_connection)]
        assert probe.worst < MAX_LATENESS, f"loop blocked for {probe.worst * 1000:.0f} ms"
    finally:
        await handle.close()


@pytest.mark.parametrize("size", [1, 100, 1000, 8192])
def test_ring_memory_stays_within_its_byte_limit(size: int) -> None:
    """The ring's byte count matches real memory, tiny entries included."""
    limit = 4 << 20
    tracemalloc.start()
    try:
        ring: ByteRing[_Pending] = ByteRing(limit)
        count = 0
        while True:
            address = ipaddress.ip_address("192.0.2.1")  # a fresh object, as admission makes
            data = bytes(size - 1) + bytes([count % 256])
            if not ring.push(_Pending(data, address, asnf.Transport.UDP, time.time()), size):
                break
            count += 1
        used, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert used <= limit * 1.1, f"{used / limit:.2f} times the limit with {size}-byte entries"
