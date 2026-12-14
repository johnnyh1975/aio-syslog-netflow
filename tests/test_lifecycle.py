"""Closing under pressure: cancellation, sustained load, and who is told
about which losses. Found by the second review of the listener milestone."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import socket

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._budget import WorkBudget
from aio_syslog_netflow._listener import Listener

from .conftest import send_udp
from .test_hub_tcp import connect, tcp
from .test_hub_udp import Collector, sub, udp, until

TOTAL = 5000


def _hold_processing(listener: Listener) -> None:
    """Keep the listener from processing on its own, as a busy loop would,
    and make each drain portion small, so close takes several loop turns."""
    listener._scheduled = True
    listener._budget = WorkBudget(max_units=100)


def _port_is_free(kind: socket.SocketKind, port: int) -> bool:
    with socket.socket(socket.AF_INET, kind) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


async def test_a_cancelled_close_still_closes_and_releases_the_port(udp_port: int) -> None:
    got = Collector()
    hub = asnf.get_hub()
    handle = await hub.subscribe(udp(udp_port), sub(got))
    listener: Listener = handle._listener
    _hold_processing(listener)
    source = listener.admit("127.0.0.1")
    assert source is not None
    for i in range(TOTAL):
        listener.enqueue(b"<14>m%d" % i, source, asnf.Transport.UDP)

    closing = asyncio.create_task(handle.close())
    # Every loop turn, until the flush has routed its first portion.
    deadline = asyncio.get_running_loop().time() + 15  # slow CI runners under coverage
    while not handle.stats()["subscription"]["pending"]:
        assert asyncio.get_running_loop().time() < deadline
        await asyncio.sleep(0)
    assert not closing.done()  # cancelled while flushing
    closing.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await closing

    assert handle.closed
    await until(lambda: not hub.listeners())
    assert listener.closed
    assert _port_is_free(socket.SOCK_DGRAM, udp_port)
    await handle.close()  # nothing left to do
    # Nothing lost without a count: what the flush had not delivered was
    # counted when the subscription and then the listener were closed.
    stats = handle.stats()
    delivered = stats["subscription"]["delivered"]
    assert delivered < TOTAL
    assert stats["subscription"]["discarded_on_close"] > 0
    assert delivered + stats["listener"]["discarded_on_close"] == TOTAL
    assert len(got.messages) == delivered


async def test_close_under_sustained_tcp_load_ends(tcp_port: int) -> None:
    hub = asnf.get_hub()
    first = await hub.subscribe(tcp(tcp_port), sub(Collector(), owner="first"))
    second = await hub.subscribe(tcp(tcp_port), sub(Collector(), owner="second"))
    stop = asyncio.Event()

    async def flood() -> None:
        _, writer = await connect(tcp_port)
        line = b"<14>" + b"x" * 100 + b"\n"
        while not stop.is_set():
            writer.write(line * 500)
            await writer.drain()
        writer.close()

    sender = asyncio.create_task(flood())
    try:
        await until(lambda: second.stats()["listener"]["paused_reading"] > 0)
        # The other subscription keeps the port busy; a flush that waited
        # for an empty queue would never end.
        await asyncio.wait_for(first.close(), 5)
    finally:
        stop.set()
        await sender
        await second.close()


async def test_contended_subscribes_leave_no_lock_behind(udp_port: int) -> None:
    hub = asnf.get_hub()
    handles = await asyncio.gather(
        *(hub.subscribe(udp(udp_port), sub(Collector(), owner=f"o{i}")) for i in range(3))
    )
    await asyncio.gather(*(handle.close() for handle in handles))
    # A lock that was waited on holds its loop; keeping it would keep the
    # loop and the hub alive after the loop ends.
    assert hub._locks == {}
    assert not hub._releasing
    assert not hub.listeners()


async def test_a_coroutine_callback_is_refused() -> None:
    async def coroutine_callback(batch: asnf.Batch) -> None:
        pass

    class AsyncCallable:
        async def __call__(self, batch: asnf.Batch) -> None:
            pass

    for callback in (coroutine_callback, AsyncCallable()):
        with pytest.raises(asnf.ConfigError, match="on_batch"):
            sub(callback).validate()


async def test_a_callback_that_returns_a_coroutine_is_counted_as_failing(udp_port: int) -> None:
    async def later(batch: asnf.Batch) -> None:
        pass

    def sneaky(batch: asnf.Batch) -> object:
        return later(batch)

    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(sneaky))
    try:
        send_udp(udp_port, b"<14>hello")
        await until(lambda: handle.stats()["subscription"]["callback_errors"] == 1)
    finally:
        await handle.close()


async def test_a_departing_subscription_does_not_report_its_losses_to_others(
    udp_port: int,
) -> None:
    stays, leaves = Collector(), Collector()
    hub = asnf.get_hub()
    staying = await hub.subscribe(udp(udp_port), sub(stays, ("127.0.0.1",), owner="stays"))
    leaving = await hub.subscribe(udp(udp_port), sub(leaves, ("127.0.0.2",), owner="leaves"))
    try:
        listener: Listener = staying._listener
        _hold_processing(listener)
        mine = listener.admit("127.0.0.2")
        assert mine is not None
        listener.enqueue(b"<14>pending for the leaver", mine, asnf.Transport.UDP)
        listener._route_safely(listener._ring.pop())  # waits in the leaver's batch
        listener.enqueue(b"<14>for nobody once it is gone", mine, asnf.Transport.UDP)
        await leaving.close(flush=False)
        listener._scheduled = False

        send_udp(udp_port, b"<14>for the one who stays")
        await until(lambda: len(stays.messages) == 1)
        # Neither the leaver's discarded batch nor the message only it
        # accepted is a loss of the subscription that stays. The message
        # only it accepted is discarded with it, not left to be unrouted.
        assert all(not batch.losses for batch in stays.batches)
        stats = staying.stats()["listener"]
        assert stats["unrouted"] == 0
        assert stats["discarded_on_close"] == leaving.stats()["subscription"]["discarded_on_close"]
        assert not leaves.messages
        assert stats["discarded_on_close"] == 2
    finally:
        await staying.close()


async def test_a_last_tcp_line_at_close_is_counted(tcp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), sub(got))
    listener: Listener = handle._listener
    _, writer = await connect(tcp_port)
    writer.write(b"<14>no line feed yet")
    await writer.drain()
    await until(lambda: listener.stats()["rx_bytes"] > 0)
    await handle.close()
    writer.close()
    # The connection ended after the listener had cleared its queues.
    assert not got.messages
    assert listener.stats()["discarded_on_close"] == 1


def test_spellings_of_one_bind_address_are_one_spec() -> None:
    assert asnf.ListenerSpec(asnf.Transport.UDP, 5140, bind="0::1") == asnf.ListenerSpec(
        asnf.Transport.UDP, 5140, bind="::1"
    )
    assert asnf.ListenerSpec(asnf.Transport.UDP, 5140, bind="0::1").bind == "::1"
    with pytest.raises(asnf.ConfigError, match="bind"):
        asnf.ListenerSpec(asnf.Transport.UDP, 5140, bind="not an address").validate()


def _listeners_alive() -> int:
    return sum(1 for obj in gc.get_objects() if type(obj) is Listener)


@pytest.mark.parametrize("transport", [asnf.Transport.UDP, asnf.Transport.TCP])
async def test_a_closed_listener_is_freed_without_a_garbage_collection(
    transport: asnf.Transport, udp_port: int, tcp_port: int
) -> None:
    # Found by scripts/soak.py: the transport (through its protocol) and
    # the server (through its protocol factory) pointed back at a closed
    # listener, so its ring and tables stayed until a full collection.
    port = udp_port if transport is asnf.Transport.UDP else tcp_port
    gc.collect()
    before = _listeners_alive()
    gc.disable()
    try:
        handle = await asnf.get_hub().subscribe(
            asnf.ListenerSpec(transport, port), sub(Collector())
        )
        if transport is asnf.Transport.TCP:
            _, writer = await connect(port)
            writer.write(b"<134>Dec 10 08:29:00 host app: one line\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        await asyncio.sleep(0.05)
        await handle.close()
        del handle
        await asyncio.sleep(0.05)
        assert _listeners_alive() == before
    finally:
        gc.enable()
