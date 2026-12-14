"""The hub and the UDP listener, on real sockets on the loopback interface."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable
from datetime import UTC
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._syslog.framing import MAX_MESSAGE

from .conftest import requires_ipv6, send_udp


class Collector:
    """A callback that keeps what it gets."""

    def __init__(self) -> None:
        self.batches: list[asnf.Batch] = []

    def __call__(self, batch: asnf.Batch) -> None:
        self.batches.append(batch)

    @property
    def messages(self) -> list[asnf.SyslogMessage]:
        return [m for b in self.batches for m in b.messages]


def flat(handle: asnf.SubscriptionHandle) -> dict[str, Any]:
    """Listener and subscription counters in one mapping, for assertions."""
    stats = handle.stats()
    return {**stats["listener"], **stats["subscription"]}


async def until(condition: Callable[[], bool], seconds: float = 3.0) -> None:
    """Wait until ``condition`` holds; fail after ``seconds``."""
    deadline = asyncio.get_running_loop().time() + seconds
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            pytest.fail("condition not reached in time")
        await asyncio.sleep(0.005)


def udp(port: int) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.UDP, port)


def sub(
    collector: Callable[[asnf.Batch], object],
    sources: tuple[str, ...] = ("127.0.0.1",),
    owner: str = "test",
    **options: object,
) -> asnf.Subscription:
    return asnf.Subscription(owner, sources, collector, timezone=UTC, **options)  # type: ignore[arg-type]


async def test_a_message_arrives_decoded(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    try:
        send_udp(udp_port, b'<165>1 2026-12-10T08:00:00Z fw app 1 ID [a@1 k="v"] hello\n')
        await until(lambda: len(got.messages) == 1)
        message = got.messages[0]
        assert (message.source, message.transport) == ("127.0.0.1", asnf.Transport.UDP)
        assert (message.facility, message.severity, message.hostname) == (20, 5, "fw")
        assert message.structured_data == {"a@1": {"k": ("v",)}}
        assert message.msg == "hello"
        stats = flat(handle)
        assert (stats["rx_datagrams"], stats["delivered"], stats["batches"]) == (1, 1, 1)
        assert stats["rcvbuf_effective"] > 0
    finally:
        await handle.close()


async def test_subscriptions_read_text_in_their_own_legacy_encoding(udp_port: int) -> None:
    western, cyrillic = Collector(), Collector()
    hub = asnf.get_hub()
    one = await hub.subscribe(udp(udp_port), sub(western, legacy_encoding="cp1252"))
    two = await hub.subscribe(udp(udp_port), sub(cyrillic, owner="two", legacy_encoding="koi8-r"))
    try:
        send_udp(udp_port, b"<13>Dec 10 07:29:00 host app: \xe4\n")
        await until(lambda: len(western.messages) == 1 and len(cyrillic.messages) == 1)
        assert (western.messages[0].msg, cyrillic.messages[0].msg) == ("ä", "Д")
        assert flat(one)["not_utf8"] == 1
    finally:
        await one.close()
        await two.close()


async def test_two_subscriptions_share_the_port_and_get_only_their_senders(
    udp_port: int,
) -> None:
    first, second = Collector(), Collector()
    hub = asnf.get_hub()
    a = await hub.subscribe(udp(udp_port), sub(first, ("127.0.0.1",), owner="a"))
    b = await hub.subscribe(udp(udp_port), sub(second, ("127.0.0.2",), owner="b"))
    try:
        assert hub.listeners() == (
            asnf.ListenerInfo(
                transport=asnf.Transport.UDP,
                port=udp_port,
                payload=asnf.Payload.SYSLOG,
                owners=("a", "b"),
            ),
        )
        send_udp(udp_port, b"<14>for a", source="127.0.0.1")
        send_udp(udp_port, b"<14>for b", source="127.0.0.2")
        send_udp(udp_port, b"<14>for nobody", source="127.0.0.3")
        await until(lambda: len(first.messages) == 1 and len(second.messages) == 1)
        await until(lambda: a.stats()["listener"]["rejected_acl"] == 1)
        assert [m.msg for m in first.messages] == ["for a"]
        assert [m.msg for m in second.messages] == ["for b"]
    finally:
        await a.close()
        await b.close()
    assert hub.listeners() == ()


async def test_overlapping_subscriptions_both_get_the_message(udp_port: int) -> None:
    first, second = Collector(), Collector()
    hub = asnf.get_hub()
    a = await hub.subscribe(udp(udp_port), sub(first, ("127.0.0.0/8",), owner="a"))
    b = await hub.subscribe(udp(udp_port), sub(second, ("127.0.0.1",), owner="b"))
    try:
        send_udp(udp_port, b"<14>both")
        await until(lambda: len(first.messages) == len(second.messages) == 1)
        # Decoded once: the same object reaches both.
        assert first.messages[0] is second.messages[0]
    finally:
        await a.close()
        await b.close()


async def test_other_settings_on_the_same_port_are_a_conflict(udp_port: int) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(udp(udp_port), sub(Collector(), owner="first"))
    try:
        other = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")
        with pytest.raises(asnf.ListenerConflictError, match="first") as caught:
            await hub.subscribe(other, sub(Collector(), owner="second"))
        assert caught.value.owners == ("first",)
    finally:
        await handle.close()


async def test_a_port_held_by_another_socket_is_port_in_use(udp_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("0.0.0.0", udp_port))  # noqa: S104 -- the clash under test
        with pytest.raises(asnf.PortInUseError) as caught:
            await asnf.get_hub().subscribe(udp(udp_port), sub(Collector()))
    assert caught.value.port == udp_port
    assert asnf.get_hub().listeners() == ()


async def test_bind_to_a_foreign_address_is_address_not_available(udp_port: int) -> None:
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="192.0.2.1")
    with pytest.raises(asnf.AddressNotAvailableError):
        await asnf.get_hub().subscribe(spec, sub(Collector()))


async def test_the_last_close_releases_the_port(udp_port: int) -> None:
    hub = asnf.get_hub()
    a = await hub.subscribe(udp(udp_port), sub(Collector(), owner="a"))
    b = await hub.subscribe(udp(udp_port), sub(Collector(), owner="b"))
    await a.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        with pytest.raises(OSError, match="in use"):
            probe.bind(("127.0.0.1", udp_port))
    await b.close()
    await b.close()  # twice does nothing
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", udp_port))
    assert b.closed


async def test_close_with_flush_delivers_what_is_queued(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    listener: Listener = handle._listener
    source = listener.admit("127.0.0.1")
    assert source is not None
    listener.enqueue(b"<14>queued", source, asnf.Transport.UDP)
    await handle.close(flush=True)
    assert [m.msg for m in got.messages] == ["queued"]


async def test_close_without_flush_drops_what_is_queued(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    listener: Listener = handle._listener
    source = listener.admit("127.0.0.1")
    assert source is not None
    listener.enqueue(b"<14>queued", source, asnf.Transport.UDP)
    await handle.close(flush=False)
    await asyncio.sleep(0.01)
    assert got.messages == []


async def test_update_changes_sources_without_rebinding(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got, ("127.0.0.1",)))
    try:
        handle.update(sub(got, ("127.0.0.2",)))
        send_udp(udp_port, b"<14>old", source="127.0.0.1")
        send_udp(udp_port, b"<14>new", source="127.0.0.2")
        await until(lambda: len(got.messages) == 1)
        await until(lambda: handle.stats()["listener"]["rejected_acl"] == 1)
        assert got.messages[0].msg == "new"
        with pytest.raises(asnf.ConfigError, match="owner"):
            handle.update(sub(got, owner="someone else"))
    finally:
        await handle.close()
    with pytest.raises(asnf.SubscriptionClosedError, match="closed"):
        handle.update(sub(got))


async def test_severity_filter_and_messages_without_pri(udp_port: int) -> None:
    strict, lenient = Collector(), Collector()
    hub = asnf.get_hub()
    a = await hub.subscribe(
        udp(udp_port), sub(strict, owner="a", max_severity=3, include_no_pri=False)
    )
    b = await hub.subscribe(udp(udp_port), sub(lenient, owner="b", max_severity=3))
    try:
        send_udp(udp_port, b"<11>error", b"<14>info", b"no pri at all")
        await until(lambda: len(lenient.messages) == 2)
        assert [m.msg for m in strict.messages] == ["error"]
        assert [m.msg for m in lenient.messages] == ["error", "no pri at all"]
        assert a.stats()["subscription"]["filtered"] == 2
        assert a.stats()["listener"]["no_pri"] == 1
    finally:
        await a.close()
        await b.close()


async def test_a_failing_callback_is_counted_and_does_not_stop_others(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(batch: asnf.Batch) -> None:
        raise RuntimeError("consumer bug")

    good = Collector()
    hub = asnf.get_hub()
    a = await hub.subscribe(udp(udp_port), sub(broken, owner="broken"))
    b = await hub.subscribe(udp(udp_port), sub(good, owner="good"))
    try:
        send_udp(udp_port, b"<14>one")
        await until(lambda: len(good.messages) == 1)
        send_udp(udp_port, b"<14>two")
        await until(lambda: len(good.messages) == 2)
        assert a.stats()["subscription"]["callback_errors"] == 2
        # Logged once, not per failure.
        assert caplog.text.count("Syslog callback of broken failed") == 1
    finally:
        await a.close()
        await b.close()


async def test_oversize_and_empty_datagrams_are_counted(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    try:
        send_udp(udp_port, b"<14>" + b"x" * 9000, b"\n", b"<14>fine")
        await until(lambda: len(got.messages) == 1)
        stats = flat(handle)
        assert (stats["oversize"], stats["empty"]) == (1, 1)
        assert got.batches[0].losses == {"oversize": 1}
    finally:
        await handle.close()


async def test_losses_are_reported_once_per_subscription(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    try:
        send_udp(udp_port, b"<14>" + b"x" * 9000)
        send_udp(udp_port, b"<14>first")
        await until(lambda: len(got.messages) == 1)
        send_udp(udp_port, b"<14>second")
        await until(lambda: len(got.messages) == 2)
        assert [dict(b.losses) for b in got.batches] == [{"oversize": 1}, {}]
    finally:
        await handle.close()


@requires_ipv6
async def test_ipv6_sender_on_the_dual_stack_socket(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got, ("::1", "127.0.0.1")))
    try:
        send_udp(udp_port, b"<14>six", host="::1")
        send_udp(udp_port, b"<14>four", host="127.0.0.1")
        await until(lambda: len(got.messages) == 2)
        assert sorted(m.source for m in got.messages) == ["127.0.0.1", "::1"]
    finally:
        await handle.close()


async def test_invalid_settings_are_config_errors_before_binding(udp_port: int) -> None:
    hub = asnf.get_hub()
    with pytest.raises(asnf.ConfigError, match="sources"):
        await hub.subscribe(udp(udp_port), sub(Collector(), ("0.0.0.0/0",)))
    with pytest.raises(asnf.ConfigError, match="port"):
        await hub.subscribe(asnf.ListenerSpec(asnf.Transport.UDP, 0), sub(Collector()))
    assert hub.listeners() == ()


async def test_each_event_loop_has_its_own_hub() -> None:
    hub = asnf.get_hub()
    assert asnf.get_hub() is hub

    def other_loop_hub() -> asnf.Hub:
        async def get() -> asnf.Hub:
            return asnf.get_hub()

        return asyncio.run(get())

    assert await asyncio.to_thread(other_loop_hub) is not hub


def test_get_hub_needs_a_running_loop() -> None:
    with pytest.raises(RuntimeError):
        asnf.get_hub()


async def test_socket_errors_and_maintenance_on_udp(udp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(Collector()))
    listener: Listener = handle._listener
    assert listener._udp_protocol is not None
    try:
        listener._udp_protocol.error_received(ConnectionRefusedError())
        assert handle.stats()["listener"]["socket_errors"] == 1
        listener._maintain()
        await until(lambda: handle.stats()["listener"]["kernel_drops"] == 0)
        assert handle.port == udp_port
    finally:
        await handle.close()


async def test_a_burst_is_read_in_few_loop_turns(udp_port: int) -> None:
    collector = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(collector))
    try:
        # Sent while the loop is blocked, so all 300 wait in the socket.
        send_udp(udp_port, *(b"<13>burst %d" % i for i in range(300)))
        await until(lambda: len(collector.messages) == 300)
        stats = flat(handle)
        assert stats["rx_datagrams"] == 300
        # One datagram per loop turn would take a portion per datagram.
        assert stats["portions"] <= 20
        assert [m.msg for m in collector.messages] == [f"burst {i}" for i in range(300)]
    finally:
        await handle.close()


class _FailingSocket:
    """Stands in for the socket where a read fails, as an ICMP error can."""

    def recvfrom(self, size: int) -> tuple[bytes, Any]:
        raise ConnectionRefusedError


async def test_a_failing_read_in_a_burst_is_counted(udp_port: int) -> None:
    collector = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(collector))
    listener: Listener = handle._listener
    assert listener._udp_protocol is not None
    try:
        listener._udp_protocol._sock = _FailingSocket()  # type: ignore[assignment]
        send_udp(udp_port, b"<13>first")
        await until(lambda: len(collector.messages) == 1)
        assert flat(handle)["socket_errors"] == 1
    finally:
        await handle.close()


async def test_a_message_of_the_largest_size_with_a_line_end_is_taken(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    largest = b"<14>" + b"x" * (MAX_MESSAGE - 4)
    try:
        send_udp(udp_port, largest + b"\r\n", largest + b"\x00", largest + b"y")
        await until(lambda: len(got.messages) == 2)
        await until(lambda: flat(handle)["oversize"] == 1)
    finally:
        await handle.close()


async def test_losses_reach_a_subscription_that_gets_no_messages(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got, max_severity=0))
    try:
        send_udp(udp_port, b"<14>" + b"x" * 9000, b"<14>info, filtered")
        await until(lambda: len(got.batches) == 1)
        batch = got.batches[0]
        assert (len(batch), dict(batch.losses), bool(batch)) == (0, {"oversize": 1}, True)
        send_udp(udp_port, b"<14>filtered again")
        await until(lambda: flat(handle)["filtered"] == 2)
        await asyncio.sleep(0.25)
        assert len(got.batches) == 1  # nothing new to report
    finally:
        await handle.close()


async def test_a_smaller_message_limit_applies_to_datagrams(udp_port: int) -> None:
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, max_message=2048)
    handle = await asnf.get_hub().subscribe(spec, sub(got))
    try:
        send_udp(udp_port, b"<14>" + b"x" * 2045, b"<14>" + b"y" * 2044)
        await until(lambda: len(got.messages) == 1)
        assert len(got.messages[0].msg) == 2044
        assert flat(handle)["oversize"] == 1
    finally:
        await handle.close()
