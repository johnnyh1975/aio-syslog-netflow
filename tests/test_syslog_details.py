"""Syslog details of 0.5.0: clock offsets per sender, connection ends by
reason, PRI with a leading zero, RFC 5424 without PRI."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener

from .conftest import send_udp
from .test_hub_udp import Collector, until
from .test_listener_details import Clock, connect, sender, spec, started, subscription

UDP = asnf.Transport.UDP
TCP = asnf.Transport.TCP
WALL = 1_796_887_800.0  # 2026-12-10T07:30:00Z


def line(seconds_before: float) -> bytes:
    """An RFC 5424 message stamped ``seconds_before`` the wall clock."""
    stamp = datetime.fromtimestamp(WALL - seconds_before, UTC).isoformat()
    return f"<14>1 {stamp} host app - - - hi".encode()


async def test_clock_offset_is_the_least_sample_of_the_last_whole_window(
    udp_port: int,
) -> None:
    clock = Clock()
    listener, (member,) = await started(
        spec(UDP, udp_port), subscription(Collector()), clock=clock, wall_clock=lambda: WALL
    )
    try:
        source = sender(listener)
        for before in (5.0, 2.0, 30.0):  # a backlog adds, never subtracts
            listener.enqueue(line(before), source, UDP)
        listener.flush()
        assert listener.clock_offsets(member) == {"127.0.0.1": 2.0}
        clock.now += _listener.CLOCK_WINDOW
        listener.enqueue(line(-3.5), source, UDP)  # sender ahead
        listener.flush()
        assert listener.clock_offsets(member) == {"127.0.0.1": 2.0}  # last whole window
        listener.enqueue(line(-1.0), source, UDP)
        listener.flush()
        clock.now += _listener.CLOCK_WINDOW
        listener.enqueue(line(9.0), source, UDP)
        listener.flush()
        assert listener.clock_offsets(member) == {"127.0.0.1": -3.5}
    finally:
        await listener.close()


async def test_clock_offset_leaves_out_messages_without_time_and_untracked_senders(
    udp_port: int,
) -> None:
    listener, (member,) = await started(
        spec(UDP, udp_port), subscription(Collector()), wall_clock=lambda: WALL
    )
    try:
        listener.enqueue(b"<14>no time here", sender(listener), UDP)
        listener.flush()
        assert listener.clock_offsets(member) == {}
        member.last_seen.clear()
        member.last_seen.update({f"192.0.2.{n}": 0.0 for n in range(_listener.MAX_SENDERS_SEEN)})
        listener.enqueue(line(1.0), sender(listener), UDP)
        listener.flush()
        assert "127.0.0.1" not in listener.clock_offsets(member)
    finally:
        await listener.close()


async def test_handle_clock_offsets(udp_port: int) -> None:
    hub = asnf.get_hub()
    got = Collector()
    handle = await hub.subscribe(spec(UDP, udp_port), subscription(got))
    try:
        send_udp(udp_port, line(0.0).replace(b"2026-12-10T07:30:00+00:00", b"-"))
        send_udp(udp_port, b"<14>1 2000-01-01T00:00:00Z host app - - - old clock")
        await until(lambda: len(got.messages) == 2)
        (offset,) = handle.clock_offsets().values()
        assert offset > 20 * 365 * 86400
    finally:
        await handle.close()
    assert handle.clock_offsets() == {"127.0.0.1": offset}


async def test_clock_offsets_refused_on_a_netflow_port(udp_port: int) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(
        asnf.ListenerSpec(UDP, udp_port, payload=asnf.Payload.NETFLOW),
        asnf.Subscription("test", ["127.0.0.1"], on_flows=lambda flows: None),
    )
    try:
        with pytest.raises(asnf.PayloadError, match="syslog ports"):
            handle.clock_offsets()
    finally:
        await handle.close()


async def test_a_sender_closing_counts_as_ended(tcp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(TCP, tcp_port), subscription(got))
    try:
        _reader, writer = await connect(tcp_port)
        writer.write(b"<14>bye\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        await until(lambda: listener.stats()["connections_ended"] == 1)
        stats = listener.stats()
        assert (stats["connections_broken"], stats["connections_closed_acl"]) == (0, 0)
        assert len(got.messages) == 1
    finally:
        await listener.close()


async def test_a_connection_closed_here_is_not_counted_as_ended(tcp_port: int) -> None:
    got = Collector()
    listener, (member,) = await started(spec(TCP, tcp_port), subscription(got))
    try:
        reader, writer = await connect(tcp_port)
        writer.write(b"<14>first\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        listener.remove(member)  # nobody wants this sender any more
        writer.write(b"<14>second\n")
        await writer.drain()
        await until(lambda: listener.stats()["connections_closed_acl"] == 1)
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
        await until(lambda: listener.stats()["connections_open"] == 0)
        assert listener.stats()["connections_ended"] == 0
    finally:
        await listener.close()


async def test_connections_open_when_the_listener_closes_are_not_ended(tcp_port: int) -> None:
    listener, _ = await started(spec(TCP, tcp_port), subscription(Collector()))
    _reader, writer = await connect(tcp_port)
    await until(lambda: listener.stats()["connections_open"] == 1)
    await listener.close()
    assert listener.stats()["connections_ended"] == 0
    writer.close()


async def test_pri_leading_zero_is_counted(udp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(UDP, udp_port), subscription(got))
    try:
        listener.enqueue(b"<013>Dec 10 08:29:00 host x: y", sender(listener), UDP)
        listener.flush()
        assert listener.stats()["pri_leading_zero"] == 1
        assert got.messages[0].severity is asnf.Severity.NOTICE
    finally:
        await listener.close()


async def test_rfc5424_long_name_is_counted(udp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(UDP, udp_port), subscription(got))
    try:
        name = "event.data.new_state.attributes.friendly_name"
        line = f'<134>1 2026-12-12T08:00:00Z - homeassistant - - [opentelemetry {name}="K"] -'
        listener.enqueue(line.encode(), sender(listener), UDP)
        listener.flush()
        assert listener.stats()["rfc5424_long_name"] == 1
        assert got.messages[0].structured_data["opentelemetry"][name] == ("K",)
    finally:
        await listener.close()
