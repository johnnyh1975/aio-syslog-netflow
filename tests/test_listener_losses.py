"""Losses reach the subscription whose sender they concern, even when no
message follows them; connection churn is limited per sender; trust
changes reach connections that were in their handshake (review 3)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener
from aio_syslog_netflow._health import HealthStatus
from aio_syslog_netflow._tls import CertificateId

from .conftest import send_udp
from .test_hub_udp import Collector, until
from .test_listener_details import Clock, connect, spec, started, subscription

UDP = asnf.Transport.UDP


class _Fake(SimpleNamespace):
    """A stand-in connection; hashable, as a set member must be."""

    __hash__ = object.__hash__  # type: ignore[assignment]


TCP = asnf.Transport.TCP


async def test_an_oversize_datagram_alone_is_delivered_as_a_loss(udp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(UDP, udp_port), subscription(got))
    try:
        send_udp(udp_port, b"<14>" + b"x" * 9_000)
        await until(lambda: bool(got.batches))
        assert got.batches[0].losses == {"oversize": 1}
        assert not got.messages
    finally:
        await listener.close()


async def test_bad_frames_alone_are_delivered_as_losses(tcp_port: int) -> None:
    got = Collector()
    listener, _ = await started(spec(TCP, tcp_port), subscription(got))
    try:
        _, writer = await connect(tcp_port)
        writer.write(b"1x\n" * 5_000)
        await writer.drain()
        await until(lambda: sum(b.losses.get("framing_errors", 0) for b in got.batches) == 5_000)
        assert not got.messages
        writer.close()
    finally:
        await listener.close()


async def test_a_loss_of_one_sender_is_not_another_subscriptions_loss(udp_port: int) -> None:
    quiet, noisy = Collector(), Collector()
    listener, (quiet_member, noisy_member) = await started(
        spec(UDP, udp_port),
        subscription(quiet, "quiet", ("127.0.0.2",)),
        subscription(noisy, "noisy", ("127.0.0.1",)),
    )
    try:
        send_udp(udp_port, b"<14>" + b"x" * 9_000, source="127.0.0.1")
        await until(lambda: bool(noisy.batches))
        await asyncio.sleep(0.05)
        assert noisy.batches[0].losses == {"oversize": 1}
        assert not quiet.batches
        assert listener.health(quiet_member, closed=False).status is HealthStatus.OK
        assert listener.health(noisy_member, closed=False).status is not HealthStatus.OK
        assert listener.stats()["oversize"] == 1
    finally:
        await listener.close()


async def test_a_sender_that_connects_too_often_is_refused_for_a_while(tcp_port: int) -> None:
    clock = Clock()
    listener, _ = await started(
        spec(TCP, tcp_port),
        subscription(Collector(), sources=("127.0.0.1", "127.0.0.2")),
        clock=clock,
    )
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        allowed = [listener._connect_allowed(source, clock.now) for _ in range(30)]
        assert allowed.count(True) == _listener.CONNECT_BURST
        clock.now += 1.0
        allowed = [listener._connect_allowed(source, clock.now) for _ in range(30)]
        assert allowed.count(True) == int(_listener.CONNECT_RATE)
        # Another sender has a bucket of its own.
        other = listener.admit("127.0.0.2")
        assert other is not None
        assert listener._connect_allowed(other, clock.now)
    finally:
        await listener.close()


async def test_refused_connections_are_counted(tcp_port: int, monkeypatch: Any) -> None:
    monkeypatch.setattr(_listener, "CONNECT_BURST", 2)
    monkeypatch.setattr(_listener, "CONNECT_RATE", 0.001)
    listener, _ = await started(spec(TCP, tcp_port), subscription(Collector()))
    try:
        writers = []
        for _ in range(4):
            _, writer = await connect(tcp_port)
            writers.append(writer)
        await until(lambda: listener.stats()["connections_rate_limited"] == 2)
        assert listener.stats()["connections_accepted"] == 2
        for writer in writers:
            writer.close()
    finally:
        await listener.close()


async def test_a_connection_in_its_handshake_is_checked_after_a_trust_change(
    tcp_port: int,
) -> None:
    listener, _ = await started(spec(TCP, tcp_port), subscription(Collector()))
    closed: list[str] = []
    revoked_id: CertificateId = ((), b"1")
    fine: CertificateId = ((), b"2")

    def fake(name: str, *, chain: bytes, certificate: CertificateId) -> Any:
        connection = _Fake(
            handshaking=True,
            source=name,
            context=None,
            chain=lambda: {chain},
            certificate_id=lambda: certificate,
            chain_ids=lambda: {certificate},
            close=lambda: closed.append(name),
        )
        listener._connections.add(connection)  # type: ignore[arg-type]
        listener._trust_pending.add(connection)  # type: ignore[arg-type]
        return connection

    try:
        listener._trust = (frozenset({b"ca"}), frozenset({revoked_id}))
        good = fake("good", chain=b"ca", certificate=fine)
        fake("revoked", chain=b"ca", certificate=revoked_id)
        fake("stranger", chain=b"other", certificate=fine)
        listener._check_pending_trust()
        assert closed == []  # still in their handshake
        pending: list[Any] = list(listener._trust_pending)
        for connection in pending:
            connection.handshaking = False
        listener._check_pending_trust()
        assert sorted(closed) == ["revoked", "stranger"]
        assert good.context is listener.tls_context
        assert not listener._trust_pending
        stats = listener.stats()
        assert stats["tls_closed_revoked"] == 1
        assert stats["tls_closed_for_new_client_ca"] == 1
        assert stats["tls_kept_for_new_client_ca"] == 1
    finally:
        listener._connections.clear()
        await listener.close()


@pytest.mark.parametrize("unit", [b"1\x00", b"1x\n", b"1 \n"])
async def test_hostile_frames_do_not_hold_the_loop(tcp_port: int, unit: bytes) -> None:
    """One read of bad or empty frames is framed a portion per turn: a
    ticker on the loop keeps running (review 3, S-1/S-2)."""
    listener, _ = await started(spec(TCP, tcp_port), subscription(Collector()))
    gaps: list[float] = []
    loop = asyncio.get_running_loop()
    running = True

    async def ticker() -> None:
        last = loop.time()
        while running:
            await asyncio.sleep(0)
            now = loop.time()
            gaps.append(now - last)
            last = now

    task = asyncio.create_task(ticker())
    try:
        _, writer = await connect(tcp_port)
        writer.write(unit * (2 * 1024 * 1024 // len(unit)))
        await writer.drain()
        writer.close()
        await until(lambda: listener.stats()["connections_open"] == 0, seconds=30)
        # Was 300-800 ms per read before; generous for slow runners.
        assert max(gaps) < 0.15, max(gaps)
    finally:
        running = False
        await task
        await listener.close()
