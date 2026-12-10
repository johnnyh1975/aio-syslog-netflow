"""The socket behaviour the architecture relies on, checked on real sockets.

These tests hold no library code yet. They pin down what the design
assumes about the operating system, so a CI runner that behaves
differently fails here, before any code is built on the assumption.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import sys

import pytest

from .conftest import requires_ipv6, send_udp

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="Linux socket semantics")


def _udp(port: int, *, reuse: bool = False, host: str = "127.0.0.1") -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    if reuse:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((host, port))
    return sock


def _bind_errno(port: int, *, reuse: bool = False) -> int | None:
    """The errno a second bind on 127.0.0.1 fails with, or None if it succeeds."""
    try:
        _udp(port, reuse=reuse).close()
    except OSError as err:
        return err.errno
    return None


def test_a_second_plain_bind_is_refused(udp_port: int) -> None:
    with _udp(udp_port):
        assert _bind_errno(udp_port) == errno.EADDRINUSE


@linux_only
def test_a_later_socket_with_reuse_options_cannot_join_ours(udp_port: int) -> None:
    """No SO_REUSE* on our socket means nobody can share the port later,
    even with SO_REUSEADDR and SO_REUSEPORT set on theirs."""
    with _udp(udp_port):
        assert _bind_errno(udp_port, reuse=True) == errno.EADDRINUSE


@linux_only
def test_a_specific_address_cannot_join_our_wildcard_bind(udp_port: int) -> None:
    with _udp(udp_port, host="0.0.0.0"):
        assert _bind_errno(udp_port, reuse=True) == errno.EADDRINUSE


async def test_asyncio_receives_on_a_socket_we_bound(udp_port: int) -> None:
    received: asyncio.Queue[tuple[bytes, str]] = asyncio.Queue()

    class Collect(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str | int, ...]) -> None:
            received.put_nowait((data, str(addr[0])))

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Collect, sock=_udp(udp_port))
    try:
        send_udp(udp_port, b"<14>1 - - - - - - hello")
        data, source = await asyncio.wait_for(received.get(), timeout=2)
    finally:
        transport.close()
    assert data == b"<14>1 - - - - - - hello"
    assert source == "127.0.0.1"


@requires_ipv6
async def test_dual_stack_socket_reports_ipv4_senders_as_mapped(udp_port: int) -> None:
    """Why the allowlist normalises ::ffff:a.b.c.d to a.b.c.d."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", udp_port))
    except OSError:
        sock.close()
        pytest.skip("port taken on IPv6 or no dual stack")
    received: asyncio.Queue[str] = asyncio.Queue()

    class Collect(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str | int, ...]) -> None:
            received.put_nowait(str(addr[0]))

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Collect, sock=sock)
    try:
        send_udp(udp_port, b"x")
        source = await asyncio.wait_for(received.get(), timeout=2)
    finally:
        transport.close()
    assert source == "::ffff:127.0.0.1"
