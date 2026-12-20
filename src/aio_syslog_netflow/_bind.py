"""Binding sockets so that nobody else can share the port.

UDP sockets get neither SO_REUSEADDR nor SO_REUSEPORT: with SO_REUSEPORT
the kernel would split datagrams between sockets, and a socket bound
later by another process could take a share of them. Without the
options a second bind fails with EADDRINUSE, which is what tells a
consumer that the port is taken (tests/test_socket_assumptions.py).

TCP listening sockets do get SO_REUSEADDR: on Linux it only allows a
restart while old connections are in TIME_WAIT, never a second listener.
"""

from __future__ import annotations

import errno
import socket

from .errors import AddressNotAvailableError, BindError, PermissionDeniedError, PortInUseError

#: The receive buffer asked for; Linux caps it at net.core.rmem_max and
#: doubles it. 4 MiB gives 8 MiB where rmem_max allows it, about 3,600
#: datagrams of a Sophos Firewall (each takes about 2.3 KiB of buffer,
#: whatever its size up to the MTU): half a minute at 100 lines a second
#: while the event loop is busy elsewhere. With 1 MiB, 66 of 726,000
#: legacy lines were dropped in 16 hours on a Home Assistant VM (2026-12-20).
#: Where rmem_max is lower the kernel grants less, without an error;
#: ``rcvbuf_effective`` and ``rmem_max`` in the statistics show it.
DEFAULT_RCVBUF = 4 << 20


def _ipv6_usable() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM):
            return True
    except OSError:
        return False


def _bind_error(err: OSError, port: int, where: str) -> BindError:
    if err.errno == errno.EADDRINUSE:
        return PortInUseError(f"port {port} is already in use ({where})", port=port)
    if err.errno in (errno.EACCES, errno.EPERM):
        return PermissionDeniedError(
            f"no permission to bind port {port} ({where}); ports below 1024 need privileges",
            port=port,
        )
    if err.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
        return AddressNotAvailableError(
            f"{where} is not an address of this host (port {port})", port=port
        )
    return BindError(f"cannot bind port {port} ({where}): {err.strerror}", port=port)


def _family_and_address(bind: str | None) -> tuple[socket.AddressFamily, str, bool]:
    """Address family, bind address and whether to accept IPv4 on an IPv6 socket."""
    if bind is None:
        if _ipv6_usable():
            return socket.AF_INET6, "::", True
        return socket.AF_INET, "0.0.0.0", False  # noqa: S104 -- every address is the point
    if ":" in bind:
        return socket.AF_INET6, bind, False
    return socket.AF_INET, bind, False


def bind_socket(kind: socket.SocketKind, port: int, bind: str | None) -> socket.socket:
    """A bound, non-blocking socket; raises a :class:`BindError` subclass."""
    family, address, dual_stack = _family_and_address(bind)
    try:
        sock = socket.socket(family, kind)
    except OSError as err:  # an IPv6 address on a host without IPv6
        raise _bind_error(err, port, address) from err
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0 if dual_stack else 1)
        if kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, DEFAULT_RCVBUF)
            except OSError:  # pragma: no cover - a host that refuses the size keeps its default
                pass
        sock.bind((address, port))
        sock.setblocking(False)
    except OSError as err:
        sock.close()
        raise _bind_error(err, port, f"{address}") from err
    return sock


def receive_buffer(sock: socket.socket) -> int:
    """The receive buffer the kernel actually granted, in bytes."""
    size: int = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    return size
