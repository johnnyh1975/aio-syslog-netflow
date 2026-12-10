"""Shared fixtures. Tests use real sockets on the loopback interface.

Addresses in tests are loopback or the documentation ranges of RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and RFC 3849
(2001:db8::/32), never a real network.
"""

from __future__ import annotations

import os
import random
import socket

import pytest
from hypothesis import HealthCheck, settings

# "ci" is the default: fast enough for every push. "nightly" runs the same
# properties with a hundred times the examples and no time limit per
# example (.github/workflows/nightly.yml). A failure prints the example
# and a blob to reproduce it with @reproduce_failure.
settings.register_profile("ci", max_examples=200, print_blob=True)
settings.register_profile(
    "nightly",
    max_examples=20_000,
    deadline=None,
    print_blob=True,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))


def _ipv6_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


IPV6 = _ipv6_available()

requires_ipv6 = pytest.mark.skipif(not IPV6, reason="no IPv6 on this host")


# Below the ephemeral range of Linux (32768-60999) and macOS (49152-65535):
# a port the kernel hands to a test's client socket can then never be the
# port a listener is about to bind.
_TEST_PORTS = (20000, 32000)
_RANDOM = random.SystemRandom()  # unaffected by pytest-randomly's seeding


def _free_port(kind: socket.SocketKind) -> int:
    """A port that was free a moment ago on 127.0.0.1."""
    for _ in range(200):
        port = _RANDOM.randint(*_TEST_PORTS)
        with socket.socket(socket.AF_INET, kind) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    pytest.fail("no free port for the test")


@pytest.fixture
def udp_port() -> int:
    """A UDP port that was free a moment ago on 127.0.0.1."""
    return _free_port(socket.SOCK_DGRAM)


@pytest.fixture
def tcp_port() -> int:
    """A TCP port that was free a moment ago on 127.0.0.1."""
    return _free_port(socket.SOCK_STREAM)


def send_udp(
    port: int, *datagrams: bytes, host: str = "127.0.0.1", source: str | None = None
) -> None:
    """Send datagrams from a fresh socket on the same address family.

    ``source`` binds the sending socket first; on Linux every address in
    127.0.0.0/8 is local, so tests can play several senders.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if source is not None:
            sock.bind((source, 0))
        for datagram in datagrams:
            sock.sendto(datagram, (host, port))
