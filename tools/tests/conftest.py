"""Shared fixtures: free ports on the loopback interface."""

from __future__ import annotations

import random
import socket

import pytest

# Below the ephemeral range of Linux (32768-60999) and macOS (49152-65535):
# a port the kernel hands to a test's client socket can then never be the
# port a listener is about to bind.
_TEST_PORTS = (20000, 32000)
_RANDOM = random.SystemRandom()  # unaffected by pytest-randomly's seeding


@pytest.fixture
def udp_port() -> int:
    """A UDP port that was free a moment ago on 127.0.0.1."""
    for _ in range(200):
        port = _RANDOM.randint(*_TEST_PORTS)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    pytest.fail("no free port for the test")
