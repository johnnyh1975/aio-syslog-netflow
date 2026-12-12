"""Fixtures for the Home Assistant tests: custom integrations on, and
sockets allowed on loopback (pytest-homeassistant-custom-component turns
them off by default)."""

from __future__ import annotations

import random
import socket
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def _custom_integrations(enable_custom_integrations: None) -> None:
    """Let Home Assistant load tests_ha/custom_components."""


@pytest.fixture(autouse=True)
def _loopback(socket_enabled: None) -> None:
    """Real sockets, as the library's own tests use; only 127.0.0.x."""


@pytest.fixture
def udp_port() -> Iterator[int]:
    """A UDP port that was free a moment ago, below the ephemeral range."""
    rng = random.SystemRandom()
    for _ in range(200):
        port = rng.randint(20000, 32000)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        yield port
        return
    pytest.fail("no free port for the test")
