"""Shared fixtures: free ports on the loopback interface."""

from __future__ import annotations

import socket

import pytest


@pytest.fixture
def udp_port() -> int:
    """A UDP port that was free a moment ago on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port
