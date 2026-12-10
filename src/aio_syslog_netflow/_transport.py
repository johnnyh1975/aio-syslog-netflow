"""The transports a message can arrive on, shared by syslog and NetFlow."""

from __future__ import annotations

from enum import StrEnum


class Transport(StrEnum):
    """How a message arrived."""

    UDP = "udp"
    TCP = "tcp"
    #: Syslog over TLS (RFC 5425): TCP with a TLS handshake first.
    TLS = "tls"
