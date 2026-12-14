"""Why messages or flows were lost before they reached a subscription."""

from __future__ import annotations

from enum import StrEnum


class LossReason(StrEnum):
    """The keys of ``losses`` in :class:`~aio_syslog_netflow.Batch`,
    :class:`~aio_syslog_netflow.FlowBatch` and the summaries. A string, so
    ``batch.losses.get("ring_overflow")`` works as well. 1.x may add
    reasons; count unknown ones as losses all the same."""

    #: Longer than the port's ``max_message`` (syslog) or than a datagram
    #: may be (NetFlow).
    OVERSIZE = "oversize"
    #: A TCP or TLS byte stream that could not be split into messages.
    FRAMING_ERRORS = "framing_errors"
    #: A TCP or TLS message cut at the connection's end.
    TRUNCATED = "truncated"
    #: A TLS handshake sent to a plain TCP port.
    TLS_ON_PLAIN_PORT = "tls_on_plain_port"
    #: The listener's queue was full.
    RING_OVERFLOW = "ring_overflow"
    #: The kernel dropped datagrams before the listener read them (Linux).
    KERNEL_DROPS = "kernel_drops"
    #: A bug in this library; please report it.
    INTERNAL_ERRORS = "internal_errors"
    #: A NetFlow datagram that does not follow its format.
    MALFORMED = "malformed"
    #: A NetFlow version the port does not decode.
    UNSUPPORTED_VERSION = "unsupported_version"
