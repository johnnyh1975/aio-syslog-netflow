"""Help for testing code that uses the library, without a device.

``message()`` turns a line into the :class:`SyslogMessage` a subscription
would receive for it, parsed as a listener parses it, so rules,
detectors and callbacks can be tested without a socket::

    from aio_syslog_netflow import parsers, testing

    line = testing.message(
        'device_name="SFW" log_type="Event" log_component="Gateway" '
        'message="Gateway WAN2 is Down"',
        parser=parsers.SOPHOS_SFOS,
    )

``advance_clock()`` moves the clock a subscription's health and silence
are measured with, so ``silent_after`` can be tested without waiting.

These are part of the public API, with the same stability promise.
"""

from __future__ import annotations

import math
import time
from datetime import tzinfo

from . import parsers
from ._hub import SubscriptionHandle
from ._listener import _parse
from ._localtime import LOCAL_TIME
from ._syslog.message import SyslogMessage, decode_syslog
from ._transport import Transport

__all__ = ["advance_clock", "message"]


def message(  # noqa: PLR0913 -- the subscription settings a message depends on
    data: str | bytes,
    *,
    source: str = "192.0.2.1",
    parser: parsers.Parser | None = None,
    transport: Transport = Transport.UDP,
    received_at: float | None = None,
    timezone: tzinfo | None = None,
    keep_raw: bool = False,
) -> SyslogMessage:
    """``data`` (one message, text or bytes) as a subscription with these
    settings receives it from ``source`` at ``received_at`` (default:
    now). Bad input gives a message with its problems counted, as on a
    port: this never raises for the content."""
    raw = data.encode() if isinstance(data, str) else bytes(data)
    at = time.time() if received_at is None else received_at
    if not math.isfinite(at):
        raise ValueError("received_at must be a finite time")
    zone = timezone or LOCAL_TIME
    decoded, _ = decode_syslog(
        raw, source=source, transport=transport, received_at=at, zone=zone, keep_raw=keep_raw
    )
    parsed, _, _, _ = _parse(decoded, parser, zone)
    return parsed


def advance_clock(handle: SubscriptionHandle, seconds: float) -> None:
    """Move the clock that ``handle``'s port measures health and silence
    with ``seconds`` ahead, as if that much time had passed with nothing
    received. It moves the whole port, every subscription on it, and only
    forward; ``last_seen()`` moves back by as much. For tests only.

    Freezing time in a test (Home Assistant's ``freezer``) also freezes
    the event loop, and then no datagram arrives; use this instead."""
    if isinstance(seconds, bool) or not isinstance(seconds, int | float) or not 0 <= seconds:
        raise ValueError(f"{seconds!r} is not a number of seconds to move ahead")
    handle._listener._advance_clock(float(seconds))  # noqa: SLF001 -- our own handle
