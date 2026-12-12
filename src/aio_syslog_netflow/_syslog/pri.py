"""The ``<PRI>`` part that starts every syslog message (RFC 5424 6.2.1, RFC 3164 4.1.1)."""

from __future__ import annotations

from .._names import FACILITIES, SEVERITIES, Facility, Severity

#: Highest valid PRI value: facility 23, severity 7.
MAX_PRI = 191


def split_pri(data: bytes) -> tuple[Facility, Severity, int] | None:
    """``(facility, severity, offset of the rest)``, or ``None`` if ``data`` has no valid PRI.

    One to three digits between ``<`` and ``>``, at most 191. RFC 5424
    allows no leading zero (``<013>``), but some senders write one; such
    a PRI is read all the same, and :func:`has_leading_zero` tells.
    """
    if not data.startswith(b"<"):
        return None
    end = data.find(b">", 1, 5)
    if end < 2:
        return None
    digits = data[1:end]
    if not digits.isdigit():
        return None
    value = int(digits)
    if value > MAX_PRI:
        return None
    return FACILITIES[value >> 3], SEVERITIES[value & 7], end + 1


def has_leading_zero(data: bytes) -> bool:
    """Whether a PRI that :func:`split_pri` accepted has a leading zero."""
    return data[1:2] == b"0" and data[2:3] != b">"
