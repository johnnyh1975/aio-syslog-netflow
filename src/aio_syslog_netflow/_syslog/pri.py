"""The ``<PRI>`` part that starts every syslog message (RFC 5424 6.2.1, RFC 3164 4.1.1)."""

from __future__ import annotations

from .._names import FACILITIES, SEVERITIES, Facility, Severity

#: Highest valid PRI value: facility 23, severity 7.
MAX_PRI = 191


def split_pri(data: bytes) -> tuple[Facility, Severity, int] | None:
    """``(facility, severity, offset of the rest)``, or ``None`` if ``data`` has no valid PRI.

    One to three digits between ``<`` and ``>``, no leading zero except
    ``<0>`` itself, at most 191.
    """
    if not data.startswith(b"<"):
        return None
    end = data.find(b">", 1, 5)
    if end < 2:
        return None
    digits = data[1:end]
    if not digits.isdigit() or (len(digits) > 1 and digits.startswith(b"0")):
        return None
    value = int(digits)
    if value > MAX_PRI:
        return None
    return FACILITIES[value >> 3], SEVERITIES[value & 7], end + 1
