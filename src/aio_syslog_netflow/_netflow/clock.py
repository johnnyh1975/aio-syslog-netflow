"""Exporter uptime stamps as absolute time.

NetFlow v5 and v9 stamp a flow's first and last packet in milliseconds
of the exporter's uptime, a 32-bit counter that wraps after 49.7 days.
The export header carries the uptime and the wall-clock time of the same
moment, which turns the stamps into absolute time. Differences are taken
modulo 2**32, so a flow that started before the counter wrapped still
lands before the export. A stamp up to AHEAD after the header's (some
exporters stamp a few milliseconds later) is read as after it; the rest
of the range is the past, since a flow that has run for weeks is real
and one from the future is not.
"""

from __future__ import annotations

_WRAP = 1 << 32
#: Milliseconds a stamp may lie after its export: an hour.
AHEAD = 3_600_000


def uptime_delta_ms(later: int, earlier: int) -> int:
    """``later - earlier`` in milliseconds across a wrap of the counter."""
    return (later - earlier + AHEAD) % _WRAP - AHEAD


def absolute_time(stamp_ms: int, uptime_ms: int, export_time: float) -> float:
    """Seconds since the epoch of the uptime ``stamp_ms``, given that the
    exporter's uptime was ``uptime_ms`` at ``export_time``."""
    return export_time - uptime_delta_ms(uptime_ms, stamp_ms) / 1000
