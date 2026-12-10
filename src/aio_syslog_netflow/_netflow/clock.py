"""Exporter uptime stamps as absolute time.

NetFlow v5 and v9 stamp a flow's first and last packet in milliseconds
of the exporter's uptime, a 32-bit counter that wraps after 49.7 days.
The export header carries the uptime and the wall-clock time of the same
moment, which turns the stamps into absolute time. Differences are taken
modulo 2**32 and read as signed, so a flow that started before the
counter wrapped, or a stamp a few milliseconds after the header's, still
lands next to the export time instead of 49.7 days away.
"""

from __future__ import annotations

_WRAP = 1 << 32
_HALF = 1 << 31


def uptime_delta_ms(later: int, earlier: int) -> int:
    """``later - earlier`` in milliseconds across a wrap of the counter."""
    return (later - earlier + _HALF) % _WRAP - _HALF


def absolute_time(stamp_ms: int, uptime_ms: int, export_time: float) -> float:
    """Seconds since the epoch of the uptime ``stamp_ms``, given that the
    exporter's uptime was ``uptime_ms`` at ``export_time``."""
    return export_time - uptime_delta_ms(uptime_ms, stamp_ms) / 1000
