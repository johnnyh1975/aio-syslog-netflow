"""When a window of an aggregator ran, across steps of the wall clock."""

from __future__ import annotations

from collections.abc import Callable

#: A difference between the wall clock and the window's own reckoning
#: beyond this is a step (NTP's first sync on a board without a real-time
#: clock), not drift or a slow call.
CLOCK_STEP = 5.0


def window_span(start: float, elapsed: float, wall: Callable[[], float]) -> tuple[float, float]:
    """The start and end of a window that began at ``start`` and ran for
    ``elapsed`` seconds of the monotonic clock. Windows follow each other
    without gaps; after a step of the wall clock the window ends now by
    the clock as it was set, and its start moves along."""
    end = start + max(0.0, elapsed)
    now = wall()
    if elapsed >= 0 and abs(now - end) > CLOCK_STEP:
        return now - elapsed, now
    return start, end
