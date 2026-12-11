"""Bounds on memory and on work per event-loop turn.

Both are counted in what they protect: the ring in bytes, the budget in
units of work (messages or flows) and time. A count of entries bounds
neither; one datagram can carry 64 KiB or expand to thousands of flows.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable

#: Memory per ring entry on top of its payload: the entry object, the
#: sender's address, the arrival time and the queue slot, 240 to 270 bytes
#: on CPython 3.13 as measured by tests/test_load.py. Counting it keeps
#: the ring's byte limit true for a flood of tiny datagrams too.
ENTRY_OVERHEAD = 288


class ByteRing[T]:
    """A FIFO bounded by the bytes its entries carry."""

    __slots__ = ("_entries", "_used", "max_bytes")

    def __init__(self, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = max_bytes
        self._entries: deque[tuple[T, int]] = deque()
        self._used = 0

    def push(self, item: T, size: int) -> bool:
        """Add ``item`` if it fits. ``False`` means it was refused, not stored."""
        if size < 0:
            raise ValueError("size must not be negative")
        cost = size + ENTRY_OVERHEAD
        if self._used + cost > self.max_bytes:
            return False
        self._entries.append((item, cost))
        self._used += cost
        return True

    def pop(self) -> T:
        """The oldest entry. Raises ``IndexError`` when empty."""
        item, cost = self._entries.popleft()
        self._used -= cost
        return item

    def clear(self) -> int:
        """Drop everything; returns how many entries were dropped."""
        dropped = len(self._entries)
        self._entries.clear()
        self._used = 0
        return dropped

    def discard_if(self, unwanted: Callable[[T], bool]) -> int:
        """Drop the entries ``unwanted`` names, keeping the order of the rest.

        Walks the whole ring: meant for rare events such as a subscription
        leaving, not for the receive path. Returns how many were dropped.
        """
        kept = deque(entry for entry in self._entries if not unwanted(entry[0]))
        dropped = len(self._entries) - len(kept)
        if dropped:
            self._entries = kept
            self._used = sum(cost for _, cost in kept)
        return dropped

    @property
    def used_bytes(self) -> int:
        return self._used

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)


class WorkBudget:
    """How much one event-loop turn may do: units of work, or time, whichever ends first."""

    __slots__ = ("_clock", "_deadline", "_units", "max_seconds", "max_units")

    def __init__(
        self,
        max_units: int = 2000,
        max_seconds: float = 0.005,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_units <= 0 or max_seconds <= 0:
            raise ValueError("max_units and max_seconds must be positive")
        self.max_units = max_units
        self.max_seconds = max_seconds
        self._clock = clock
        self._units = 0
        self._deadline = 0.0

    def start(self) -> None:
        """Begin a turn."""
        self._units = 0
        self._deadline = self._clock() + self.max_seconds

    def spend(self, units: int) -> None:
        self._units += units

    @property
    def units(self) -> int:
        return self._units

    @property
    def exhausted(self) -> bool:
        return self._units >= self.max_units or self._clock() >= self._deadline
