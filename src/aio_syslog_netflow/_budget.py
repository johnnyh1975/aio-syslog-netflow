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
#: sender's address and its text, the arrival time and the queue slot, 250
#: to 330 bytes on CPython 3.13 and 3.14 as measured by tests/test_load.py.
#: Counting it keeps the ring's byte limit true for a flood of tiny
#: datagrams too.
ENTRY_OVERHEAD = 320


#: 1/FAIR_RESERVE of a ring is kept for senders below their fair share: in
#: it, a sender holding more than the ring divided by the senders in it (at
#: least two) is refused, so one sender (or one forged address) flooding
#: the port cannot take the last of it from the others.
FAIR_RESERVE = 4


class ByteRing[T]:
    """A FIFO bounded by the bytes its entries carry, shared fairly by senders.

    Entries pushed with an ``owner`` count towards that owner. The ring
    fills first come first served, until only ``max_bytes // FAIR_RESERVE``
    is left; that reserve goes only to owners holding less than their fair
    share (``max_bytes`` divided by the owners with entries in the ring).
    A single sender can therefore still use the whole ring.
    """

    __slots__ = ("_by_owner", "_entries", "_reserve_at", "_used", "fair_refusals", "max_bytes")

    def __init__(self, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = max_bytes
        self._reserve_at = max_bytes - max_bytes // FAIR_RESERVE
        self._entries: deque[tuple[T, int, object]] = deque()
        self._by_owner: dict[object, int] = {}
        self._used = 0
        #: Pushes refused because their owner held more than its share.
        self.fair_refusals = 0

    def push(self, item: T, size: int, owner: object = None) -> bool:
        """Add ``item`` if it fits. ``False`` means it was refused, not stored."""
        if size < 0:
            raise ValueError("size must not be negative")
        cost = size + ENTRY_OVERHEAD
        used = self._used + cost
        if used > self.max_bytes:
            return False
        if owner is not None:
            by_owner = self._by_owner
            held = by_owner.get(owner, 0)
            if used > self._reserve_at:
                # At least two: the reserve is for a sender not here yet.
                owners = max(len(by_owner) + (held == 0), 2)
                if held + cost > self.max_bytes // owners:
                    self.fair_refusals += 1
                    return False
            by_owner[owner] = held + cost
        self._entries.append((item, cost, owner))
        self._used = used
        return True

    def pop(self) -> T:
        """The oldest entry. Raises ``IndexError`` when empty."""
        item, cost, owner = self._entries.popleft()
        self._used -= cost
        if owner is not None:
            left = self._by_owner[owner] - cost
            if left:
                self._by_owner[owner] = left
            else:
                del self._by_owner[owner]
        return item

    def clear(self) -> int:
        """Drop everything; returns how many entries were dropped."""
        dropped = len(self._entries)
        self._entries.clear()
        self._by_owner.clear()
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
            self._used = sum(cost for _, cost, _ in kept)
            by_owner: dict[object, int] = {}
            for _, cost, owner in kept:
                if owner is not None:
                    by_owner[owner] = by_owner.get(owner, 0) + cost
            self._by_owner = by_owner
        return dropped

    def held_by(self, owner: object) -> int:
        """Bytes, overhead included, of the entries ``owner`` has in the ring."""
        return self._by_owner.get(owner, 0)

    @property
    def owners(self) -> int:
        """Owners with entries in the ring."""
        return len(self._by_owner)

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
