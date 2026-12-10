"""Flows an exporter sent that never arrived, from its sequence numbers.

A version 5 header carries ``flow_sequence``, the number of flows the
exporter sent before this export, modulo 2**32. The next export should
start where this one ended; a higher number means flows went missing on
the way, wherever they were lost (network, kernel buffer, this
listener's ring). It is an estimate: an export that arrives late is
first counted as missing and then as out of order.

Each exporting process (sender address and observation domain) is
tracked on its own. Their number is bounded so that forged senders
cannot grow the table: the one heard from least recently is forgotten.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

_WRAP = 1 << 32
_HALF = 1 << 31

#: Exporting processes remembered per listener.
MAX_EXPORTERS = 256
#: A jump forward by more flows than this is a restarted exporter, not a loss.
MAX_GAP = 1 << 20
#: An export this many flows behind the expected number arrived late;
#: further behind, the exporter restarted.
REORDER_WINDOW = 1 << 12


@dataclass(slots=True)
class Gap:
    """What one export says about the flows before it."""

    missing: int = 0
    out_of_order: bool = False
    restarted: bool = False


class SequenceTracker:
    """Expected sequence numbers per exporting process."""

    __slots__ = ("_expected", "_limit", "evicted")

    def __init__(self, limit: int = MAX_EXPORTERS) -> None:
        self._expected: OrderedDict[tuple[str, int], int] = OrderedDict()
        self._limit = limit
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._expected)

    def observe(self, exporter: str, domain: int, sequence: int, count: int) -> Gap:
        """Record an export of ``count`` flows starting at ``sequence``."""
        key = (exporter, domain)
        expected = self._expected.get(key)
        following = (sequence + count) % _WRAP
        if expected is None:
            self._remember(key, following)
            return Gap()
        self._expected.move_to_end(key)
        ahead = (sequence - expected + _HALF) % _WRAP - _HALF
        if ahead == 0:
            self._expected[key] = following
            return Gap()
        if 0 < ahead <= MAX_GAP:
            self._expected[key] = following
            return Gap(missing=ahead)
        if -REORDER_WINDOW <= ahead < 0:
            return Gap(out_of_order=True)
        self._expected[key] = following
        return Gap(restarted=True)

    def _remember(self, key: tuple[str, int], following: int) -> None:
        if len(self._expected) >= self._limit:
            self._expected.popitem(last=False)
            self.evicted += 1
        self._expected[key] = following
