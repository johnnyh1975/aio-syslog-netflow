"""Flows an exporter sent that never arrived, from its sequence numbers.

A version 5 header carries ``flow_sequence``, the number of flows the
exporter sent before this export, modulo 2**32. The next export should
start where this one ended; a higher number means flows went missing on
the way, wherever they were lost (network, kernel buffer, this
listener's ring).

It is an estimate. An export that arrives late was first counted as
missing; when it falls into a gap reported before, its flows are
counted as recovered, so missing minus recovered is the best estimate.
An export slightly behind that fills no gap is a duplicate.

An exporter that starts counting again (reboot, configuration reload)
is recognised by a large jump, or by three exports in a row that are
all behind: a few late exports in a row are rare, a restart is not.

Each exporting process (sender address and observation domain) is
tracked on its own. Their number is bounded, per address and in all, so
that forged senders cannot grow the table or push real exporters out of
it: the one heard from least recently is forgotten.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

_WRAP = 1 << 32
_HALF = 1 << 31

#: Exporting processes remembered per listener, and per sender address.
MAX_EXPORTERS = 256
MAX_DOMAINS_PER_ADDRESS = 16
#: A jump forward by more flows than this is a restarted exporter, not a loss.
MAX_GAP = 1 << 20
#: An export this many flows behind the expected number arrived late;
#: further behind, the exporter restarted.
REORDER_WINDOW = 1 << 12
#: This many exports in a row behind the expected number: a restart.
RESTART_STREAK = 3
#: Gaps remembered per exporting process, for late exports to fill.
OPEN_GAPS = 4


@dataclass(slots=True)
class Gap:
    """What one export says about the flows before it."""

    missing: int = 0
    recovered: int = 0
    out_of_order: bool = False
    restarted: bool = False


@dataclass(slots=True)
class _State:
    expected: int
    behind: int = 0  # exports in a row behind ``expected``
    gaps: list[tuple[int, int]] = field(default_factory=list)  # (start, length)


class SequenceTracker:
    """Expected sequence numbers per exporting process."""

    __slots__ = ("_limit", "_states", "evicted")

    def __init__(self, limit: int = MAX_EXPORTERS) -> None:
        self._states: OrderedDict[tuple[str, int], _State] = OrderedDict()
        self._limit = limit
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._states)

    def observe(self, exporter: str, domain: int, sequence: int, count: int) -> Gap:
        """Record an export of ``count`` flows starting at ``sequence``."""
        key = (exporter, domain)
        following = (sequence + count) % _WRAP
        state = self._states.get(key)
        if state is None:
            self._remember(key, _State(following))
            return Gap()
        self._states.move_to_end(key)
        ahead = (sequence - state.expected + _HALF) % _WRAP - _HALF
        if ahead == 0:
            state.expected, state.behind = following, 0
            return Gap()
        if 0 < ahead <= MAX_GAP:
            state.gaps.append((state.expected, ahead))
            del state.gaps[:-OPEN_GAPS]
            state.expected, state.behind = following, 0
            return Gap(missing=ahead)
        if -REORDER_WINDOW <= ahead < 0:
            state.behind += 1
            if state.behind < RESTART_STREAK:
                return Gap(recovered=_fill(state.gaps, sequence, count), out_of_order=True)
        self._states[key] = _State(following)
        return Gap(restarted=True)

    def _remember(self, key: tuple[str, int], state: _State) -> None:
        same_address = [k for k in self._states if k[0] == key[0]]
        if len(same_address) >= MAX_DOMAINS_PER_ADDRESS:
            del self._states[same_address[0]]
            self.evicted += 1
        elif len(self._states) >= self._limit:
            self._states.popitem(last=False)
            self.evicted += 1
        self._states[key] = state


def _fill(gaps: list[tuple[int, int]], sequence: int, count: int) -> int:
    """Take the flows ``sequence`` to ``sequence + count`` out of the gap they
    fall into; returns how many of them had been counted missing."""
    for index, (start, length) in enumerate(gaps):
        offset = (sequence - start) % _WRAP
        if offset < length:
            filled = min(count, length - offset)
            rest = [(start, offset), ((sequence + filled) % _WRAP, length - offset - filled)]
            gaps[index : index + 1] = [gap for gap in rest if gap[1]]
            return filled
    return 0
