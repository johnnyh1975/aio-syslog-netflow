"""Exports and flows an exporter sent that never arrived, from its
sequence numbers.

A version 5 header carries ``flow_sequence``, by the specification the
number of flows the exporter sent before this export, modulo 2**32. Not
every exporter keeps to that: some number their export datagrams
instead. So the rule is learned per exporting process rather than
assumed: the tracker watches until :data:`LEARN_AFTER` exports in a row
land exactly where one rule says, and reports nothing before. An export
of a single flow fits both rules and teaches nothing; an exporter that
only ever sends one flow per export is never judged. Reporting a loss
under the wrong rule would invent one on almost every export, which is
worse than staying quiet.

Once the rule is known, the next export should start where this one
ended; a higher number means exports went missing on the way, wherever
they were lost (network, kernel buffer, this listener's ring). The count
is in the exporter's own unit, :class:`Numbering`, flows or exports, and
the two are never added together.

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
from enum import StrEnum
from typing import cast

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
#: Exports in a row that must land exactly where one rule says before
#: that rule is believed.
LEARN_AFTER = 2


class Numbering(StrEnum):
    """What an exporter's sequence number counts."""

    FLOWS = "flows"
    EXPORTS = "exports"


@dataclass(slots=True)
class Gap:
    """What one export says about the exports before it. ``missing`` and
    ``recovered`` are in ``numbering``'s unit; it is None while the
    exporter's rule is still being learned."""

    missing: int = 0
    recovered: int = 0
    out_of_order: bool = False
    restarted: bool = False
    numbering: Numbering | None = None


@dataclass(slots=True)
class _State:
    expected: int  # once learned: the next sequence number; before: the last one
    numbering: Numbering | None = None
    count: int = 0  # while learning: flows in the last export
    candidate: Numbering | None = None  # while learning: the rule seen last
    agreed: int = 0  # while learning: exports in a row that fit ``candidate``
    behind: int = 0  # exports in a row behind ``expected``
    gaps: list[tuple[int, int]] = field(default_factory=list)  # (start, length)


def _span(numbering: Numbering, count: int) -> int:
    return count if numbering is Numbering.FLOWS else 1


class SequenceTracker:
    """Expected sequence numbers per exporting process.

    ``numbering`` fixes the rule for every exporter instead of learning
    it, for a caller who knows its devices.
    """

    __slots__ = ("_fixed", "_limit", "_states", "evicted")

    def __init__(self, limit: int = MAX_EXPORTERS, numbering: Numbering | None = None) -> None:
        self._states: OrderedDict[tuple[str, int], _State] = OrderedDict()
        self._limit = limit
        self._fixed = numbering
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._states)

    @property
    def learning(self) -> int:
        """Exporting processes whose rule is not known yet."""
        return sum(1 for state in self._states.values() if state.numbering is None)

    def numbering(self, exporter: str, domain: int) -> Numbering | None:
        """The rule learned for one exporting process, if any."""
        state = self._states.get((exporter, domain))
        return None if state is None else state.numbering

    def observe(self, exporter: str, domain: int, sequence: int, count: int) -> Gap:
        """Record an export of ``count`` flows starting at ``sequence``."""
        key = (exporter, domain)
        state = self._states.get(key)
        if state is None:
            fixed = self._fixed
            if fixed is None:
                self._remember(key, _State(sequence, count=count))
            else:
                self._remember(key, _State((sequence + _span(fixed, count)) % _WRAP, fixed))
            return Gap(numbering=fixed)
        self._states.move_to_end(key)
        numbering = state.numbering
        if numbering is None:
            _learn(state, sequence, count)
            return Gap(numbering=state.numbering)
        following = (sequence + _span(numbering, count)) % _WRAP
        ahead = (sequence - state.expected + _HALF) % _WRAP - _HALF
        if ahead == 0:
            state.expected, state.behind = following, 0
            return Gap(numbering=numbering)
        if 0 < ahead <= MAX_GAP:
            state.gaps.append((state.expected, ahead))
            del state.gaps[:-OPEN_GAPS]
            state.expected, state.behind = following, 0
            return Gap(missing=ahead, numbering=numbering)
        if -REORDER_WINDOW <= ahead < 0:
            state.behind += 1
            if state.behind < RESTART_STREAK:
                recovered = _fill(state.gaps, sequence, _span(numbering, count))
                return Gap(recovered=recovered, out_of_order=True, numbering=numbering)
        # A restarted exporter counts the way it did before.
        self._states[key] = _State(following, numbering)
        return Gap(restarted=True, numbering=numbering)

    def _remember(self, key: tuple[str, int], state: _State) -> None:
        same_address = [k for k in self._states if k[0] == key[0]]
        if len(same_address) >= MAX_DOMAINS_PER_ADDRESS:
            del self._states[same_address[0]]
            self.evicted += 1
        elif len(self._states) >= self._limit:
            self._states.popitem(last=False)
            self.evicted += 1
        self._states[key] = state


def _learn(state: _State, sequence: int, count: int) -> None:
    """Fold one export into what is known about an exporter's rule."""
    by_exports = (state.expected + 1) % _WRAP
    by_flows = (state.expected + state.count) % _WRAP
    if by_exports != by_flows:  # an export of one flow fits both and says nothing
        rule = (
            Numbering.EXPORTS
            if sequence == by_exports
            else Numbering.FLOWS
            if sequence == by_flows
            else None
        )
        if rule is None:
            state.candidate, state.agreed = None, 0
        elif rule is state.candidate:
            state.agreed += 1
        else:
            state.candidate, state.agreed = rule, 1
    state.expected, state.count = sequence, count
    if state.agreed >= LEARN_AFTER:
        numbering = cast(Numbering, state.candidate)
        state.numbering = numbering
        state.expected = (sequence + _span(numbering, count)) % _WRAP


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
