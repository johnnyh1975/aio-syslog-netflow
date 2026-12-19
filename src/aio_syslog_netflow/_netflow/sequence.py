"""Exports and flows an exporter sent that never arrived, from its
sequence numbers.

A version 5 header carries ``flow_sequence``, by the specification the
number of flows the exporter sent before this export, modulo 2**32. Not
every exporter keeps to that: some number their export datagrams
instead. So the rule is learned per exporting process rather than
assumed: the tracker watches until :data:`LEARN_AFTER` exports in a row
land exactly where one rule says, after exports of differing sizes (or
:data:`LEARN_AFTER_SAME_COUNT` if the sizes never differ, since regular
losses can mimic the other rule then), and reports nothing before. An
export after one of fewer than two flows teaches nothing; an exporter
that only ever sends one flow per export is never judged. Reporting a
loss under the wrong rule would invent one on almost every export,
which is worse than staying quiet. A rule learned wrong anyway (losses
that happened to fit, or forged exports) is replaced once
:data:`RELEARN_AFTER` exports in a row fit the other rule exactly, and a
restarted exporter is learned again from scratch.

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
is recognised by a large jump that the next export confirms, or by three
exports in a row that are all behind: a few late exports in a row are rare, a restart is not.
The windows for both are in the exporter's own unit: for an exporter
that numbers exports they span about thirty times as many flows.

An export whose flows could not all be counted (NetFlow v9 or IPFIX
data before its template arrived) still says what went missing before
it, but not where the next export starts: for an exporter that numbers
flows, the next export's number is taken as it comes, without a gap.

A jump ahead by more than :data:`CONFIRM_JUMP` (a large loss, or a
restart) is believed only once the next export follows on from it. One
forged export with a far number would otherwise report a million lost
flows, or have the rule learned again, and hide the real losses after
it; such an export is an outlier (``Gap.outlier`` on the export after
it) and the numbering goes on where it was.

Each exporting process (sender address and observation domain) is
tracked on its own. Their number is bounded, per address and in all, so
that forged senders cannot grow the table or push real exporters out of
it: the one heard from least recently is forgotten.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import StrEnum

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
#: A jump ahead by more than this (in the exporter's unit) is believed only
#: once the next export follows on from it, by at most this much again.
CONFIRM_JUMP = REORDER_WINDOW
#: This many exports in a row behind the expected number: a restart.
RESTART_STREAK = 3
#: Gaps remembered per exporting process, for late exports to fill.
OPEN_GAPS = 4
#: Exports in a row that must land exactly where one rule says before
#: that rule is believed, if their flow counts differ ...
LEARN_AFTER = 3
#: ... or, if every one of them carried the same number of flows, this
#: many: with a constant count, regular losses can mimic the other rule.
LEARN_AFTER_SAME_COUNT = 8
#: Exports in a row that miss the learned rule but land exactly where the
#: other one says, before the other rule replaces it.
RELEARN_AFTER = 3

#: Exports of one exporting process after which a rule still not learned
#: is reported (``Gap.unlearned``). A real exporter is learned within
#: LEARN_AFTER_SAME_COUNT exports; one that is not after this many is
#: most likely two exporting processes that share an address and an
#: observation domain, whose sequence numbers interleave.
UNLEARNED_AFTER = 32


class Numbering(StrEnum):
    """What an exporter's sequence numbers count: flows, or export
    datagrams. A string, so ``numbering == "flows"`` works."""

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
    #: The rule is still not known after UNLEARNED_AFTER exports.
    unlearned: bool = False
    #: The export before this one jumped far ahead and this one did not
    #: follow on from it: that number was not believed (CONFIRM_JUMP).
    outlier: bool = False


@dataclass(slots=True)
class _State:
    last: int  # sequence number of the last export
    count: int  # flows in the last export
    numbering: Numbering | None = None
    expected: int = 0  # once learned: the next sequence number
    candidate: Numbering | None = None  # the rule seen last (learning) or the other one
    agreed: int = 0  # exports in a row that fit ``candidate``
    counts: tuple[int, ...] = ()  # while learning: up to two flow counts behind ``agreed``
    behind: int = 0  # exports in a row behind ``expected``
    gaps: list[tuple[int, int]] = field(default_factory=list)  # (start, length)
    unsure: bool = False  # the last export's flows were not all counted
    exports: int = 0  # exports seen while learning
    #: A far jump waiting for the next export: (the number that export
    #: should have, how far the jump went or None for a restart, whether
    #: the jumped export's flows were not all counted).
    pending: tuple[int, int | None, bool] | None = None


_V9_STREAM = 1 << 32
_V5_STREAM = 2 << 32


def stream(version: int, domain: int) -> int:
    """The tracker's key for an exporting process: v5, v9 and IPFIX from
    one address number their exports apart, even with the same domain."""
    if version == 5:  # noqa: PLR2004 -- the version
        return domain | _V5_STREAM
    return domain | _V9_STREAM if version == 9 else domain  # noqa: PLR2004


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
        """The rule learned for one exporting process, if any. ``domain``
        is a :func:`stream` key, or a bare domain: then the IPFIX, v9 or
        v5 process with that number, the first one known."""
        for key in (domain, domain | _V9_STREAM, domain | _V5_STREAM):
            state = self._states.get((exporter, key))
            if state is not None:
                return state.numbering
        return None

    def observe(
        self, exporter: str, domain: int, sequence: int, count: int, *, complete: bool = True
    ) -> Gap:
        """Record an export of ``count`` flows starting at ``sequence``;
        ``complete=False`` if it held more flows than ``count`` says."""
        key = (exporter, domain)
        state = self._states.get(key)
        if state is None:
            gap = Gap(numbering=self._fixed)
            self._remember(key, self._fresh(sequence, count))
        else:
            self._states.move_to_end(key)
            try:
                gap = self._judge(key, state, sequence, count)
            finally:
                state.last, state.count = sequence, count
        if not complete:
            # The state judged may have been replaced by a fresh one.
            state = self._states[key]
            state.unsure, state.count = True, 0
            if state.pending is not None:
                state.pending = (*state.pending[:2], True)
        return gap

    def _fresh(self, sequence: int, count: int) -> _State:
        state = _State(sequence, count, self._fixed, exports=1)
        if self._fixed is not None:
            state.expected = (sequence + _span(self._fixed, count)) % _WRAP
        return state

    def _judge(self, key: tuple[str, int], state: _State, sequence: int, count: int) -> Gap:
        numbering = state.numbering
        if state.unsure:
            state.unsure = False
            if numbering is Numbering.FLOWS:
                state.expected = sequence
        if numbering is None:
            _learn(state, sequence, count)
            state.exports += 1
            unlearned = state.numbering is None and state.exports >= UNLEARNED_AFTER
            return Gap(numbering=state.numbering, unlearned=unlearned)
        following = (sequence + _span(numbering, count)) % _WRAP
        outlier = False
        if state.pending is not None:
            pending, state.pending = state.pending, None
            confirmed = self._confirm(key, state, pending, sequence, count, following)
            if confirmed is not None:
                return confirmed
            outlier = True
        gap = self._follow(key, state, numbering, sequence, count, following)
        gap.outlier = outlier
        return gap

    def _confirm(  # noqa: PLR0913 -- the export and what it is judged by
        self,
        key: tuple[str, int],
        state: _State,
        pending: tuple[int, int | None, bool],
        sequence: int,
        count: int,
        following: int,
    ) -> Gap | None:
        """The gap or restart a far jump before this export said, if this
        export follows on from it; None if it does not (an outlier)."""
        after_jump, jumped, loose = pending
        beyond = (sequence - after_jump + _HALF) % _WRAP - _HALF
        # Flows not counted move the next number on by as many.
        if not 0 <= beyond <= (MAX_GAP if loose else CONFIRM_JUMP):
            return None
        numbering = state.numbering
        if jumped is None:
            fresh = self._fresh(sequence, count)
            self._states[key] = fresh
            return Gap(restarted=True, numbering=fresh.numbering)
        state.gaps.append((state.expected, jumped))
        if beyond:
            state.gaps.append((after_jump, beyond))
        del state.gaps[:-OPEN_GAPS]
        state.expected, state.behind = following, 0
        return Gap(missing=jumped + beyond, numbering=numbering)

    def _follow(  # noqa: PLR0913 -- the export and what it is judged by
        self,
        key: tuple[str, int],
        state: _State,
        numbering: Numbering,
        sequence: int,
        count: int,
        following: int,
    ) -> Gap:
        if sequence == state.expected:
            state.expected, state.behind, state.agreed = following, 0, 0
            return Gap(numbering=numbering)
        if self._fixed is None and _relearn(state, sequence, count):
            return Gap(numbering=state.numbering)
        ahead = (sequence - state.expected + _HALF) % _WRAP - _HALF
        if ahead > CONFIRM_JUMP or ahead < -REORDER_WINDOW:
            # A large loss or a restart: believed once the next export
            # follows on from it.
            state.pending = (following, ahead if 0 < ahead <= MAX_GAP else None, False)
            return Gap(numbering=numbering)
        if 0 < ahead <= MAX_GAP:
            state.gaps.append((state.expected, ahead))
            del state.gaps[:-OPEN_GAPS]
            state.expected, state.behind = following, 0
            return Gap(missing=ahead, numbering=numbering)
        # Behind, within REORDER_WINDOW: late, or a restart once
        # RESTART_STREAK exports in a row are.
        state.behind += 1
        if state.behind < RESTART_STREAK:
            recovered = _fill(state.gaps, sequence, _span(numbering, count))
            return Gap(recovered=recovered, out_of_order=True, numbering=numbering)
        # A restarted exporter may come back configured differently: its
        # rule is learned again unless the caller fixed it.
        fresh = self._fresh(sequence, count)
        self._states[key] = fresh
        return Gap(restarted=True, numbering=fresh.numbering)

    def _remember(self, key: tuple[str, int], state: _State) -> None:
        same_address = [k for k in self._states if k[0] == key[0]]
        if len(same_address) >= MAX_DOMAINS_PER_ADDRESS:
            del self._states[same_address[0]]
            self.evicted += 1
        elif len(self._states) >= self._limit:
            # An exporter whose numbering was learned has sent a run of
            # exports that follow each other: it goes last. Addresses
            # that only ever sent a few exports, or forged ones, go first.
            unproven = None
            if self._fixed is None:
                unproven = next(
                    (k for k, known in self._states.items() if known.numbering is None), None
                )
            if unproven is None:
                self._states.popitem(last=False)
            else:
                del self._states[unproven]
            self.evicted += 1
        self._states[key] = state


def _rule(state: _State, sequence: int) -> Numbering | None:
    """The rule that ``sequence`` fits exactly after the last export, if
    exactly one does. After an export of one flow both rules agree, and
    after one of no flows a single lost one-flow export would look like
    the other rule; neither says anything."""
    if state.count < 2:
        return None
    if sequence == (state.last + 1) % _WRAP:
        return Numbering.EXPORTS
    if sequence == (state.last + state.count) % _WRAP:
        return Numbering.FLOWS
    return None


def _learn(state: _State, sequence: int, count: int) -> None:
    """Fold one export into what is known about an exporter's rule."""
    if state.count < 2:
        return
    rule = _rule(state, sequence)
    if rule is None:
        state.candidate, state.agreed, state.counts = None, 0, ()
        return
    if rule is not state.candidate:
        state.candidate, state.agreed, state.counts = rule, 0, ()
    state.agreed += 1
    if state.count not in state.counts:
        state.counts = (*state.counts, state.count)[-2:]
    if (state.agreed >= LEARN_AFTER and len(state.counts) > 1) or (
        state.agreed >= LEARN_AFTER_SAME_COUNT
    ):
        state.numbering, state.agreed, state.candidate = rule, 0, None
        state.expected = (sequence + _span(rule, count)) % _WRAP


def _relearn(state: _State, sequence: int, count: int) -> bool:
    """Whether an export that misses the learned rule, and fits the other
    one exactly for the RELEARN_AFTER-th time in a row, switches the rule."""
    rule = _rule(state, sequence)
    if rule is None or rule is state.numbering:
        state.agreed = 0
        return False
    state.agreed += 1
    if state.agreed < RELEARN_AFTER:
        return False
    state.numbering, state.agreed, state.behind, state.gaps = rule, 0, 0, []
    state.expected = (sequence + _span(rule, count)) % _WRAP
    return True


def _fill(gaps: list[tuple[int, int]], sequence: int, count: int) -> int:
    """Take the flows ``sequence`` to ``sequence + count`` out of the gap they
    fall into; returns how many of them had been counted missing."""
    if not count:
        return 0
    for index, (start, length) in enumerate(gaps):
        offset = (sequence - start) % _WRAP
        if offset < length:
            filled = min(count, length - offset)
            rest = [(start, offset), ((sequence + filled) % _WRAP, length - offset - filled)]
            gaps[index : index + 1] = [gap for gap in rest if gap[1]]
            # Splitting a gap adds one: the bound holds after a fill too.
            del gaps[:-OPEN_GAPS]
            return filled
    return 0
