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

Some exporters count flows but write the number they reach *with* the
export into it, not before it (softflowd, for IPFIX), and leave options
records out. That is a rule of its own, :attr:`_Rule.INCLUDED`: once it is
learned, the start of an export is its number less its own flows, and all
that follows is judged as for an exporter that numbers flows.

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
from enum import Enum, StrEnum

_WRAP = 1 << 32
_HALF = 1 << 31

#: Exporting processes remembered per listener, and per sender address.
MAX_EXPORTERS = 256
MAX_DOMAINS_PER_ADDRESS = 16
#: An exporting process heard within this many seconds is never pushed out
#: by a newcomer of its own address: the newcomer is not tracked
#: (``exporters_crowded``), which health reports.
KEEP_HEARD = 600.0
#: A jump forward by more flows than this is a restarted exporter, not a loss.
MAX_GAP = 1 << 20
#: An export this many flows behind the expected number arrived late;
#: further behind, the exporter restarted.
REORDER_WINDOW = 1 << 12
#: A jump ahead by more than this (in the exporter's unit) is believed only
#: once the next export follows on from it, by at most this much again.
CONFIRM_JUMP = REORDER_WINDOW
#: How much further than CONFIRM_JUMP an export may follow on from a far
#: jump whose own export was cut short: the flows one datagram can leave
#: uncounted (a record takes at least a byte of the largest datagram).
UNCOUNTED_JUMP = 9216
#: Seconds after a far jump before exports that follow on from it confirm
#: it: forged exports sent back to back are no exporter going on, and a
#: real exporter's export on its old numbering in the meantime shows the
#: jump false.
CONFIRM_AFTER = 10.0
#: Seconds after a loss within which a late export may still fill it: a
#: late export is late by milliseconds or seconds, so a forged "late" one
#: sent long after cannot cancel a real loss.
RECOVER_WITHIN = 10.0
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


class _Rule(Enum):
    """How an exporter fills in its sequence numbers."""

    EXPORTS = "exports"
    #: The flows sent before the export, options records among them.
    FLOWS = "flows"
    #: The flows sent up to and with the export, without options records.
    INCLUDED = "included"

    @property
    def numbering(self) -> Numbering:
        return Numbering.EXPORTS if self is _Rule.EXPORTS else Numbering.FLOWS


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
    #: Its address had MAX_DOMAINS_PER_ADDRESS processes heard lately: this
    #: one is not tracked (a forger's new domains, or too many processes).
    crowded: bool = False


@dataclass(slots=True)
class _State:
    last: int  # sequence number of the last export
    count: int  # flows (and options records) in the last export
    numbering: Numbering | None = None
    included: bool = False  # the rule is INCLUDED (``numbering`` is FLOWS)
    expected: int = 0  # once learned: the next sequence number
    candidate: _Rule | None = None  # the rule seen last (learning) or the other one
    agreed: int = 0  # exports in a row that fit ``candidate``
    counts: tuple[int, ...] = ()  # while learning: up to two flow counts behind ``agreed``
    behind: int = 0  # exports in a row behind ``expected``
    gaps: list[tuple[int, int, float]] = field(default_factory=list)  # (start, length, when)
    unsure: bool = False  # the last export's flows were not all counted
    exports: int = 0  # exports seen while learning
    #: A far jump waiting to be confirmed.
    pending: _Jump | None = None
    heard_at: float | None = None


@dataclass(slots=True)
class _Jump:
    """A far jump that exports following on from it confirm."""

    after: int  # the number the next export on from it should have
    jumped: int | None  # how far it went; None for a restart
    since: float  # when it came
    loose: bool = False  # its flows were not all counted
    further: int = 0  # missed since, while following on


_V9_STREAM = 1 << 32
_V5_STREAM = 2 << 32


def stream(version: int, domain: int) -> int:
    """The tracker's key for an exporting process: v5, v9 and IPFIX from
    one address number their exports apart, even with the same domain."""
    if version == 5:  # noqa: PLR2004 -- the version
        return domain | _V5_STREAM
    return domain | _V9_STREAM if version == 9 else domain  # noqa: PLR2004


@dataclass(slots=True, frozen=True)
class _Sent:
    """An export as it was sent: its number, its flows with options
    records, and without."""

    sequence: int
    count: int
    flows: int

    def start(self, state: _State) -> int:
        """Where it starts, by the rule known for its exporter."""
        return (self.sequence - self.flows) % _WRAP if state.included else self.sequence

    def counted(self, state: _State) -> int:
        """What it moves the numbering on by, if that counts flows."""
        return self.flows if state.included else self.count


def _span(numbering: Numbering, count: int) -> int:
    return count if numbering is Numbering.FLOWS else 1


class SequenceTracker:
    """Expected sequence numbers per exporting process.

    ``numbering`` fixes the rule for every exporter instead of learning
    it, for a caller who knows its devices.
    """

    __slots__ = ("_fixed", "_limit", "_now", "_states", "crowded", "evicted")

    def __init__(self, limit: int = MAX_EXPORTERS, numbering: Numbering | None = None) -> None:
        self._states: OrderedDict[tuple[str, int], _State] = OrderedDict()
        self._limit = limit
        self._fixed = numbering
        self.evicted = 0
        self.crowded = 0
        self._now: float | None = None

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

    def observe(  # noqa: PLR0913 -- the export and when it came
        self,
        exporter: str,
        domain: int,
        sequence: int,
        count: int,
        *,
        options: int = 0,
        complete: bool = True,
        at: float | None = None,
    ) -> Gap:
        """Record an export numbered ``sequence`` with ``count`` flows,
        ``options`` of them options records; ``complete=False`` if it held
        more flows than ``count`` says.
        ``at`` is when it came (seconds): far jumps are confirmed only
        CONFIRM_AFTER later, late exports fill gaps only RECOVER_WITHIN
        after them. Without it neither is waited for."""
        self._now = at
        key = (exporter, domain)
        state = self._states.get(key)
        follows = True
        had = None
        if state is None:
            if not self._remember(key, self._fresh(sequence, count)):
                return Gap(numbering=self._fixed, crowded=True)
            gap = Gap(numbering=self._fixed)
        else:
            state.heard_at = at
            self._states.move_to_end(key)
            sent = _Sent(sequence, count, count - options)
            follows = _near(state, sent.start(state))
            had = state.pending
            try:
                gap = self._judge(key, state, sent, complete=complete)
            finally:
                state.last, state.count = sequence, count
            # One that confirmed a far jump followed on from it.
            follows |= had is not None and state.pending is None and not gap.outlier
        # An incomplete export leaves the next number unknown, but only if
        # it followed on: one far off is a stranger's (or a jump still to
        # be confirmed), and a forged one must not make the next real
        # export's number be taken as it comes, hiding a real gap.
        if not complete:
            # The state judged may have been replaced by a fresh one (a
            # restart): that one starts from this export.
            judged, state = state, self._states[key]
            if state.included:
                # Its number says where the next one starts all the same.
                state.count = 0
            elif follows or state is not judged:
                state.unsure, state.count = True, 0
            if state.pending is not None and state.numbering is Numbering.FLOWS:
                # A jump to be confirmed counted too few flows: the next
                # export may follow on from it by more than its count, by
                # at most what one datagram leaves uncounted.
                state.pending.loose = True
        return gap

    def _fresh(self, sequence: int, count: int) -> _State:
        state = _State(sequence, count, self._fixed, exports=1, heard_at=self._now)
        if self._fixed is not None:
            state.expected = (sequence + _span(self._fixed, count)) % _WRAP
        return state

    def _judge(self, key: tuple[str, int], state: _State, sent: _Sent, *, complete: bool) -> Gap:
        numbering = state.numbering
        sequence, count = sent.start(state), sent.counted(state)
        if state.unsure:
            state.unsure = False
            if numbering is Numbering.FLOWS:
                state.expected = sequence
        if numbering is None:
            step = (sent.sequence - state.last) % _WRAP
            _learn(state, sent)
            # After an export of one flow (or of none that could be read)
            # every rule expects the same, so none can be learned, and a
            # step ahead speaks for no second process.
            if not (state.count < 2 and 0 < step <= CONFIRM_JUMP):
                state.exports += 1
            unlearned = state.numbering is None and state.exports >= UNLEARNED_AFTER
            return Gap(numbering=state.numbering, unlearned=unlearned)
        following = (sequence + _span(numbering, count)) % _WRAP
        if state.included and not complete and state.pending is None:
            # Flows not counted make it seem to start later than it did,
            # by at most what one datagram leaves uncounted: no gap to tell.
            if (sequence - state.expected) % _WRAP <= UNCOUNTED_JUMP:
                state.expected, state.behind = following, 0
                return Gap(numbering=numbering)
        outlier = False
        if state.pending is not None:
            confirmed = self._confirm(key, state, state.pending, sequence, sent, following)
            if confirmed is not None:
                return confirmed
            state.pending = None
            outlier = True
        gap = self._follow(key, state, numbering, sequence, sent, following)
        gap.outlier = outlier
        return gap

    def _confirm(  # noqa: PLR0913 -- the export and what it is judged by
        self,
        key: tuple[str, int],
        state: _State,
        pending: _Jump,
        sequence: int,
        sent: _Sent,
        following: int,
    ) -> Gap | None:
        """What a far jump before this export said, if this export follows
        on from it: the gap or restart once CONFIRM_AFTER has passed, else
        nothing yet (the jump still waits). None if it does not follow on
        (the jump was an outlier)."""
        beyond = (sequence - pending.after + _HALF) % _WRAP - _HALF
        # Flows not counted move the next number on by as many.
        numbering = state.numbering
        if pending.jumped is not None and CONFIRM_JUMP < beyond <= MAX_GAP:
            # A second far loss ahead of the first, before it was
            # confirmed: an exporter losing much twice, not a stranger
            # (exports behind the jump still make it an outlier, and a
            # restart is never chained). The losses add up and wait.
            total = pending.jumped + pending.further + beyond
            pending.jumped = total if total <= MAX_GAP else None
            pending.after, pending.further, pending.loose = following, 0, False
            return Gap(numbering=numbering)
        if not 0 <= beyond <= CONFIRM_JUMP + (UNCOUNTED_JUMP if pending.loose else 0):
            return None
        now = self._now
        if now is not None and now - pending.since < CONFIRM_AFTER:
            pending.after, pending.loose = following, False
            pending.further += beyond
            return Gap(numbering=numbering)
        state.pending = None
        if pending.jumped is None:
            fresh = self._fresh(sent.sequence, sent.count)
            self._states[key] = fresh
            return Gap(restarted=True, numbering=fresh.numbering)
        missing = pending.jumped + pending.further + beyond
        # Late exports may fill the jump itself; the losses after it lie
        # between exports that followed on, and are only counted.
        state.gaps.append((state.expected, pending.jumped, self._when()))
        del state.gaps[:-OPEN_GAPS]
        state.expected, state.behind = following, 0
        return Gap(missing=missing, numbering=numbering)

    def _when(self) -> float:
        return float("inf") if self._now is None else self._now

    def _follow(  # noqa: PLR0913 -- the export and what it is judged by
        self,
        key: tuple[str, int],
        state: _State,
        numbering: Numbering,
        sequence: int,
        sent: _Sent,
        following: int,
    ) -> Gap:
        if sequence == state.expected:
            state.expected, state.behind, state.agreed = following, 0, 0
            return Gap(numbering=numbering)
        if self._fixed is None and _relearn(state, sent):
            return Gap(numbering=state.numbering)
        ahead = (sequence - state.expected + _HALF) % _WRAP - _HALF
        if ahead > CONFIRM_JUMP or ahead < -REORDER_WINDOW:
            # A large loss or a restart: believed once the next export
            # follows on from it.
            jumped = ahead if 0 < ahead <= MAX_GAP else None
            state.pending = _Jump(following, jumped, self._when())
            return Gap(numbering=numbering)
        if 0 < ahead <= MAX_GAP:
            state.gaps.append((state.expected, ahead, self._when()))
            del state.gaps[:-OPEN_GAPS]
            state.expected, state.behind = following, 0
            return Gap(missing=ahead, numbering=numbering)
        # Behind, within REORDER_WINDOW: late, or a restart once
        # RESTART_STREAK exports in a row are.
        state.behind += 1
        if state.behind < RESTART_STREAK:
            recovered = _fill(
                state.gaps, sequence, _span(numbering, sent.counted(state)), self._now
            )
            return Gap(recovered=recovered, out_of_order=True, numbering=numbering)
        # A restarted exporter may come back configured differently: its
        # rule is learned again unless the caller fixed it.
        fresh = self._fresh(sent.sequence, sent.count)
        self._states[key] = fresh
        return Gap(restarted=True, numbering=fresh.numbering)

    def _remember(self, key: tuple[str, int], state: _State) -> bool:
        """Track ``state``; False if its address is full of processes heard
        within KEEP_HEARD."""
        same_address = [k for k in self._states if k[0] == key[0]]
        if len(same_address) >= MAX_DOMAINS_PER_ADDRESS:
            # The address's own processes: only one silent for KEEP_HEARD
            # makes room, the longest silent first. A forger's new domains
            # in its name must not push out the real exporter, whether its
            # numbering is learned or not; they are not tracked instead,
            # and that shows.
            stale = [k for k in same_address if self._stale(self._states[k])]
            if not stale:
                self.crowded += 1
                return False
            del self._states[min(stale, key=lambda k: self._heard(self._states[k]))]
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
        return True

    def _stale(self, state: _State) -> bool:
        now = self._now
        return now is not None and now - self._heard(state) >= KEEP_HEARD

    @staticmethod
    def _heard(state: _State) -> float:
        return float("-inf") if state.heard_at is None else state.heard_at


def _rule(state: _State, sent: _Sent) -> _Rule | None:
    """The rule that an export's number fits exactly after the last one.
    After an export of one flow the first two rules agree, and after one
    of no flows a single lost one-flow export would look like the other
    rule; neither says anything. Two exports of the same size fit FLOWS
    and INCLUDED alike: that speaks for the rule seen before, else for the
    one the standards name."""
    if state.count < 2:
        return None
    step = (sent.sequence - state.last) % _WRAP
    fits = [
        rule
        for rule, expected in (
            (_Rule.EXPORTS, 1),
            (_Rule.FLOWS, state.count),
            (_Rule.INCLUDED, sent.flows),
        )
        if step == expected > 0
    ]
    if not fits:
        return None
    before = _known(state) or state.candidate
    return before if before in fits else fits[0]


def _known(state: _State) -> _Rule | None:
    """The rule learned (or fixed), if any."""
    if state.numbering is None:
        return None
    if state.included:
        return _Rule.INCLUDED
    return _Rule.EXPORTS if state.numbering is Numbering.EXPORTS else _Rule.FLOWS


def _believe(state: _State, rule: _Rule, sent: _Sent) -> None:
    """Judge by ``rule`` from the next export on."""
    state.numbering, state.included = rule.numbering, rule is _Rule.INCLUDED
    state.agreed, state.candidate = 0, None
    span = _span(rule.numbering, sent.counted(state))
    state.expected = (sent.start(state) + span) % _WRAP


def _learn(state: _State, sent: _Sent) -> None:
    """Fold one export into what is known about an exporter's rule."""
    if state.count < 2:
        return
    rule = _rule(state, sent)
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
        _believe(state, rule, sent)


def _relearn(state: _State, sent: _Sent) -> bool:
    """Whether an export that misses the learned rule, and fits the same
    other one exactly for the RELEARN_AFTER-th time in a row, switches the
    rule."""
    rule = _rule(state, sent)
    if rule is None or rule is _known(state):
        state.agreed = 0
        return False
    if rule is not state.candidate:
        state.candidate, state.agreed = rule, 0
    state.agreed += 1
    if state.agreed < RELEARN_AFTER:
        return False
    state.behind, state.gaps = 0, []
    _believe(state, rule, sent)
    return True


def _fill(gaps: list[tuple[int, int, float]], sequence: int, count: int, now: float | None) -> int:
    """Take the flows ``sequence`` to ``sequence + count`` out of the gap they
    fall into, if it opened RECOVER_WITHIN before ``now`` or later; returns
    how many of them had been counted missing."""
    if not count:
        return 0
    for index, (start, length, when) in enumerate(gaps):
        offset = (sequence - start) % _WRAP
        if offset < length:
            if now is not None and now - when > RECOVER_WITHIN:
                return 0  # too late for a late export: a duplicate, or forged
            filled = min(count, length - offset)
            rest = [
                (start, offset, when),
                ((sequence + filled) % _WRAP, length - offset - filled, when),
            ]
            gaps[index : index + 1] = [gap for gap in rest if gap[1]]
            # Splitting a gap adds one: the bound holds after a fill too.
            del gaps[:-OPEN_GAPS]
            return filled
    return 0


def _near(state: _State, sequence: int) -> bool:
    """Whether ``sequence`` follows on from the numbering, as far as the
    far-jump rule tells: within CONFIRM_JUMP ahead or REORDER_WINDOW
    behind of the next number. Before a numbering is learned, any does."""
    if state.numbering is None or state.unsure:
        return True
    ahead = (sequence - state.expected + _HALF) % _WRAP - _HALF
    return -REORDER_WINDOW <= ahead <= CONFIRM_JUMP
