"""Events from syslog messages: "N matching messages within X seconds from
one key", as syslog-ng's grouping-by does, with a cooldown per key.

An :class:`EventRule` says which messages match (exact values or regular
expressions on fields, a highest severity), what they are grouped by
(``key``, by default the sender) and how many it takes within how long.
An :class:`EventDetector` feeds messages through its rules and returns an
:class:`Event` each time a group reaches its count; after that, the group
is quiet for ``cooldown`` seconds. State is per (rule, key) and bounded.

Baselines, anomaly scores and notification policy stay with the caller.
"""

from __future__ import annotations

import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import KW_ONLY, dataclass, field
from types import MappingProxyType
from typing import Final

from . import _fieldnames
from ._aggregate import MAX_ENTRIES, MIN_ENTRIES
from ._batch import Batch
from ._frozen import reduce_frozen
from ._names import Severity
from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: Rules per detector, conditions per rule, characters of a name.
MAX_RULES: Final = 64
MAX_CONDITIONS: Final = 16
MAX_NAME: Final = 64
#: Messages a rule may need, and the longest window and cooldown (a day).
MAX_COUNT: Final = 1000
MAX_SECONDS: Final = 86_400.0
#: Times held for all groups together, at most: a rule needing ``count``
#: messages keeps up to ``count`` times for each of its ``max_keys`` keys.
MAX_HELD_TIMES: Final = 4_194_304
#: Groups of all rules together, at most (``max_keys`` for each rule that
#: keeps groups): about 0.15 KB each, 0.9 KB with times held.
MAX_GROUPS: Final = 262_144
#: Characters of a key kept; a longer value is cut, so a sender cannot
#: make a group's key as large as a message.
MAX_KEY: Final = 256
#: Most events a rule may give per minute (``max_per_minute``).
MAX_PER_MINUTE: Final = 1000
#: How far a message's time may lie before what a group saw last without
#: being taken as the wall clock stepping back (NTP correcting a clock).
CLOCK_STEP: Final = 5.0

#: What an :class:`EventRule` matches a value with: equal text, or a
#: regular expression found in it.
type Condition = str | re.Pattern[str]

#: What an :class:`EventRule` reads a group's key or state from: a name
#: (a parsed field, or ``@`` and an attribute), or a function of the
#: message that returns the text, or None if the message has none.
type ValueOf = str | Callable[[SyslogMessage], str | None]


@dataclass(frozen=True, slots=True)
class Event:
    """Rule ``rule`` saw ``count`` matching messages for ``key`` between
    ``first`` and ``last`` (their ``received_at``); ``sample`` is the last
    of them. ``key`` is ``None`` for a rule without a key and for a
    message that lacks the key's value. ``state`` is the state the
    message reports, for a rule with ``state``, and ``previous`` the state
    the key reported before (``None`` the first time, or after the key's
    group was evicted); otherwise both are ``None``.

    ``ambiguous`` is True for an event of lines that repeated a field the
    rule reads (:attr:`SyslogMessage.fields_repeated`), or that may be
    text from inside another line (:attr:`SyslogMessage.maybe_spliced`): text the device
    logged, such as a user name, may have set the values it was counted
    by. Such lines count apart from the others, so they can neither hide
    an event nor make one look certain: treat the event as a hint, check
    the sample, and do not act on it alone."""

    rule: str
    key: str | None
    count: int
    first: float
    last: float
    sample: SyslogMessage
    state: str | None = None
    previous: str | None = None
    ambiguous: bool = False


def _name(value: object, what: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_NAME:
        raise ConfigError(what, f"{value!r} is not a name of 1 to {MAX_NAME} characters")
    return value


def _seconds(value: object, what: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not 0 <= value <= MAX_SECONDS
    ):
        raise ConfigError(what, f"{value!r} is not between 0 and {MAX_SECONDS:g} seconds")
    return float(value)


@dataclass(frozen=True, slots=True)
class EventRule:
    """Which messages make an event.

    ``match`` maps names to what their value must be: a string (equal) or
    a compiled regular expression (``search``). A plain name is a field
    the parser read (``fields``); a name starting with ``@`` is the
    message's own attribute: ``@source``, ``@hostname``, ``@app_name``,
    ``@procid``, ``@msgid`` or ``@msg``. A message without the value does
    not match. ``max_severity`` (``None``: any) keeps
    only messages at least that severe, as in :class:`Subscription`.

    ``key`` names what groups are kept by, in the same way (default
    ``@source``, the sender; ``None``: one group), or is a function that
    reads it from the message. ``count`` matching messages (1 to
    1,000) within ``within`` seconds (needed when ``count`` is above 1)
    make an event; the group then ignores its matches for ``cooldown``
    seconds (both at most a day). ``max_per_minute`` (1 to 1,000,
    ``None``: no limit) bounds the rule's events over all its keys: a key
    such as ``src_ip`` comes from whoever sends the traffic, so many
    sources would otherwise give as many events. Events over the limit
    are counted in :attr:`EventDetector.limited`. The regular expressions
    run on every message, so keep them simple and anchored.

    ``state`` (a name or a function, as ``key``) makes the rule follow a
    state per key, such as a gateway being up or down: each message
    whose state differs from the last one the key reported is an event at
    once, whatever the cooldown; the cooldown only quiets repeats of the
    same state. So down, up, down within the cooldown are three events
    and the last says down. A message without a state value counts as
    without ``state``. A state rule takes one message per event
    (``count`` 1). ``max_per_minute`` still applies: a change it holds
    back is kept per key, comes with the next message of that state, and
    :meth:`EventDetector.due` gives it once the rule has room again; a
    later message that reports the old state again drops it.

    A message whose line repeated a field the rule reads (a name in
    ``match``, ``key`` or ``state``; any field when ``key`` or ``state``
    is a function), or whose fields are partial (a line cut short cannot
    show what its rest repeated), or that may be text from inside another
    line (:attr:`SyslogMessage.maybe_spliced`), counts with the fields' first values, apart from the
    other messages, in events marked :attr:`Event.ambiguous`;
    :attr:`EventDetector.ambiguous` counts such messages (see
    :attr:`SyslogMessage.fields_repeated`). ``trust_repeated=True``
    counts them with the others, unmarked.
    """

    name: str
    _: KW_ONLY
    match: Mapping[str, Condition] = field(default_factory=dict)
    key: ValueOf | None = "@source"
    state: ValueOf | None = None
    count: int = 1
    within: float = 0.0
    cooldown: float = 0.0
    max_severity: Severity | None = None
    max_per_minute: int | None = None
    trust_repeated: bool = False

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]
    # Picklable and deep-copyable despite the read-only mapping.
    __reduce__ = reduce_frozen

    def __post_init__(self) -> None:
        _name(self.name, "name")
        if not isinstance(self.match, Mapping) or len(self.match) > MAX_CONDITIONS:
            raise ConfigError("match", f"is not a mapping of at most {MAX_CONDITIONS} names")
        for name, condition in self.match.items():
            _name(name, "match")
            _fieldnames.check(name, "match")
            if not isinstance(condition, str | re.Pattern) or (
                isinstance(condition, re.Pattern) and not isinstance(condition.pattern, str)
            ):
                raise ConfigError("match", f"{name}: {condition!r} is not a string or a str regex")
        object.__setattr__(self, "match", MappingProxyType(dict(self.match)))
        for what in ("key", "state"):
            value = getattr(self, what)
            if value is not None and not callable(value):
                _name(value, what)
                _fieldnames.check(value, what)
        if (
            isinstance(self.count, bool)
            or not isinstance(self.count, int)
            or not 1 <= self.count <= MAX_COUNT
        ):
            raise ConfigError("count", f"{self.count!r} is not between 1 and {MAX_COUNT}")
        object.__setattr__(self, "within", _seconds(self.within, "within"))
        object.__setattr__(self, "cooldown", _seconds(self.cooldown, "cooldown"))
        if self.count > 1 and not self.within:
            raise ConfigError("within", "a count above 1 needs a window")
        if self.state is not None and self.count != 1:
            raise ConfigError("state", "a state rule takes one message per event (count 1)")
        if self.max_severity is not None:
            try:
                object.__setattr__(self, "max_severity", Severity(self.max_severity))
            except (ValueError, TypeError):
                raise ConfigError(
                    "max_severity", f"{self.max_severity!r} is not a severity"
                ) from None
        limit = self.max_per_minute
        if limit is not None and (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= MAX_PER_MINUTE
        ):
            raise ConfigError("max_per_minute", f"{limit!r} is not between 1 and {MAX_PER_MINUTE}")
        if not isinstance(self.trust_repeated, bool):
            raise ConfigError("trust_repeated", f"{self.trust_repeated!r} is not True or False")

    def reads_repeated(self, message: SyslogMessage) -> bool:
        """Whether ``message`` repeated a field this rule reads, or is
        partial (a cut line cannot show that its fields did not repeat
        further on), or may be text from inside another line
        (:attr:`SyslogMessage.maybe_spliced`), so that it counts as ambiguous (unless
        ``trust_repeated``)."""
        if self.trust_repeated:
            return False
        if message.fields_partial or message.maybe_spliced:
            return True
        repeated = message.fields_repeated
        if not repeated:
            return False
        for what in (self.key, self.state):
            if callable(what):
                return True
            if what is not None and what in repeated:
                return True
        return any(name in repeated for name in self.match)

    def matches(self, message: SyslogMessage) -> bool:
        """Whether ``message`` counts for this rule."""
        if self.max_severity is not None and (
            message.severity is None or message.severity > self.max_severity
        ):
            return False
        for name, condition in self.match.items():
            value = _value(message, name)
            if value is None:
                return False
            if isinstance(condition, str):
                if value != condition:
                    return False
            elif condition.search(value) is None:
                return False
        return True

    def key_of(self, message: SyslogMessage) -> str | None:
        """The group ``message`` counts in."""
        return _cut(_read(message, self.key))

    def state_of(self, message: SyslogMessage) -> str | None:
        """The state ``message`` reports, for a rule with ``state``."""
        return _cut(_read(message, self.state))


def _cut(value: str | None) -> str | None:
    return value if value is None or len(value) <= MAX_KEY else value[:MAX_KEY]


def _read(message: SyslogMessage, what: ValueOf | None) -> str | None:
    if what is None:
        return None
    if isinstance(what, str):
        return _value(message, what)
    value = what(message)
    return value if value.__class__ is str else None


def _keeps_groups(rule: EventRule) -> bool:
    """Whether a rule remembers anything per key: times, a cooldown or a state."""
    return rule.count > 1 or bool(rule.cooldown) or rule.state is not None


def _value(message: SyslogMessage, name: str) -> str | None:
    """The text ``name`` names; None if absent or not text (an
    integration's own message), as :class:`SyslogAggregator` reads it."""
    value = _fieldnames.read(message, name, _fieldnames.ATTRIBUTES.get(name))
    return value if value.__class__ is str else None


#: A group's key: whether its lines repeated a field the rule reads, and
#: the rule's key.
_GroupKey = tuple[bool, str | None]


class _Group:
    __slots__ = ("fired", "held", "quiet_until", "state", "times")

    def __init__(self, count: int) -> None:
        # A rule of one message needs no times: only its cooldown.
        self.times: deque[float] | None = deque(maxlen=count) if count > 1 else None
        self.quiet_until = float("-inf")
        #: When the group's last event was.
        self.fired = float("-inf")
        #: The state the group's last event reported (state rules).
        self.state: str | None = None
        #: A change of state ``max_per_minute`` held back (state rules).
        self.held: Event | None = None


class _RuleState:
    """One rule's groups, in their own bounds: a rule whose key a sender
    controls cannot push another rule's groups out."""

    __slots__ = ("events", "groups", "held")

    def __init__(self, rule: EventRule) -> None:
        #: By (ambiguous, key): ambiguous lines count apart.
        self.groups: OrderedDict[_GroupKey, _Group] = OrderedDict()
        #: Times of the rule's recent events, with ``max_per_minute``.
        limit = rule.max_per_minute
        self.events: deque[float] | None = None if limit is None else deque(maxlen=limit)
        #: Keys whose group holds a change of state back, oldest first.
        self.held: dict[_GroupKey, None] = {}


class EventDetector:
    """Feeds messages through up to 64 :class:`EventRule` and returns
    their events.

    Each rule keeps at most ``max_keys`` groups (16 to 16,384, default
    1,024); past that, the rule's group touched longest ago is dropped
    and counted in :attr:`evicted` (and in :attr:`evicted_cooling` if it
    was still in its cooldown: a sender rotating keys to get past a
    cooldown shows there). A rule with ``count=1`` and no cooldown keeps
    no groups at all; all rules together keep at most 262,144 groups
    (about 0.15 KB each, 0.9 KB with times held), and a key is cut to
    256 characters. A value that is not text never matches. An event
    held back by ``max_per_minute`` leaves its group ready to fire
    again. ``prune()`` walks every group on the loop: about 1 us per
    group kept and 6 us per group dropped (0.2 to 1.6 s at 262,144),
    so keep ``max_keys`` low or prune rarely. Times are the messages'
    ``received_at``; a time
    more than 5 seconds before what a group saw last is taken as the
    wall clock stepping back, and the group starts afresh instead of
    staying quiet for the size of the step. Not thread-safe.
    """

    def __init__(self, rules: Iterable[EventRule], *, max_keys: int = 1024) -> None:
        if isinstance(rules, EventRule):
            raise ConfigError("rules", "is a single rule, not a list of rules")
        rules = tuple(rules)
        if not 0 < len(rules) <= MAX_RULES or not all(isinstance(r, EventRule) for r in rules):
            raise ConfigError("rules", f"give 1 to {MAX_RULES} EventRule")
        if len({rule.name for rule in rules}) != len(rules):
            raise ConfigError("rules", "two rules have the same name")
        if (
            isinstance(max_keys, bool)
            or not isinstance(max_keys, int)
            or not MIN_ENTRIES <= max_keys <= MAX_ENTRIES
        ):
            raise ConfigError(
                "max_keys", f"{max_keys!r} is not between {MIN_ENTRIES} and {MAX_ENTRIES}"
            )
        held = sum(rule.count for rule in rules if rule.count > 1) * max_keys
        if held > MAX_HELD_TIMES:
            raise ConfigError(
                "max_keys",
                f"{max_keys} groups per rule hold up to {held:,} times, "
                f"more than {MAX_HELD_TIMES:,}",
            )
        groups = sum(1 for rule in rules if _keeps_groups(rule)) * max_keys
        if groups > MAX_GROUPS:
            raise ConfigError(
                "max_keys",
                f"{max_keys} groups per rule make up to {groups:,} groups, "
                f"more than {MAX_GROUPS:,}",
            )
        self._rules = rules
        self._max_keys = max_keys
        self._states = tuple(_RuleState(rule) for rule in rules)
        #: Matches ignored because their group was in its cooldown.
        self._suppressed = 0
        #: Groups dropped because their rule kept ``max_keys``.
        self._evicted = 0
        #: Of those, groups still in their cooldown.
        self._evicted_cooling = 0
        #: Events not given because their rule reached ``max_per_minute``.
        self._limited = 0
        #: Matches whose line repeated a field the rule reads.
        self._ambiguous = 0

    @property
    def ambiguous(self) -> int:
        """Matches whose line repeated a field the rule reads, counted in
        events marked :attr:`Event.ambiguous` (see
        :attr:`EventRule.trust_repeated`)."""
        return self._ambiguous

    @property
    def suppressed(self) -> int:
        """Matches ignored because their group was in its cooldown."""
        return self._suppressed

    @property
    def evicted_cooling(self) -> int:
        """Of the groups dropped, those still in their cooldown."""
        return self._evicted_cooling

    @property
    def evicted(self) -> int:
        """Groups dropped because their rule kept ``max_keys``."""
        return self._evicted

    @property
    def limited(self) -> int:
        """Events not given because their rule reached ``max_per_minute``."""
        return self._limited

    @property
    def rules(self) -> tuple[EventRule, ...]:
        return self._rules

    @property
    def max_keys(self) -> int:
        return self._max_keys

    def __len__(self) -> int:
        """Groups kept now, over all rules."""
        return sum(len(state.groups) for state in self._states)

    def feed(self, messages: Batch | Iterable[SyslogMessage]) -> list[Event]:
        """The events the messages complete, in order."""
        if isinstance(messages, Batch):
            messages = messages.messages
        events: list[Event] = []
        rules = tuple(zip(self._rules, self._states, strict=True))
        for message in messages:
            for rule, state in rules:
                if rule.matches(message):
                    ambiguous = bool(
                        message.fields_repeated or message.fields_partial or message.maybe_spliced
                    ) and rule.reads_repeated(message)
                    self._ambiguous += ambiguous
                    event = self._count(rule, state, message, ambiguous=ambiguous)
                    if event is not None:
                        events.append(event)
        return events

    def _count(
        self, rule: EventRule, state: _RuleState, message: SyslogMessage, *, ambiguous: bool
    ) -> Event | None:
        name = rule.key_of(message)
        key = (ambiguous, name)
        now = message.received_at
        reported = rule.state_of(message) if rule.state is not None else None
        if not _keeps_groups(rule):
            # Nothing to remember: every match is an event.
            event = Event(rule.name, name, 1, now, now, message, reported, ambiguous=ambiguous)
            return self._limit(state, event)
        groups = state.groups
        group = groups.get(key)
        if group is None:
            if len(groups) >= self._max_keys:
                gone_key, gone = groups.popitem(last=False)
                state.held.pop(gone_key, None)
                self._evicted += 1
                if gone.quiet_until > now:
                    self._evicted_cooling += 1
            group = groups[key] = _Group(rule.count)
        else:
            groups.move_to_end(key)
            times = group.times
            last = max(group.fired, times[-1] if times else group.fired)
            if now < last - CLOCK_STEP:
                # The wall clock stepped back: what the group holds is
                # from a time that has not come yet.
                if times is not None:
                    times.clear()
                group.quiet_until = group.fired = float("-inf")
        # A change of state is news whatever the cooldown.
        changed = reported is not None and reported != group.state
        if reported is not None and not changed and group.held is not None:
            # Back to the state last reported: the held change is over.
            group.held = None
            state.held.pop(key, None)
        if not changed and now < group.quiet_until:
            self._suppressed += 1
            return None
        times = group.times
        if times is None:
            event = Event(rule.name, name, 1, now, now, message, reported, group.state, ambiguous)
        else:
            times.append(now)
            oldest = now - rule.within
            while times[0] < oldest:
                times.popleft()
            if len(times) < rule.count:
                return None
            event = Event(
                rule.name, name, len(times), min(times), now, message, ambiguous=ambiguous
            )
        # The limit first: an event it holds back leaves the group as it
        # is, ready to fire once there is room, instead of starting a
        # cooldown no one was told of (lines forged to fill the limit
        # would otherwise hide a real sender for the whole cooldown).
        if self._limit(state, event) is None:
            if reported is not None:
                group.held = event
                state.held[key] = None
            return None
        if times is not None:
            times.clear()
        self._fired(rule, state, key, group, event, now)
        return event

    @staticmethod
    def _fired(  # noqa: PLR0913 -- the event and where it is kept
        rule: EventRule, state: _RuleState, key: _GroupKey, group: _Group, event: Event, now: float
    ) -> None:
        group.quiet_until = now + rule.cooldown
        group.fired = now
        if event.state is not None:
            group.state = event.state
        group.held = None
        state.held.pop(key, None)

    def due(self, now: float | None = None) -> list[Event]:
        """Changes of state that ``max_per_minute`` held back and that the
        rule has room for at ``now`` (default: the wall clock), oldest
        first. Call it from a periodic update, so that a change held back
        arrives even when no further line of that state comes."""
        when = time.time() if now is None else now
        events: list[Event] = []
        for rule, state in zip(self._rules, self._states, strict=True):
            for key in list(state.held):
                group = state.groups.get(key)
                event = None if group is None else group.held
                if group is None or event is None:
                    del state.held[key]
                    continue
                if self._limit(state, event, when) is None:
                    self._limited -= 1  # the same change, still held back
                    break
                self._fired(rule, state, key, group, event, when)
                events.append(event)
        return events

    def _limit(self, state: _RuleState, event: Event, at: float | None = None) -> Event | None:
        """``event``, or None (counted in ``limited``) if its rule gave
        ``max_per_minute`` events in the minute before ``at`` (default:
        the event's time)."""
        recent = state.events
        if recent is None:
            return event
        now = event.last if at is None else at
        while recent and (recent[0] <= now - 60.0 or recent[0] > now + CLOCK_STEP):
            recent.popleft()
        if len(recent) == recent.maxlen:
            self._limited += 1
            return None
        recent.append(now)
        return event

    def prune(self, now: float | None = None) -> int:
        """Drops groups with nothing left to count at ``now`` (default:
        the wall clock): no times within their window and no cooldown.
        Groups that remember a reported state stay (``max_keys`` still
        bounds them): without it, the next line of the same state would
        be taken for a change. Returns how many."""
        when = time.time() if now is None else now
        dropped = 0
        for rule, state in zip(self._rules, self._states, strict=True):
            stale = [
                key
                for key, group in state.groups.items()
                if group.quiet_until <= when
                and group.held is None
                and group.state is None
                and (not group.times or group.times[-1] < when - rule.within)
            ]
            for key in stale:
                del state.groups[key]
            dropped += len(stale)
        return dropped
