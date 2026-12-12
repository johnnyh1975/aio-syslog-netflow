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
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final

from ._aggregate import MAX_ENTRIES, MIN_ENTRIES
from ._batch import Batch
from ._frozen import reduce_frozen
from ._names import Severity
from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: Names that mean the message's own attribute, not a parsed field.
ATTRIBUTES: Final = frozenset({"source", "hostname", "app_name", "procid", "msgid", "msg"})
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
#: Most events a rule may give per minute (``max_per_minute``).
MAX_PER_MINUTE: Final = 1000
#: How far a message's time may lie before what a group saw last without
#: being taken as the wall clock stepping back (NTP correcting a clock).
CLOCK_STEP: Final = 5.0

Condition = str | re.Pattern[str]


@dataclass(frozen=True, slots=True)
class Event:
    """Rule ``rule`` saw ``count`` matching messages for ``key`` between
    ``first`` and ``last`` (their ``received_at``); ``sample`` is the last
    of them. ``key`` is ``None`` for a rule without a key and for a
    message that lacks the key's value."""

    rule: str
    key: str | None
    count: int
    first: float
    last: float
    sample: SyslogMessage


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
    a compiled regular expression (``search``). A name is a field the
    parser read (``fields``), or one of ``source``, ``hostname``,
    ``app_name``, ``procid``, ``msgid`` and ``msg``; a message without
    the value does not match. ``max_severity`` (``None``: any) keeps
    only messages at least that severe, as in :class:`Subscription`.

    ``key`` names what groups are kept by (default ``source``, the
    sender; ``None``: one group). ``count`` matching messages (1 to
    1,000) within ``within`` seconds (needed when ``count`` is above 1)
    make an event; the group then ignores its matches for ``cooldown``
    seconds (both at most a day). ``max_per_minute`` (1 to 1,000,
    ``None``: no limit) bounds the rule's events over all its keys: a key
    such as ``src_ip`` comes from whoever sends the traffic, so many
    sources would otherwise give as many events. Events over the limit
    are counted in :attr:`EventDetector.limited`. The regular expressions
    run on every message, so keep them simple and anchored.
    """

    name: str
    match: Mapping[str, Condition] = field(default_factory=dict)
    key: str | None = "source"
    count: int = 1
    within: float = 0.0
    cooldown: float = 0.0
    max_severity: Severity | None = None
    max_per_minute: int | None = None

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
            if not isinstance(condition, str | re.Pattern) or (
                isinstance(condition, re.Pattern) and not isinstance(condition.pattern, str)
            ):
                raise ConfigError("match", f"{name}: {condition!r} is not a string or a str regex")
        object.__setattr__(self, "match", MappingProxyType(dict(self.match)))
        if self.key is not None:
            _name(self.key, "key")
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
        return None if self.key is None else _value(message, self.key)


def _value(message: SyslogMessage, name: str) -> str | None:
    if name in ATTRIBUTES:
        value: str | None = getattr(message, name)
        return value
    return message.fields.get(name)


class _Group:
    __slots__ = ("fired", "quiet_until", "times")

    def __init__(self, count: int) -> None:
        self.times: deque[float] = deque(maxlen=count)
        self.quiet_until = float("-inf")
        #: When the group's last event was.
        self.fired = float("-inf")


class _RuleState:
    """One rule's groups, in their own bounds: a rule whose key a sender
    controls cannot push another rule's groups out."""

    __slots__ = ("events", "groups")

    def __init__(self, rule: EventRule) -> None:
        self.groups: OrderedDict[str | None, _Group] = OrderedDict()
        #: Times of the rule's recent events, with ``max_per_minute``.
        limit = rule.max_per_minute
        self.events: deque[float] | None = None if limit is None else deque(maxlen=limit)


class EventDetector:
    """Feeds messages through up to 64 :class:`EventRule` and returns
    their events.

    Each rule keeps at most ``max_keys`` groups (16 to 16,384, default
    1,024); past that, the rule's group touched longest ago is dropped
    and counted in :attr:`evicted` (and in :attr:`evicted_cooling` if it
    was still in its cooldown: a sender rotating keys to get past a
    cooldown shows there). A rule with ``count=1`` and no cooldown keeps
    no groups at all. Times are the messages' ``received_at``; a time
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
        held = sum(rule.count for rule in rules) * max_keys
        if held > MAX_HELD_TIMES:
            raise ConfigError(
                "max_keys",
                f"{max_keys} groups per rule hold up to {held:,} times, "
                f"more than {MAX_HELD_TIMES:,}",
            )
        self._rules = rules
        self._max_keys = max_keys
        self._states = tuple(_RuleState(rule) for rule in rules)
        #: Matches ignored because their group was in its cooldown.
        self.suppressed = 0
        #: Groups dropped because their rule kept ``max_keys``.
        self.evicted = 0
        #: Of those, groups still in their cooldown.
        self.evicted_cooling = 0
        #: Events not given because their rule reached ``max_per_minute``.
        self.limited = 0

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
                    event = self._count(rule, state, message)
                    if event is not None:
                        events.append(event)
        return events

    def _count(self, rule: EventRule, state: _RuleState, message: SyslogMessage) -> Event | None:
        key = rule.key_of(message)
        now = message.received_at
        if rule.count == 1 and not rule.cooldown:
            # Nothing to remember: every match is an event.
            return self._limit(rule, state, Event(rule.name, key, 1, now, now, message))
        groups = state.groups
        group = groups.get(key)
        if group is None:
            if len(groups) >= self._max_keys:
                _, gone = groups.popitem(last=False)
                self.evicted += 1
                if gone.quiet_until > now:
                    self.evicted_cooling += 1
            group = groups[key] = _Group(rule.count)
        else:
            groups.move_to_end(key)
            last = max(group.fired, group.times[-1] if group.times else group.fired)
            if now < last - CLOCK_STEP:
                # The wall clock stepped back: what the group holds is
                # from a time that has not come yet.
                group.times.clear()
                group.quiet_until = group.fired = float("-inf")
        if now < group.quiet_until:
            self.suppressed += 1
            return None
        times = group.times
        times.append(now)
        if rule.count > 1:
            oldest = now - rule.within
            while times[0] < oldest:
                times.popleft()
        if len(times) < rule.count:
            return None
        event = Event(rule.name, key, len(times), min(times), now, message)
        times.clear()
        group.quiet_until = now + rule.cooldown
        group.fired = now
        return self._limit(rule, state, event)

    def _limit(self, rule: EventRule, state: _RuleState, event: Event) -> Event | None:
        recent = state.events
        if recent is None:
            return event
        now = event.last
        while recent and (recent[0] <= now - 60.0 or recent[0] > now + CLOCK_STEP):
            recent.popleft()
        if len(recent) == recent.maxlen:
            self.limited += 1
            return None
        recent.append(now)
        return event

    def prune(self, now: float | None = None) -> int:
        """Drops groups with nothing left to count at ``now`` (default:
        the wall clock): no times within their window and no cooldown.
        Returns how many."""
        when = time.time() if now is None else now
        dropped = 0
        for rule, state in zip(self._rules, self._states, strict=True):
            stale = [
                key
                for key, group in state.groups.items()
                if group.quiet_until <= when
                and (not group.times or group.times[-1] < when - rule.within)
            ]
            for key in stale:
                del state.groups[key]
            dropped += len(stale)
        return dropped
