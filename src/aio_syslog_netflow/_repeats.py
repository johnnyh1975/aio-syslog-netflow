"""Repeated syslog messages folded into one, as rsyslog and syslog-ng do
("last message repeated 12 times").

A message passes; the same message from the same sender again within
``window`` seconds is held back and counted. When the window ends (the
same message comes again later, or :meth:`RepeatFilter.flush` finds it
over), the count comes out as a :class:`Repeat`, so a flood of one line
becomes the line and one count, and nothing is lost from the totals.

"The same message" is the sender, the severity, the app name and the
text. For lines a parser read into fields (a Sophos line carries its
own time in them), the ``name=value`` pairs named in ``ignore_fields``
are left out of the text first. A line that has an ignored field but does
not write it as such a pair (pf's log is a list of values) is compared by
its other fields and by which of them the line repeated.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import blake2b
from math import isfinite
from typing import Final

from ._aggregate import MAX_ENTRIES, MIN_ENTRIES
from ._batch import Batch
from ._parsed import OWN_NAMES
from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: Shortest and longest window, in seconds.
MIN_WINDOW: Final = 1.0
MAX_WINDOW: Final = 3600.0
#: Field names ``ignore_fields`` may hold, at most.
MAX_IGNORED: Final = 32
#: How far a message's time may lie before its run's start without
#: being taken as the wall clock stepping back.
CLOCK_STEP: Final = 5.0

_Key = tuple[object, ...]
#: Texts longer than this are keyed by a digest.
_LONG: Final = 256


@dataclass(frozen=True, slots=True)
class Repeat:
    """``message`` came ``repeats`` more times after it passed, the last at
    ``last`` (its ``received_at``); those were held back. Unlike
    :attr:`Event.count`, the first message is not counted."""

    message: SyslogMessage
    repeats: int
    last: float


class _Run:
    __slots__ = ("count", "last", "message", "start", "until")

    def __init__(self, message: SyslogMessage, until: float) -> None:
        self.message = message
        self.start = message.received_at
        self.until = until
        self.count = 0
        self.last = message.received_at


def _without(text: str, name: str, value: str) -> str:
    """``text`` with the pair ``name="value"`` (or unquoted) cut to
    ``name``: the first one that stands on its own, between spaces or the
    ends of the text, not one inside another value."""
    for pair in (f'{name}="{value}"', f"{name}={value}"):
        start = text.find(pair)
        while start >= 0:
            end = start + len(pair)
            if (start == 0 or text[start - 1] == " ") and (end == len(text) or text[end] == " "):
                return text[:start] + name + text[end:]
            start = text.find(pair, start + 1)
    return text


class RepeatFilter:
    """Holds back repeats of a message within ``window`` seconds (1 to
    3,600, default 30) and reports them as :class:`Repeat`.

    At most ``max_keys`` messages are watched (16 to 16,384, default
    1,024); a new one past that ends the run watched longest, early, and
    counts it in :attr:`evicted`. Times are the messages' ``received_at``,
    so the result does not depend on when the filter runs; a time more
    than 5 seconds before a run's start is taken as the wall clock
    stepping back, and ends the run instead of holding messages for the
    size of the step. A message repeats another when sender, host
    name, app name, process id, severity and text agree (a parsed line
    less ``ignore_fields``, see above). Each run keeps
    its first message, with its fields: about 9 KB for a real SFOS line
    of 1 KB, up to about 150 KB for one of 8 KiB (the default
    ``max_message``) made of nothing but short keys, and several times that
    for a longer ``max_message``. So 1,024 runs take about 9 MB of real
    lines and at most about 150 MB; 16,384 up to about 2.4 GB. Not
    thread-safe.
    """

    def __init__(
        self,
        *,
        window: float = 30.0,
        max_keys: int = 1024,
        ignore_fields: Iterable[str] = (),
    ) -> None:
        if (
            isinstance(window, bool)
            or not isinstance(window, int | float)
            or not MIN_WINDOW <= window <= MAX_WINDOW
        ):
            raise ConfigError("window", f"{window!r} is not between {MIN_WINDOW} and {MAX_WINDOW}")
        if (
            isinstance(max_keys, bool)
            or not isinstance(max_keys, int)
            or not MIN_ENTRIES <= max_keys <= MAX_ENTRIES
        ):
            raise ConfigError(
                "max_keys", f"{max_keys!r} is not between {MIN_ENTRIES} and {MAX_ENTRIES}"
            )
        if isinstance(ignore_fields, str | bytes):
            raise ConfigError("ignore_fields", "is a single string, not a list of field names")
        ignored = frozenset(ignore_fields)
        if len(ignored) > MAX_IGNORED or not all(isinstance(name, str) for name in ignored):
            raise ConfigError("ignore_fields", f"name at most {MAX_IGNORED} fields, as strings")
        self._window = float(window)
        self._max_keys = max_keys
        self._ignored = ignored
        self._runs: OrderedDict[_Key, _Run] = OrderedDict()
        #: Messages held back so far.
        self._held = 0
        #: Runs ended early because ``max_keys`` were watched.
        self._evicted = 0

    @property
    def held(self) -> int:
        """Messages held back so far."""
        return self._held

    @property
    def evicted(self) -> int:
        """Runs ended early because ``max_keys`` were watched."""
        return self._evicted

    @property
    def window(self) -> float:
        return self._window

    @property
    def max_keys(self) -> int:
        return self._max_keys

    @property
    def ignore_fields(self) -> frozenset[str]:
        return self._ignored

    def __len__(self) -> int:
        """Messages watched now."""
        return len(self._runs)

    def _key(self, message: SyslogMessage) -> _Key:
        text = message.msg
        fields = message.fields
        if fields:
            # The parser read the fields from the text: the text less the
            # ignored ``name=value`` pairs stands for them, and costs two
            # replacements instead of a tuple of every field.
            if message.parser in OWN_NAMES:
                if not message.fields_partial and not self._ignored.isdisjoint(fields):
                    text = self._by_fields(message)
            else:
                for name in self._ignored:
                    value = fields.get(name)
                    if value is not None:
                        text = _without(text, name, value)
        # A digest stands for a long text: a run's key is not a second
        # copy of a message as long as max_message.
        said: str | bytes = (
            text
            if len(text) <= _LONG
            else blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).digest()
        )
        return (
            message.source,
            message.hostname,
            message.app_name,
            message.procid,
            message.severity,
            message.maybe_spliced,
            said,
        )

    def _by_fields(self, message: SyslogMessage) -> str:
        """What stands for a text in which the ignored fields have no name."""
        # With each value's length, as a value may hold any text. A line that
        # repeated fields is not the same as one with these values alone: a
        # name a client chose may have brought them.
        pairs = [
            f"{name}={len(value)}:{value}"
            for name, value in message.fields.items()
            if name not in self._ignored
        ]
        return "\n".join([*pairs, *sorted(message.fields_repeated)])

    def filter(
        self, messages: Batch | Iterable[SyslogMessage]
    ) -> tuple[list[SyslogMessage], list[Repeat]]:
        """The messages that pass, in order, and the runs that ended."""
        if isinstance(messages, Batch):
            messages = messages.messages
        runs = self._runs
        passed: list[SyslogMessage] = []
        ended: list[Repeat] = []
        for message in messages:
            now = message.received_at
            if not isfinite(now):
                # Not a time a run could end at (a hand-made message).
                passed.append(message)
                continue
            key = self._key(message)
            run = runs.get(key)
            if run is not None and run.start - CLOCK_STEP <= now < run.until:
                run.count += 1
                run.last = now
                self._held += 1
                continue
            if run is not None:
                del runs[key]
                if run.count:
                    ended.append(Repeat(run.message, run.count, run.last))
            elif len(runs) >= self._max_keys:
                _, oldest = runs.popitem(last=False)
                self._evicted += 1
                if oldest.count:
                    ended.append(Repeat(oldest.message, oldest.count, oldest.last))
            runs[key] = _Run(message, now + self._window)
            passed.append(message)
        return passed, ended

    def flush(self, now: float | None = None) -> list[Repeat]:
        """The runs whose window is over at ``now`` (default: the wall
        clock), and with ``now=float("inf")`` all of them. Runs without
        repeats end silently."""
        when = time.time() if now is None else now
        ended: list[Repeat] = []
        # A run that starts after ``when`` is from before the wall clock
        # stepped back: it ends too, instead of holding for the step.
        for key in [
            key
            for key, run in self._runs.items()
            if run.until <= when or run.start > when + CLOCK_STEP
        ]:
            run = self._runs.pop(key)
            if run.count:
                ended.append(Repeat(run.message, run.count, run.last))
        return ended
