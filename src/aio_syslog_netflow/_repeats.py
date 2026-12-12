"""Repeated syslog messages folded into one, as rsyslog and syslog-ng do
("last message repeated 12 times").

A message passes; the same message from the same sender again within
``window`` seconds is held back and counted. When the window ends (the
same message comes again later, or :meth:`RepeatFilter.flush` finds it
over), the count comes out as a :class:`Repeat`, so a flood of one line
becomes the line and one count, and nothing is lost from the totals.

"The same message" is the sender, the severity, the app name and the
text. For lines that a parser read into fields (a Sophos line carries
its own time in them), the fields count instead of the text, less those
named in ``ignore_fields``.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from ._aggregate import MAX_ENTRIES, MIN_ENTRIES
from ._batch import Batch
from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: Shortest and longest window, in seconds.
MIN_WINDOW: Final = 1.0
MAX_WINDOW: Final = 3600.0
#: Field names ``ignore_fields`` may hold, at most.
MAX_IGNORED: Final = 32

_Key = tuple[object, ...]


@dataclass(frozen=True, slots=True)
class Repeat:
    """``message`` came ``count`` more times after it passed, the last at
    ``last`` (its ``received_at``); those were held back."""

    message: SyslogMessage
    count: int
    last: float


class _Run:
    __slots__ = ("count", "last", "message", "until")

    def __init__(self, message: SyslogMessage, until: float) -> None:
        self.message = message
        self.until = until
        self.count = 0
        self.last = message.received_at


class RepeatFilter:
    """Holds back repeats of a message within ``window`` seconds (1 to
    3,600, default 30) and reports them as :class:`Repeat`.

    At most ``max_keys`` messages are watched (16 to 16,384, default
    1,024); a new one past that ends the run watched longest, early, and
    counts it in :attr:`evicted`. Times are the messages' ``received_at``,
    so the result does not depend on when the filter runs. Not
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
        self.held = 0
        #: Runs ended early because ``max_keys`` were watched.
        self.evicted = 0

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
        fields = message.fields
        if fields:
            ignored = self._ignored
            content: object = tuple(
                sorted((name, value) for name, value in fields.items() if name not in ignored)
            )
        else:
            content = message.msg
        return (message.source, message.severity, message.app_name, content)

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
            key = self._key(message)
            run = runs.get(key)
            now = message.received_at
            if run is not None and now < run.until:
                run.count += 1
                run.last = now
                self.held += 1
                continue
            if run is not None:
                del runs[key]
                if run.count:
                    ended.append(Repeat(run.message, run.count, run.last))
            elif len(runs) >= self._max_keys:
                _, oldest = runs.popitem(last=False)
                self.evicted += 1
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
        for key in [key for key, run in self._runs.items() if run.until <= when]:
            run = self._runs.pop(key)
            if run.count:
                ended.append(Repeat(run.message, run.count, run.last))
        return ended
